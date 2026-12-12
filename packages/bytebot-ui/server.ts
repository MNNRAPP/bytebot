import express from "express";
import { createProxyMiddleware } from "http-proxy-middleware";
import { createProxyServer } from "http-proxy";
import next from "next";
import { createServer, IncomingMessage } from "http";
import { createHmac, timingSafeEqual } from "crypto";
import dotenv from "dotenv";

// Load environment variables
dotenv.config();

const dev = process.env.NODE_ENV !== "production";
const hostname = process.env.HOSTNAME || "localhost";
const port = parseInt(process.env.PORT || "9992", 10);

// Backend URLs
const BYTEBOT_AGENT_BASE_URL = process.env.BYTEBOT_AGENT_BASE_URL;
const BYTEBOT_DESKTOP_VNC_URL = process.env.BYTEBOT_DESKTOP_VNC_URL;

// Shared per-deployment secret guarding the desktop. When unset, every desktop
// request is refused.
const BYTEBOT_VNC_PASSWORD = process.env.BYTEBOT_VNC_PASSWORD || "";
const ALLOWED_ORIGINS = (process.env.BYTEBOT_UI_ALLOWED_ORIGINS || "")
  .split(",")
  .map((origin) => origin.trim())
  .filter(Boolean);

const DESKTOP_COOKIE = "bytebot_desktop_session";
const DESKTOP_PROXY_PATH = "/api/proxy/websockify";

function safeEqual(a: string, b: string): boolean {
  const left = Buffer.from(a);
  const right = Buffer.from(b);
  return left.length === right.length && timingSafeEqual(left, right);
}

function desktopSessionToken(): string {
  return createHmac("sha256", BYTEBOT_VNC_PASSWORD)
    .update("bytebot-desktop-session")
    .digest("hex");
}

function desktopUpstreamAuthorization(): string {
  return `Basic ${Buffer.from(`bytebot:${BYTEBOT_VNC_PASSWORD}`).toString("base64")}`;
}

function readCookie(req: IncomingMessage, name: string): string | undefined {
  const header = req.headers.cookie;
  if (!header) return undefined;
  for (const part of header.split(";")) {
    const index = part.indexOf("=");
    if (index === -1) continue;
    if (part.slice(0, index).trim() === name) {
      return decodeURIComponent(part.slice(index + 1).trim());
    }
  }
  return undefined;
}

function isAllowedOrigin(req: IncomingMessage): boolean {
  const origin = req.headers.origin;
  if (!origin) return false;
  if (ALLOWED_ORIGINS.includes(origin)) return true;
  let parsed: URL;
  try {
    parsed = new URL(origin);
  } catch {
    return false;
  }
  return (
    (parsed.protocol === "http:" || parsed.protocol === "https:") &&
    !!req.headers.host &&
    parsed.host === req.headers.host
  );
}

function isDesktopAuthorized(req: IncomingMessage): boolean {
  if (!BYTEBOT_VNC_PASSWORD || !isAllowedOrigin(req)) return false;
  const session = readCookie(req, DESKTOP_COOKIE);
  return !!session && safeEqual(session, desktopSessionToken());
}

function prepareDesktopRequest(req: IncomingMessage) {
  const targetUrl = new URL(BYTEBOT_DESKTOP_VNC_URL!);
  req.url =
    targetUrl.pathname +
    (req.url?.replace(/^\/api\/proxy\/websockify/, "") || "");
  delete req.headers.cookie;
  req.headers.authorization = desktopUpstreamAuthorization();
  return `${targetUrl.protocol}//${targetUrl.host}`;
}

const app = next({ dev, hostname, port });

app
  .prepare()
  .then(() => {
    const handle = app.getRequestHandler();
    const nextUpgradeHandler = app.getUpgradeHandler();

    const vncProxy = createProxyServer({ changeOrigin: true, ws: true });

    const expressApp = express();
    const server = createServer(expressApp);

    // WebSocket proxy for Socket.IO connections to backend
    const tasksProxy = createProxyMiddleware({
      target: BYTEBOT_AGENT_BASE_URL,
      ws: true,
      pathRewrite: { "^/api/proxy/tasks": "/socket.io" },
    });

    // Exchange the desktop password for an HttpOnly session cookie that the
    // desktop websocket upgrade requires.
    expressApp.post(
      "/api/desktop-auth",
      express.json({ limit: "4kb" }),
      (req, res) => {
        const password =
          typeof req.body?.password === "string" ? req.body.password : "";
        if (
          !BYTEBOT_VNC_PASSWORD ||
          !isAllowedOrigin(req) ||
          !safeEqual(password, BYTEBOT_VNC_PASSWORD)
        ) {
          res.status(401).json({ ok: false });
          return;
        }
        res.cookie(DESKTOP_COOKIE, desktopSessionToken(), {
          httpOnly: true,
          sameSite: "strict",
          secure: req.secure || req.headers["x-forwarded-proto"] === "https",
          path: "/api",
        });
        res.json({ ok: true });
      },
    );

    // Apply HTTP proxies
    expressApp.use("/api/proxy/tasks", tasksProxy);
    expressApp.use(DESKTOP_PROXY_PATH, (req, res) => {
      if (!isDesktopAuthorized(req)) {
        res.status(401).end();
        return;
      }
      const target = prepareDesktopRequest(req);
      vncProxy.web(req, res, { target });
    });

    // Handle all other requests with Next.js
    expressApp.all("*", (req, res) => handle(req, res));

    // Properly upgrade WebSocket connections
    server.on("upgrade", (request, socket, head) => {
      const { pathname } = new URL(
        request.url!,
        `http://${request.headers.host}`,
      );

      if (pathname.startsWith("/api/proxy/tasks")) {
        return tasksProxy.upgrade(request, socket as any, head);
      }

      if (pathname.startsWith(DESKTOP_PROXY_PATH)) {
        if (!isDesktopAuthorized(request)) {
          socket.end("HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n");
          return;
        }
        const target = prepareDesktopRequest(request);
        return vncProxy.ws(request, socket as any, head, { target });
      }

      nextUpgradeHandler(request, socket, head);
    });

    server.listen(port, hostname, () => {
      console.log(`> Ready on http://${hostname}:${port}`);
    });
  })
  .catch((err) => {
    console.error("Server failed to start:", err);
    process.exit(1);
  });
