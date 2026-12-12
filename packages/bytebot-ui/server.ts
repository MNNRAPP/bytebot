import express from "express";
import { createProxyMiddleware } from "http-proxy-middleware";
import { createProxyServer } from "http-proxy";
import next from "next";
import { createServer } from "http";
import dotenv from "dotenv";
import type { IncomingMessage } from "http";
import {
  UNAUTHORIZED_HEADERS,
  agentAuthorizationHeader,
  isAuthorizedUiRequest,
} from "./src/lib/agent-auth";

// Load environment variables
dotenv.config();

const dev = process.env.NODE_ENV !== "production";
const hostname = process.env.HOSTNAME || "localhost";
const port = parseInt(process.env.PORT || "9992", 10);

// Backend URLs
const BYTEBOT_AGENT_BASE_URL = process.env.BYTEBOT_AGENT_BASE_URL;
const BYTEBOT_DESKTOP_VNC_URL = process.env.BYTEBOT_DESKTOP_VNC_URL;

const app = next({ dev, hostname, port });

function isAuthorized(req: IncomingMessage, upgrade: boolean): boolean {
  return (
    !!agentAuthorizationHeader() &&
    isAuthorizedUiRequest({
      method: req.method,
      authorization: req.headers.authorization,
      origin: req.headers.origin,
      host: req.headers.host,
      secFetchSite: req.headers["sec-fetch-site"],
      upgrade,
    })
  );
}

if (!process.env.BYTEBOT_AGENT_API_KEY) {
  console.error(
    "BYTEBOT_AGENT_API_KEY is not set; every request will be rejected.",
  );
}

app
  .prepare()
  .then(() => {
    const handle = app.getRequestHandler();
    const nextUpgradeHandler = app.getUpgradeHandler();

    const vncProxy = createProxyServer({ changeOrigin: true, ws: true });

    const expressApp = express();
    const server = createServer(expressApp);

    expressApp.use((req, res, next) => {
      if (!isAuthorized(req, false)) {
        res.status(401).set(UNAUTHORIZED_HEADERS).send("Unauthorized");
        return;
      }
      next();
    });

    // WebSocket proxy for Socket.IO connections to backend
    const tasksProxy = createProxyMiddleware({
      target: BYTEBOT_AGENT_BASE_URL,
      // ws: true would subscribe its own server "upgrade" listener and
      // bypass the authorization check in the handler below.
      ws: false,
      pathRewrite: { "^/api/proxy/tasks": "/socket.io" },
      on: {
        proxyReq: (proxyReq) => {
          proxyReq.setHeader("authorization", agentAuthorizationHeader()!);
        },
        proxyReqWs: (proxyReq) => {
          proxyReq.setHeader("authorization", agentAuthorizationHeader()!);
        },
      },
    });

    // Apply HTTP proxies
    expressApp.use("/api/proxy/tasks", tasksProxy);
    expressApp.use("/api/proxy/websockify", (req, res) => {
      console.log("Proxying websockify request");
      delete req.headers.authorization;
      // Rewrite path
      const targetUrl = new URL(BYTEBOT_DESKTOP_VNC_URL!);
      req.url =
        targetUrl.pathname +
        (req.url?.replace(/^\/api\/proxy\/websockify/, "") || "");
      vncProxy.web(req, res, {
        target: `${targetUrl.protocol}//${targetUrl.host}`,
      });
    });

    // Handle all other requests with Next.js
    expressApp.all("*", (req, res) => handle(req, res));

    // Properly upgrade WebSocket connections
    server.on("upgrade", (request, socket, head) => {
      if (!isAuthorized(request, true)) {
        socket.end(
          "HTTP/1.1 401 Unauthorized\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
        );
        return;
      }

      const { pathname } = new URL(
        request.url!,
        `http://${request.headers.host}`,
      );

      if (pathname.startsWith("/api/proxy/tasks")) {
        return tasksProxy.upgrade(request, socket as any, head);
      }

      if (pathname.startsWith("/api/proxy/websockify")) {
        const targetUrl = new URL(BYTEBOT_DESKTOP_VNC_URL!);
        request.url =
          targetUrl.pathname +
          (request.url?.replace(/^\/api\/proxy\/websockify/, "") || "");
        console.log("Proxying websockify upgrade request: ", request.url);
        delete request.headers.authorization;
        return vncProxy.ws(request, socket as any, head, {
          target: `${targetUrl.protocol}//${targetUrl.host}`,
        });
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
