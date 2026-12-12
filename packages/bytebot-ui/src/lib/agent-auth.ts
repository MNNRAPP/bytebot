import { createHash, timingSafeEqual } from "crypto";

export const UNAUTHORIZED_HEADERS = {
  "WWW-Authenticate": 'Basic realm="Bytebot", charset="UTF-8"',
};

type HeaderValue = string | string[] | null | undefined;

export interface UiAuthRequest {
  method?: string;
  authorization?: HeaderValue;
  origin?: HeaderValue;
  host?: HeaderValue;
  secFetchSite?: HeaderValue;
  upgrade?: boolean;
}

function first(value: HeaderValue): string | undefined {
  return (Array.isArray(value) ? value[0] : value) ?? undefined;
}

function digest(value: string): Buffer {
  return createHash("sha256").update(value).digest();
}

export function agentApiKey(): string | undefined {
  return process.env.BYTEBOT_AGENT_API_KEY || undefined;
}

export function agentAuthorizationHeader(): string | undefined {
  const key = agentApiKey();
  return key ? `Bearer ${key}` : undefined;
}

function matchesKey(presented: string | undefined): boolean {
  const expected = agentApiKey();
  if (!expected || !presented) {
    return false;
  }
  return timingSafeEqual(digest(presented), digest(expected));
}

function isSameOrigin(req: UiAuthRequest): boolean {
  const site = first(req.secFetchSite);
  if (site && site !== "same-origin" && site !== "none") {
    return false;
  }
  const origin = first(req.origin);
  if (!origin) {
    return true;
  }
  try {
    return new URL(origin).host === first(req.host);
  } catch {
    return false;
  }
}

/**
 * Accepts `Bearer <BYTEBOT_AGENT_API_KEY>`, or HTTP Basic with the key as the
 * password so a browser can log in once and carry it on every same-origin
 * request and websocket. Browsers attach Basic credentials to cross-site
 * requests too, so Basic is refused on cross-site writes and upgrades.
 */
export function isAuthorizedUiRequest(req: UiAuthRequest): boolean {
  const header = first(req.authorization)?.trim();
  if (!header) {
    return false;
  }

  const bearer = /^Bearer\s+(.+)$/i.exec(header);
  if (bearer) {
    return matchesKey(bearer[1].trim());
  }

  const basic = /^Basic\s+(.+)$/i.exec(header);
  if (!basic) {
    return false;
  }
  const decoded = Buffer.from(basic[1].trim(), "base64").toString("utf8");
  const separator = decoded.indexOf(":");
  if (separator < 0 || !matchesKey(decoded.slice(separator + 1))) {
    return false;
  }
  const method = (req.method ?? "GET").toUpperCase();
  const safe = method === "GET" || method === "HEAD";
  if (req.upgrade || !safe) {
    return isSameOrigin(req);
  }
  return true;
}
