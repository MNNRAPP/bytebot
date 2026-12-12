import { createHash, timingSafeEqual } from "crypto";

export const UI_PASSWORD_ENV = "BYTEBOT_UI_PASSWORD";
export const API_TOKEN_ENV = "BYTEBOT_API_TOKEN";
export const BASIC_AUTH_CHALLENGE = 'Basic realm="Bytebot", charset="UTF-8"';

type HeaderValue = string | string[] | null | undefined;
type HeaderGetter = (name: string) => HeaderValue;

function first(value: HeaderValue): string | undefined {
  return Array.isArray(value) ? value[0] : (value ?? undefined);
}

function digest(value: string): Buffer {
  return createHash("sha256").update(value).digest();
}

function hasValidPassword(authorization: string | undefined): boolean {
  const expected = process.env[UI_PASSWORD_ENV];
  if (!expected || !authorization) {
    return false;
  }
  const match = /^Basic\s+([A-Za-z0-9+/=]+)$/i.exec(authorization.trim());
  if (!match) {
    return false;
  }
  const decoded = Buffer.from(match[1], "base64").toString("utf8");
  const separator = decoded.indexOf(":");
  if (separator < 0) {
    return false;
  }
  return timingSafeEqual(
    digest(decoded.slice(separator + 1)),
    digest(expected),
  );
}

// Browsers attach Basic credentials to cross-site requests too, so requests
// initiated by another site are refused even when they carry credentials.
function isSameOrigin(getHeader: HeaderGetter): boolean {
  const fetchSite = first(getHeader("sec-fetch-site"));
  if (fetchSite && fetchSite !== "same-origin" && fetchSite !== "none") {
    return false;
  }
  const origin = first(getHeader("origin"));
  if (!origin) {
    return true;
  }
  const host = first(getHeader("x-forwarded-host")) ?? first(getHeader("host"));
  try {
    return !!host && new URL(origin).host === host.split(",")[0].trim();
  } catch {
    return false;
  }
}

/**
 * Fails closed: when BYTEBOT_UI_PASSWORD is not configured every request is
 * rejected.
 */
export function isAuthorizedUiRequest(getHeader: HeaderGetter): boolean {
  return (
    hasValidPassword(first(getHeader("authorization"))) &&
    isSameOrigin(getHeader)
  );
}

export function agentAuthorizationHeader(): string | undefined {
  const token = process.env[API_TOKEN_ENV];
  return token ? `Bearer ${token}` : undefined;
}
