import { createHash, timingSafeEqual } from 'crypto';
import type { IncomingHttpHeaders } from 'http';
import type { NextFunction, Request, Response } from 'express';

export const DESKTOP_API_TOKEN_ENV = 'BYTEBOT_DESKTOP_API_TOKEN';
export const UI_ORIGIN_ENV = 'BYTEBOT_UI_ORIGIN';

function digest(value: string): Buffer {
  return createHash('sha256').update(value, 'utf8').digest();
}

/**
 * Fails closed: when BYTEBOT_DESKTOP_API_TOKEN is unset or empty, no
 * credential is accepted.
 */
export function isValidDesktopToken(presented: unknown): boolean {
  const expected = process.env[DESKTOP_API_TOKEN_ENV];
  if (!expected || typeof presented !== 'string' || presented.length === 0) {
    return false;
  }
  return timingSafeEqual(digest(presented), digest(expected));
}

export function bearerToken(headers: IncomingHttpHeaders): string | undefined {
  const header = headers.authorization;
  if (typeof header !== 'string') {
    return undefined;
  }
  const match = header.match(/^Bearer\s+(.+)$/i);
  return match ? match[1].trim() : undefined;
}

export function isAuthorizedRequest(req: { headers: IncomingHttpHeaders }) {
  return isValidDesktopToken(bearerToken(req.headers));
}

export function allowedUiOrigins(): string[] {
  return (process.env[UI_ORIGIN_ENV] ?? '')
    .split(',')
    .map((origin) => origin.trim())
    .filter((origin) => origin.length > 0 && origin !== '*');
}

export function isAllowedOrigin(origin: string | undefined): boolean {
  return !!origin && allowedUiOrigins().includes(origin);
}

export function corsOriginCallback(
  origin: string | undefined,
  callback: (err: Error | null, allow?: boolean | string) => void,
) {
  callback(null, isAllowedOrigin(origin) ? origin : false);
}

export function requireDesktopToken(
  req: Request,
  res: Response,
  next: NextFunction,
) {
  if (isAuthorizedRequest(req)) {
    return next();
  }
  res.status(401).json({ statusCode: 401, message: 'Unauthorized' });
}
