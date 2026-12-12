import { createHash, timingSafeEqual } from 'crypto';
import type { NextFunction, Request, Response } from 'express';

export const API_TOKEN_ENV = 'BYTEBOT_API_TOKEN';

function digest(value: string): Buffer {
  return createHash('sha256').update(value).digest();
}

/**
 * Checks an Authorization header against BYTEBOT_API_TOKEN. Fails closed:
 * when the token is not configured every caller is rejected.
 */
export function isAuthorizedHeader(header: unknown): boolean {
  const expected = process.env[API_TOKEN_ENV];
  if (!expected || typeof header !== 'string') {
    return false;
  }
  const match = /^Bearer\s+(.+)$/i.exec(header.trim());
  if (!match) {
    return false;
  }
  return timingSafeEqual(digest(match[1]), digest(expected));
}

export function requireApiToken(
  req: Request,
  res: Response,
  next: NextFunction,
): void {
  if (isAuthorizedHeader(req.headers.authorization)) {
    next();
    return;
  }
  res.status(401).json({ statusCode: 401, message: 'Unauthorized' });
}
