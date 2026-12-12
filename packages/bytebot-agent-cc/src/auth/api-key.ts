import { createHash, timingSafeEqual } from 'crypto';
import type { NextFunction, Request, Response } from 'express';
import type { Socket } from 'socket.io';

function digest(value: string): Buffer {
  return createHash('sha256').update(value).digest();
}

/**
 * Returns true only when BYTEBOT_AGENT_API_KEY is configured and `presented`
 * matches it. An unset key rejects every caller.
 */
export function isValidApiKey(presented: unknown): boolean {
  const expected = process.env.BYTEBOT_AGENT_API_KEY;
  if (!expected || typeof presented !== 'string' || !presented) {
    return false;
  }
  return timingSafeEqual(digest(presented), digest(expected));
}

export function bearerToken(header: unknown): string | undefined {
  if (typeof header !== 'string') {
    return undefined;
  }
  const match = /^Bearer\s+(.+)$/i.exec(header.trim());
  return match ? match[1].trim() : undefined;
}

export function apiKeyMiddleware(
  req: Request,
  res: Response,
  next: NextFunction,
): void {
  if (req.method === 'OPTIONS') {
    res.sendStatus(204);
    return;
  }
  if (!isValidApiKey(bearerToken(req.headers.authorization))) {
    res.status(401).json({ statusCode: 401, message: 'Unauthorized' });
    return;
  }
  next();
}

export function socketApiKeyMiddleware(
  socket: Socket,
  next: (err?: Error) => void,
): void {
  const auth = socket.handshake.auth as { token?: unknown } | undefined;
  const token =
    auth?.token || bearerToken(socket.handshake.headers.authorization);
  if (!isValidApiKey(token)) {
    next(new Error('Unauthorized'));
    return;
  }
  next();
}

export function corsOrigin(): string | false {
  return process.env.BYTEBOT_UI_ORIGIN || false;
}
