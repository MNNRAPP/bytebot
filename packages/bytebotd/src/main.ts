import { NestFactory } from '@nestjs/core';
import { AppModule } from './app.module';
import { createProxyMiddleware } from 'http-proxy-middleware';
import * as express from 'express';
import { json, urlencoded } from 'express';
import { IncomingMessage } from 'http';
import { timingSafeEqual } from 'crypto';

// Shared per-deployment secret guarding the desktop. When unset, every
// /websockify request is refused.
const BYTEBOT_VNC_PASSWORD = process.env.BYTEBOT_VNC_PASSWORD || '';

function isDesktopAuthorized(req: IncomingMessage): boolean {
  if (!BYTEBOT_VNC_PASSWORD) return false;
  const presented = Buffer.from(req.headers.authorization || '');
  const expected = Buffer.from(
    `Basic ${Buffer.from(`bytebot:${BYTEBOT_VNC_PASSWORD}`).toString('base64')}`,
  );
  return (
    presented.length === expected.length &&
    timingSafeEqual(presented, expected)
  );
}

async function bootstrap() {
  const app = await NestFactory.create(AppModule);

  // Configure body parser with increased payload size limit (50MB)
  app.use(json({ limit: '50mb' }));
  app.use(urlencoded({ limit: '50mb', extended: true }));

  // Enable CORS
  app.enableCors({
    origin: '*',
    methods: ['GET', 'POST'],
    credentials: true,
  });

  // ws stays false so the middleware never registers its own ungated upgrade
  // listener; upgrades are forwarded only from the authorized handler below.
  const wsProxy = createProxyMiddleware({
    target: 'http://localhost:6080',
    ws: false,
    changeOrigin: true,
    pathRewrite: { '^/websockify': '/' },
  });
  app.use(
    '/websockify',
    (
      req: express.Request,
      res: express.Response,
      nextFn: express.NextFunction,
    ) => {
      if (!isDesktopAuthorized(req)) {
        res.status(401).end();
        return;
      }
      nextFn();
    },
    express.raw({ type: '*/*' }),
    wsProxy,
  );
  const server = await app.listen(9990);

  // Selective upgrade routing
  server.on('upgrade', (req, socket, head) => {
    if (req.url?.startsWith('/websockify')) {
      if (!isDesktopAuthorized(req)) {
        socket.end('HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n');
        return;
      }
      wsProxy.upgrade(req, socket, head);
    }
    // else let Socket.IO/Nest handle it by not hijacking the socket
  });
}
bootstrap();
