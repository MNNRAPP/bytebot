import { Logger } from '@nestjs/common';
import type { Server } from 'http';
import type { Socket } from 'net';
import { NestFactory } from '@nestjs/core';
import { AppModule } from './app.module';
import { createProxyMiddleware } from 'http-proxy-middleware';
import * as express from 'express';
import { json, urlencoded } from 'express';
import {
  DESKTOP_API_TOKEN_ENV,
  corsOriginCallback,
  isAuthorizedRequest,
  requireDesktopToken,
} from './auth/desktop-auth';

async function bootstrap() {
  const logger = new Logger('Bootstrap');
  if (!process.env[DESKTOP_API_TOKEN_ENV]) {
    logger.error(
      `${DESKTOP_API_TOKEN_ENV} is not set; every desktop API request will be rejected.`,
    );
  }

  const app = await NestFactory.create(AppModule);

  // Only the task UI origin may call the API from a browser.
  app.enableCors({
    origin: corsOriginCallback,
    methods: ['GET', 'POST'],
    allowedHeaders: ['Content-Type', 'Authorization', 'Accept'],
    credentials: true,
  });

  // Must be registered before any route, static handler, or proxy.
  app.use(requireDesktopToken);

  // Configure body parser with increased payload size limit (50MB)
  app.use(json({ limit: '50mb' }));
  app.use(urlencoded({ limit: '50mb', extended: true }));

  // ws stays false so the proxy never subscribes its own upgrade listener,
  // which would bypass the credential check below.
  const wsProxy = createProxyMiddleware({
    target: 'http://localhost:6080',
    ws: false,
    changeOrigin: true,
    pathRewrite: { '^/websockify': '/' },
  });
  app.use('/websockify', express.raw({ type: '*/*' }), wsProxy);
  const server: Server = await app.listen(9990);

  // Selective upgrade routing
  server.on('upgrade', (req, socket, head) => {
    if (req.url?.startsWith('/websockify')) {
      if (!isAuthorizedRequest(req)) {
        socket.end('HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n');
        return;
      }
      wsProxy.upgrade(req, socket as Socket, head);
    }
    // else let Socket.IO/Nest handle it by not hijacking the socket
  });
}
bootstrap();
