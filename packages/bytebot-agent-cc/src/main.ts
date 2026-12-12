import { NestFactory } from '@nestjs/core';
import { AppModule } from './app.module';
import { webcrypto } from 'crypto';
import { json, urlencoded } from 'express';
import { API_TOKEN_ENV, requireApiToken } from './auth/api-token';

// Polyfill for crypto global (required by @nestjs/schedule)
if (!globalThis.crypto) {
  globalThis.crypto = webcrypto as any;
}

async function bootstrap() {
  console.log('Starting bytebot-agent application...');

  try {
    const app = await NestFactory.create(AppModule);

    if (!process.env[API_TOKEN_ENV]) {
      console.warn(
        `${API_TOKEN_ENV} is not set; every API and websocket request will be rejected.`,
      );
    }

    // CORS is intentionally not enabled: browsers reach this service only
    // through the UI server, which authenticates the user and adds the token.
    app.use(requireApiToken);

    // Configure body parser with increased payload size limit (50MB)
    app.use(json({ limit: '50mb' }));
    app.use(urlencoded({ limit: '50mb', extended: true }));

    // Set global prefix for all routes
    app.setGlobalPrefix('api');

    await app.listen(process.env.PORT ?? 9991);
  } catch (error) {
    console.error('Error starting application:', error);
  }
}
bootstrap();
