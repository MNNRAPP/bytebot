import { NestFactory } from '@nestjs/core';
import { AppModule } from './app.module';
import { webcrypto } from 'crypto';
import { json, urlencoded } from 'express';
import { apiKeyMiddleware, corsOrigin } from './auth/api-key';

// Polyfill for crypto global (required by @nestjs/schedule)
if (!globalThis.crypto) {
  globalThis.crypto = webcrypto as any;
}

async function bootstrap() {
  console.log('Starting bytebot-agent application...');

  try {
    const app = await NestFactory.create(AppModule);

    // Configure body parser with increased payload size limit (50MB)
    app.use(json({ limit: '50mb' }));
    app.use(urlencoded({ limit: '50mb', extended: true }));

    // Set global prefix for all routes
    app.setGlobalPrefix('api');

    app.enableCors({
      origin: corsOrigin(),
      methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS', 'PATCH'],
    });

    if (!process.env.BYTEBOT_AGENT_API_KEY) {
      console.error(
        'BYTEBOT_AGENT_API_KEY is not set; every API request will be rejected.',
      );
    }
    app.use(apiKeyMiddleware);

    await app.listen(process.env.PORT ?? 9991);
  } catch (error) {
    console.error('Error starting application:', error);
  }
}
bootstrap();
