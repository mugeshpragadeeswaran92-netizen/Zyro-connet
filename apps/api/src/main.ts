import 'dotenv/config';
import { NestFactory } from '@nestjs/core';
import { ValidationPipe } from '@nestjs/common';
import { DocumentBuilder, SwaggerModule } from '@nestjs/swagger';
import helmet from 'helmet';
import cookieParser from 'cookie-parser';
import { AppModule } from './app.module';
import { assertSecurityConfig, isOriginAllowed, isProduction } from './common/config';
import { GlobalExceptionFilter } from './common/http-security';

async function bootstrap() {
  // Refuse to start in production when required secrets or CORS allowlist are missing/weak
  assertSecurityConfig();

  const app = await NestFactory.create(AppModule);
  app.useGlobalFilters(new GlobalExceptionFilter());

  app.use(helmet({ crossOriginResourcePolicy: { policy: 'cross-origin' } }));
  app.use(cookieParser());
  app.enableCors({
    origin: (origin, callback) => {
      if (isOriginAllowed(origin)) {
        callback(null, true);
      } else {
        callback(new Error(`Origin ${origin} not allowed by CORS policy`), false);
      }
    },
    credentials: true,
  });

  app.useGlobalPipes(
    new ValidationPipe({
      whitelist: true,
      forbidNonWhitelisted: true,
      transform: true,
    }),
  );

  app.setGlobalPrefix('api', { exclude: ['health'] });

  if (!isProduction() || process.env.ENABLE_SWAGGER === 'true') {
    const swaggerConfig = new DocumentBuilder()
      .setTitle('ZYRO Connect API')
      .setDescription(
        'Connect Beyond Boundaries. REST API for ZYRO Connect messaging, E2EE key bundles, sender-key group envelopes, WebRTC signaling, communities, channels, student/business modes, ZYRO AI consent layer, and MFA-protected Master Administration.',
      )
      .setVersion('0.2.0-phase1')
      .addBearerAuth()
      .build();
    const document = SwaggerModule.createDocument(app, swaggerConfig);
    SwaggerModule.setup('api/docs', app, document);
  }

  const port = parseInt(process.env.PORT || '4000', 10);
  await app.listen(port);
  console.log(`🚀 ZYRO Connect API v0.2-phase1 listening on http://localhost:${port}`);
}

bootstrap().catch((err) => {
  console.error('❌ ZYRO Connect API failed to start:', err?.message || err);
  process.exit(1);
});
