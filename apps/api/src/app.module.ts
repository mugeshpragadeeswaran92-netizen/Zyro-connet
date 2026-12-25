import { Module } from '@nestjs/common';
import { JwtModule } from '@nestjs/jwt';
import { PrismaService } from './common/prisma.service';
import { RedisService } from './common/redis.service';
import { AuditService } from './common/audit.service';
import { AuthService } from './auth/auth.service';
import { AuthController } from './auth/auth.controller';
import { UsersController } from './users/users.controller';
import { MessagingService } from './messaging/messaging.service';
import { MessagingController } from './messaging/messaging.controller';
import { RealtimeGateway } from './realtime/realtime.gateway';
import { SocialController } from './social/social.controller';
import { EcosystemController } from './ecosystem/ecosystem.controller';
import { AdminController } from './admin/admin.controller';
import { HealthController } from './health/health.controller';

@Module({
  imports: [
    JwtModule.register({
      global: true,
      secret: process.env.JWT_ACCESS_SECRET || 'dev_access_secret_zyro_connect_change_me',
      signOptions: { expiresIn: '15m' },
    }),
  ],
  controllers: [
    HealthController,
    AuthController,
    UsersController,
    MessagingController,
    SocialController,
    EcosystemController,
    AdminController,
  ],
  providers: [
    PrismaService,
    RedisService,
    AuditService,
    AuthService,
    MessagingService,
    RealtimeGateway,
  ],
})
export class AppModule {}
