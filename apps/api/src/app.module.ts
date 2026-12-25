import { Module } from '@nestjs/common';
import { JwtModule } from '@nestjs/jwt';
import { PrismaService } from './common/prisma.service';
import { RedisService } from './common/redis.service';
import { AuditService } from './common/audit.service';
import { getJwtAccessSecret } from './common/config';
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
import { DriveModule } from './drive/drive.module';
import { PqcModule } from './pqc/pqc.module';

@Module({
  imports: [
    DriveModule,
    PqcModule,
    JwtModule.registerAsync({
      global: true,
      useFactory: () => ({
        secret: getJwtAccessSecret(),
        signOptions: { expiresIn: (process.env.JWT_ACCESS_TTL || '15m') as any },
      }),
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
