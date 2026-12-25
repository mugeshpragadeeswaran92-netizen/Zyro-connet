import { Controller, Get } from '@nestjs/common';
import { ApiTags } from '@nestjs/swagger';
import { PrismaService } from '../common/prisma.service';
import { RedisService } from '../common/redis.service';

@ApiTags('Health & RTC Config')
@Controller()
export class HealthController {
  constructor(
    private readonly prisma: PrismaService,
    private readonly redis: RedisService,
  ) {}

  @Get('health')
  async check() {
    let dbOk = false;
    try {
      await this.prisma.$queryRaw`SELECT 1`;
      dbOk = true;
    } catch {
      dbOk = false;
    }
    const redisOk = await this.redis.isHealthy();
    return {
      status: dbOk ? 'ok' : 'degraded',
      service: 'zyro-connect-api',
      timestamp: new Date().toISOString(),
      database: dbOk ? 'connected' : 'disconnected',
      redis: redisOk ? 'connected' : 'fallback_memory',
    };
  }

  @Get('rtc/ice-servers')
  getIceServers() {
    const stunUrls = (process.env.STUN_URLS || 'stun:stun.l.google.com:19302')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    const iceServers: Array<{ urls: string | string[]; username?: string; credential?: string }> = [
      { urls: stunUrls },
    ];
    if (process.env.TURN_URL) {
      iceServers.push({
        urls: process.env.TURN_URL,
        username: process.env.TURN_USERNAME || undefined,
        credential: process.env.TURN_CREDENTIAL || undefined,
      });
    }
    return {
      iceServers,
      turnConfigured: Boolean(process.env.TURN_URL),
    };
  }
}
