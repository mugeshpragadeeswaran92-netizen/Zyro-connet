import { Injectable, OnModuleDestroy, Logger } from '@nestjs/common';
import Redis from 'ioredis';

@Injectable()
export class RedisService implements OnModuleDestroy {
  private readonly logger = new Logger(RedisService.name);
  private client: Redis | null = null;
  private memoryFallback = new Map<string, { value: string; expiresAt: number }>();

  constructor() {
    const url = process.env.REDIS_URL || 'redis://localhost:6379';
    try {
      this.client = new Redis(url, {
        maxRetriesPerRequest: 2,
        lazyConnect: true,
        retryStrategy: (times) => (times > 3 ? null : Math.min(times * 200, 1000)),
      });
      this.client.on('error', (err) => {
        this.logger.warn(`Redis unavailable (${err.message}); falling back to in-memory TTL store for dev.`);
      });
      this.client.connect().catch(() => {
        // Fallback stays active
      });
    } catch {
      this.client = null;
    }
  }

  async isHealthy(): Promise<boolean> {
    if (!this.client) return false;
    try {
      const res = await this.client.ping();
      return res === 'PONG';
    } catch {
      return false;
    }
  }

  async set(key: string, value: string, ttlSeconds?: number): Promise<void> {
    if (this.client && this.client.status === 'ready') {
      if (ttlSeconds) {
        await this.client.set(key, value, 'EX', ttlSeconds);
      } else {
        await this.client.set(key, value);
      }
      return;
    }
    this.memoryFallback.set(key, {
      value,
      expiresAt: ttlSeconds ? Date.now() + ttlSeconds * 1000 : Number.MAX_SAFE_INTEGER,
    });
  }

  async get(key: string): Promise<string | null> {
    if (this.client && this.client.status === 'ready') {
      return this.client.get(key);
    }
    const entry = this.memoryFallback.get(key);
    if (!entry) return null;
    if (Date.now() > entry.expiresAt) {
      this.memoryFallback.delete(key);
      return null;
    }
    return entry.value;
  }

  async incrWithExpiry(key: string, windowSeconds: number): Promise<number> {
    if (this.client && this.client.status === 'ready') {
      const count = await this.client.incr(key);
      if (count === 1) await this.client.expire(key, windowSeconds);
      return count;
    }
    const current = await this.get(key);
    const next = current ? parseInt(current, 10) + 1 : 1;
    await this.set(key, String(next), windowSeconds);
    return next;
  }

  async del(key: string): Promise<void> {
    if (this.client && this.client.status === 'ready') {
      await this.client.del(key);
      return;
    }
    this.memoryFallback.delete(key);
  }

  async sadd(key: string, member: string): Promise<void> {
    if (this.client && this.client.status === 'ready') {
      await this.client.sadd(key, member);
      return;
    }
    const existing = await this.get(key);
    const set = new Set<string>(existing ? JSON.parse(existing) : []);
    set.add(member);
    await this.set(key, JSON.stringify([...set]));
  }

  async srem(key: string, member: string): Promise<void> {
    if (this.client && this.client.status === 'ready') {
      await this.client.srem(key, member);
      return;
    }
    const existing = await this.get(key);
    const set = new Set<string>(existing ? JSON.parse(existing) : []);
    set.delete(member);
    await this.set(key, JSON.stringify([...set]));
  }

  async scard(key: string): Promise<number> {
    if (this.client && this.client.status === 'ready') {
      return this.client.scard(key);
    }
    const existing = await this.get(key);
    const set = new Set<string>(existing ? JSON.parse(existing) : []);
    return set.size;
  }

  async onModuleDestroy() {
    if (this.client) {
      await this.client.quit().catch(() => {});
    }
  }
}
