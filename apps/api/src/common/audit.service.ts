import { Injectable } from '@nestjs/common';
import * as crypto from 'crypto';
import { PrismaService } from './prisma.service';

@Injectable()
export class AuditService {
  constructor(private readonly prisma: PrismaService) {}

  async log(params: {
    actorId?: string;
    action: string;
    entityType: string;
    entityId?: string;
    metadata?: Record<string, unknown>;
  }) {
    const latest = await this.prisma.auditLog.findFirst({
      orderBy: { createdAt: 'desc' },
      select: { entryHash: true },
    });
    const prevHash = latest?.entryHash ?? null;
    const payload = JSON.stringify({
      prevHash,
      actorId: params.actorId ?? null,
      action: params.action,
      entityType: params.entityType,
      entityId: params.entityId ?? null,
      metadata: params.metadata ?? {},
      ts: new Date().toISOString(),
    });
    const entryHash = crypto.createHash('sha256').update(payload).digest('hex');

    return this.prisma.auditLog.create({
      data: {
        actorId: params.actorId ?? null,
        action: params.action,
        entityType: params.entityType,
        entityId: params.entityId ?? null,
        metadata: (params.metadata ?? {}) as any,
        prevHash,
        entryHash,
      },
    });
  }
}
