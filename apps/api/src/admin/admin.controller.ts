import { Body, Controller, Get, Param, Patch, Post, UseGuards } from '@nestjs/common';
import { ApiBearerAuth, ApiTags } from '@nestjs/swagger';
import { AdminRole, BusinessVerificationStatus, ReportStatus } from '@prisma/client';
import { PrismaService } from '../common/prisma.service';
import { RedisService } from '../common/redis.service';
import { AuditService } from '../common/audit.service';
import { AuthUserPayload, CurrentUser, JwtAuthGuard, RequireMfa, Roles, RolesGuard } from '../common/auth.guards';

const ADMIN_ROLES = [
  AdminRole.SUPER_ADMIN,
  AdminRole.SECURITY_ADMIN,
  AdminRole.MODERATION_ADMIN,
  AdminRole.SUPPORT_AGENT,
  AdminRole.BUSINESS_VERIFICATION_ADMIN,
  AdminRole.READ_ONLY_ANALYST,
];

@ApiTags('Master Administration Portal (No E2EE Plaintext Access)')
@ApiBearerAuth()
@UseGuards(JwtAuthGuard, RolesGuard)
@Roles(...ADMIN_ROLES)
@RequireMfa()
@Controller('admin')
export class AdminController {
  constructor(
    private readonly prisma: PrismaService,
    private readonly redis: RedisService,
    private readonly audit: AuditService,
  ) {}

  @Get('metrics')
  async getMetrics() {
    const dayAgo = new Date(Date.now() - 24 * 60 * 60 * 1000);
    const monthAgo = new Date(Date.now() - 30 * 24 * 60 * 60 * 1000);

    const [
      totalUsers,
      dailyActiveUsers,
      monthlyActiveUsers,
      totalMessages,
      totalConversations,
      totalGroups,
      totalCalls,
      openReports,
      pendingBusinesses,
      totalChannels,
      totalCommunities,
      totalStatuses,
      storageAgg,
      onlineCount,
      redisHealthy,
    ] = await Promise.all([
      this.prisma.user.count({ where: { deletedAt: null } }),
      this.prisma.user.count({ where: { lastSeenAt: { gte: dayAgo }, deletedAt: null } }),
      this.prisma.user.count({ where: { lastSeenAt: { gte: monthAgo }, deletedAt: null } }),
      this.prisma.message.count(),
      this.prisma.conversation.count(),
      this.prisma.conversation.count({ where: { type: 'GROUP' } }),
      this.prisma.call.count(),
      this.prisma.report.count({ where: { status: ReportStatus.OPEN } }),
      this.prisma.businessProfile.count({ where: { verificationStatus: BusinessVerificationStatus.PENDING } }),
      this.prisma.channel.count(),
      this.prisma.community.count(),
      this.prisma.statusUpdate.count({ where: { expiresAt: { gt: new Date() } } }),
      this.prisma.mediaAttachment.aggregate({ _sum: { sizeBytes: true } }),
      this.redis.scard('online_users'),
      this.redis.isHealthy(),
    ]);

    return {
      totalUsers,
      dailyActiveUsers,
      monthlyActiveUsers,
      onlineUsers: onlineCount,
      aggregateMessageVolume: totalMessages,
      totalConversations,
      totalGroups,
      totalCalls,
      openReports,
      pendingBusinessVerifications: pendingBusinesses,
      totalChannels,
      totalCommunities,
      activeStatuses: totalStatuses,
      storageBytesUsed: storageAgg._sum.sizeBytes ?? 0,
      infrastructure: {
        database: 'healthy',
        redis: redisHealthy ? 'healthy' : 'in_memory_fallback',
        e2eePrivacyNotice:
          'Administrators cannot access private message plaintext, decryption keys, or private media content.',
      },
    };
  }

  @Get('users')
  async listUsers() {
    return this.prisma.user.findMany({
      orderBy: { createdAt: 'desc' },
      take: 100,
      select: {
        id: true,
        username: true,
        displayName: true,
        email: true,
        role: true,
        accountMode: true,
        isSuspended: true,
        isOnline: true,
        lastSeenAt: true,
        createdAt: true,
        _count: { select: { devices: true, memberships: true } },
      },
    });
  }

  @Roles(AdminRole.SUPER_ADMIN, AdminRole.MODERATION_ADMIN, AdminRole.SECURITY_ADMIN)
  @Patch('users/:id/suspend')
  async setSuspended(
    @CurrentUser() actor: AuthUserPayload,
    @Param('id') id: string,
    @Body() body: { isSuspended: boolean },
  ) {
    const updated = await this.prisma.user.update({
      where: { id },
      data: { isSuspended: body.isSuspended },
      select: { id: true, username: true, isSuspended: true },
    });
    await this.audit.log({
      actorId: actor.sub,
      action: body.isSuspended ? 'USER_SUSPENDED' : 'USER_UNSUSPENDED',
      entityType: 'User',
      entityId: id,
    });
    return updated;
  }

  @Get('reports')
  async listReports() {
    return this.prisma.report.findMany({
      orderBy: { createdAt: 'desc' },
      include: {
        reporter: { select: { id: true, username: true } },
        reportedUser: { select: { id: true, username: true } },
      },
      take: 100,
    });
  }

  @Roles(AdminRole.SUPER_ADMIN, AdminRole.MODERATION_ADMIN)
  @Patch('reports/:id')
  async resolveReport(
    @CurrentUser() actor: AuthUserPayload,
    @Param('id') id: string,
    @Body() body: { status: ReportStatus; resolutionNote?: string },
  ) {
    const updated = await this.prisma.report.update({
      where: { id },
      data: { status: body.status, resolutionNote: body.resolutionNote },
    });
    await this.audit.log({
      actorId: actor.sub,
      action: 'REPORT_UPDATED',
      entityType: 'Report',
      entityId: id,
      metadata: { status: body.status },
    });
    return updated;
  }

  @Get('businesses')
  async listBusinesses() {
    return this.prisma.businessProfile.findMany({
      include: { user: { select: { id: true, username: true, displayName: true } }, _count: { select: { products: true } } },
      orderBy: { createdAt: 'desc' },
    });
  }

  @Roles(AdminRole.SUPER_ADMIN, AdminRole.BUSINESS_VERIFICATION_ADMIN)
  @Patch('businesses/:id/verify')
  async verifyBusiness(
    @CurrentUser() actor: AuthUserPayload,
    @Param('id') id: string,
    @Body() body: { status: BusinessVerificationStatus },
  ) {
    const updated = await this.prisma.businessProfile.update({
      where: { id },
      data: { verificationStatus: body.status },
    });
    await this.audit.log({
      actorId: actor.sub,
      action: 'BUSINESS_VERIFICATION_UPDATED',
      entityType: 'BusinessProfile',
      entityId: id,
      metadata: { status: body.status },
    });
    return updated;
  }

  @Get('feature-flags')
  async listFlags() {
    return this.prisma.featureFlag.findMany({ orderBy: { key: 'asc' } });
  }

  @Roles(AdminRole.SUPER_ADMIN, AdminRole.SECURITY_ADMIN)
  @Patch('feature-flags/:key')
  async toggleFlag(
    @CurrentUser() actor: AuthUserPayload,
    @Param('key') key: string,
    @Body() body: { enabled: boolean },
  ) {
    const updated = await this.prisma.featureFlag.update({ where: { key }, data: { enabled: body.enabled } });
    await this.audit.log({
      actorId: actor.sub,
      action: 'FEATURE_FLAG_TOGGLED',
      entityType: 'FeatureFlag',
      entityId: key,
      metadata: { enabled: body.enabled },
    });
    return updated;
  }

  @Get('audit-logs')
  async listAuditLogs() {
    return this.prisma.auditLog.findMany({
      orderBy: { createdAt: 'desc' },
      take: 100,
      include: { actor: { select: { id: true, username: true, role: true } } },
    });
  }

  @Get('suspicious-activity')
  async listSuspiciousActivity() {
    const [lockedUsers, failedLogins] = await Promise.all([
      this.prisma.user.findMany({
        where: { OR: [{ failedLoginAttempts: { gte: 3 } }, { lockedUntil: { gt: new Date() } }] },
        select: { id: true, username: true, failedLoginAttempts: true, lockedUntil: true, isSuspended: true },
        take: 50,
      }),
      this.prisma.auditLog.findMany({
        where: { action: { in: ['PASSWORD_LOGIN_FAILED', 'ACCOUNT_LOCKED_BRUTE_FORCE'] } },
        orderBy: { createdAt: 'desc' },
        take: 50,
      }),
    ]);
    return { lockedUsers, failedLogins };
  }

  @Get('announcements')
  async listAnnouncements() {
    return this.prisma.systemAnnouncement.findMany({ orderBy: { createdAt: 'desc' }, take: 50 });
  }

  @Roles(AdminRole.SUPER_ADMIN, AdminRole.SECURITY_ADMIN)
  @Post('announcements')
  async createAnnouncement(
    @CurrentUser() actor: AuthUserPayload,
    @Body() body: { title: string; body: string; severity?: string },
  ) {
    const created = await this.prisma.systemAnnouncement.create({
      data: {
        title: body.title,
        body: body.body,
        severity: body.severity || 'INFO',
        createdBy: actor.sub,
      },
    });
    await this.audit.log({
      actorId: actor.sub,
      action: 'ANNOUNCEMENT_PUBLISHED',
      entityType: 'SystemAnnouncement',
      entityId: created.id,
    });
    return created;
  }

  @Get('groups')
  async listGroupsMetadata() {
    return this.prisma.conversation.findMany({
      where: { type: 'GROUP', deletedAt: null },
      select: {
        id: true,
        title: true,
        groupEpoch: true,
        adminOnlyMessaging: true,
        createdAt: true,
        _count: { select: { members: true, messages: true } },
      },
      orderBy: { updatedAt: 'desc' },
      take: 100,
    });
  }
}
