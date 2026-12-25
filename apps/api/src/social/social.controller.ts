import { Body, Controller, Delete, Get, Param, Post, Query, UseGuards } from '@nestjs/common';
import { ApiBearerAuth, ApiTags } from '@nestjs/swagger';
import { StatusType } from '@prisma/client';
import { PrismaService } from '../common/prisma.service';
import { AuthUserPayload, CurrentUser, JwtAuthGuard } from '../common/auth.guards';
import { ConversationType, MemberRole } from '@prisma/client';

@ApiTags('Social: Statuses, Communities & Channels')
@ApiBearerAuth()
@UseGuards(JwtAuthGuard)
@Controller('social')
export class SocialController {
  constructor(private readonly prisma: PrismaService) {}

  // --- Status / Stories (24h expiration) ---
  @Get('statuses')
  async listStatuses(@CurrentUser() user: AuthUserPayload) {
    const now = new Date();
    // Clean up expired statuses lazily on read (also safe to run in cron)
    await this.prisma.statusUpdate.deleteMany({ where: { expiresAt: { lte: now } } });

    return this.prisma.statusUpdate.findMany({
      where: {
        expiresAt: { gt: now },
        OR: [
          { userId: user.sub },
          { visibility: 'ALL' },
          { AND: [{ visibility: 'SELECTED' }, { visibleToIds: { has: user.sub } }] },
          { AND: [{ visibility: 'EXCLUDE' }, { NOT: { excludedIds: { has: user.sub } } }] },
        ],
      },
      include: {
        user: { select: { id: true, username: true, displayName: true, avatarUrl: true } },
        views: { include: { viewer: { select: { id: true, username: true, displayName: true } } } },
        reactions: true,
      },
      orderBy: { createdAt: 'desc' },
    });
  }

  @Post('statuses')
  async createStatus(
    @CurrentUser() user: AuthUserPayload,
    @Body()
    body: {
      type?: StatusType;
      content: string;
      backgroundColor?: string;
      mediaUrl?: string;
      visibility?: string;
      visibleToIds?: string[];
      excludedIds?: string[];
    },
  ) {
    const expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000);
    return this.prisma.statusUpdate.create({
      data: {
        userId: user.sub,
        type: body.type ?? StatusType.TEXT,
        content: body.content,
        backgroundColor: body.backgroundColor ?? '#0A162E',
        mediaUrl: body.mediaUrl,
        visibility: body.visibility ?? 'ALL',
        visibleToIds: body.visibleToIds ?? [],
        excludedIds: body.excludedIds ?? [],
        expiresAt,
      },
      include: { user: { select: { id: true, username: true, displayName: true, avatarUrl: true } } },
    });
  }

  @Post('statuses/:id/view')
  async viewStatus(@CurrentUser() user: AuthUserPayload, @Param('id') statusId: string) {
    return this.prisma.statusView.upsert({
      where: { statusId_viewerId: { statusId, viewerId: user.sub } },
      update: { viewedAt: new Date() },
      create: { statusId, viewerId: user.sub },
    });
  }

  @Post('statuses/:id/react')
  async reactStatus(
    @CurrentUser() user: AuthUserPayload,
    @Param('id') statusId: string,
    @Body() body: { emoji: string },
  ) {
    return this.prisma.statusReaction.upsert({
      where: { statusId_userId: { statusId, userId: user.sub } },
      update: { emoji: body.emoji },
      create: { statusId, userId: user.sub, emoji: body.emoji },
    });
  }

  @Delete('statuses/:id')
  async deleteStatus(@CurrentUser() user: AuthUserPayload, @Param('id') id: string) {
    await this.prisma.statusUpdate.deleteMany({ where: { id, userId: user.sub } });
    return { deleted: true };
  }

  // --- Communities ---
  @Get('communities')
  async listCommunities() {
    return this.prisma.community.findMany({
      include: {
        owner: { select: { id: true, username: true, displayName: true } },
        groups: { select: { id: true, title: true, type: true, _count: { select: { members: true } } } },
      },
      orderBy: { createdAt: 'desc' },
    });
  }

  @Post('communities')
  async createCommunity(
    @CurrentUser() user: AuthUserPayload,
    @Body() body: { name: string; description?: string; category?: string; requireApproval?: boolean },
  ) {
    return this.prisma.community.create({
      data: {
        name: body.name,
        description: body.description ?? '',
        category: body.category ?? 'GENERAL',
        requireApproval: body.requireApproval ?? false,
        ownerId: user.sub,
        groups: {
          create: {
            type: ConversationType.COMMUNITY_ANNOUNCEMENT,
            title: `${body.name} Announcements`,
            description: 'Central announcement group for community members.',
            adminOnlyMessaging: true,
            createdById: user.sub,
            members: { create: { userId: user.sub, role: MemberRole.OWNER } },
          },
        },
      },
      include: { groups: true },
    });
  }

  // --- Broadcast Channels (explicitly non-E2EE public feeds) ---
  @Get('channels')
  async listChannels(@CurrentUser() user: AuthUserPayload, @Query('q') q?: string) {
    const channels = await this.prisma.channel.findMany({
      where: q
        ? {
            OR: [
              { name: { contains: q, mode: 'insensitive' } },
              { handle: { contains: q, mode: 'insensitive' } },
              { category: { contains: q, mode: 'insensitive' } },
            ],
          }
        : {},
      include: {
        _count: { select: { followers: true, posts: true } },
        followers: { where: { userId: user.sub }, select: { id: true } },
        posts: { orderBy: [{ isPinned: 'desc' }, { publishAt: 'desc' }], take: 5 },
      },
      orderBy: { createdAt: 'desc' },
    });
    return channels.map((c) => ({
      ...c,
      isEncrypted: false,
      encryptionNotice: 'Public broadcast channel — content is NOT end-to-end encrypted.',
      isFollowing: c.followers.length > 0,
    }));
  }

  @Post('channels')
  async createChannel(
    @CurrentUser() user: AuthUserPayload,
    @Body() body: { handle: string; name: string; description?: string; category?: string; isPublic?: boolean },
  ) {
    const cleanHandle = body.handle.toLowerCase().replace(/[^a-z0-9_]/g, '');
    return this.prisma.channel.create({
      data: {
        handle: cleanHandle,
        name: body.name,
        description: body.description ?? '',
        category: body.category ?? 'TECH',
        isPublic: body.isPublic ?? true,
        ownerId: user.sub,
        followers: { create: { userId: user.sub } },
      },
    });
  }

  @Post('channels/:id/follow')
  async toggleFollow(@CurrentUser() user: AuthUserPayload, @Param('id') channelId: string) {
    const existing = await this.prisma.channelFollower.findUnique({
      where: { channelId_userId: { channelId, userId: user.sub } },
    });
    if (existing) {
      await this.prisma.channelFollower.delete({ where: { id: existing.id } });
      return { following: false };
    }
    await this.prisma.channelFollower.create({ data: { channelId, userId: user.sub } });
    return { following: true };
  }

  @Post('channels/:id/posts')
  async createChannelPost(
    @CurrentUser() user: AuthUserPayload,
    @Param('id') channelId: string,
    @Body() body: { content: string; isPinned?: boolean; publishAt?: string },
  ) {
    const channel = await this.prisma.channel.findFirst({ where: { id: channelId, ownerId: user.sub } });
    if (!channel) return { error: 'Only channel owner can publish posts' };
    return this.prisma.channelPost.create({
      data: {
        channelId,
        content: body.content,
        isPinned: body.isPinned ?? false,
        publishAt: body.publishAt ? new Date(body.publishAt) : new Date(),
      },
    });
  }
}
