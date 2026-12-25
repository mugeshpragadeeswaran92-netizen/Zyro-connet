import {
  BadRequestException,
  Body,
  Controller,
  Delete,
  ForbiddenException,
  Get,
  NotFoundException,
  Param,
  Patch,
  Post,
  Query,
  UseGuards,
} from '@nestjs/common';
import { ApiBearerAuth, ApiTags } from '@nestjs/swagger';
import { ConversationType, MemberRole, StatusType } from '@prisma/client';
import { PrismaService } from '../common/prisma.service';
import { AuthUserPayload, CurrentUser, JwtAuthGuard } from '../common/auth.guards';

@ApiTags('Social: Statuses, Communities & Channels')
@ApiBearerAuth()
@UseGuards(JwtAuthGuard)
@Controller('social')
export class SocialController {
  constructor(private readonly prisma: PrismaService) {}

  private async assertCanViewStatus(statusId: string, userId: string) {
    const status = await this.prisma.statusUpdate.findUnique({ where: { id: statusId } });
    if (!status || status.expiresAt <= new Date()) {
      throw new NotFoundException('Status not found or expired.');
    }
    if (status.userId === userId) return status;
    if (status.visibility === 'ALL') return status;
    if (status.visibility === 'SELECTED' && status.visibleToIds.includes(userId)) return status;
    if (status.visibility === 'EXCLUDE' && !status.excludedIds.includes(userId)) return status;
    throw new ForbiddenException('You do not have permission to view this status.');
  }

  // --- Status / Stories (24h expiration + backend-enforced privacy) ---
  @Get('statuses')
  async listStatuses(@CurrentUser() user: AuthUserPayload) {
    const now = new Date();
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
    if (!body.content?.trim() && !body.mediaUrl) {
      throw new BadRequestException('Status content or mediaUrl is required.');
    }
    const vis = ['ALL', 'SELECTED', 'EXCLUDE'].includes(body.visibility || '') ? body.visibility! : 'ALL';
    const expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000);
    return this.prisma.statusUpdate.create({
      data: {
        userId: user.sub,
        type: body.type ?? StatusType.TEXT,
        content: (body.content || '').trim(),
        backgroundColor: body.backgroundColor ?? '#0A162E',
        mediaUrl: body.mediaUrl,
        visibility: vis,
        visibleToIds: body.visibleToIds ?? [],
        excludedIds: body.excludedIds ?? [],
        expiresAt,
      },
      include: { user: { select: { id: true, username: true, displayName: true, avatarUrl: true } } },
    });
  }

  @Post('statuses/:id/view')
  async viewStatus(@CurrentUser() user: AuthUserPayload, @Param('id') statusId: string) {
    await this.assertCanViewStatus(statusId, user.sub);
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
    await this.assertCanViewStatus(statusId, user.sub);
    if (!body.emoji?.trim()) throw new BadRequestException('emoji is required.');
    return this.prisma.statusReaction.upsert({
      where: { statusId_userId: { statusId, userId: user.sub } },
      update: { emoji: body.emoji.trim().slice(0, 8) },
      create: { statusId, userId: user.sub, emoji: body.emoji.trim().slice(0, 8) },
    });
  }

  @Delete('statuses/:id')
  async deleteStatus(@CurrentUser() user: AuthUserPayload, @Param('id') id: string) {
    const res = await this.prisma.statusUpdate.deleteMany({ where: { id, userId: user.sub } });
    if (res.count === 0) throw new NotFoundException('Status not found or not owned by you.');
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
    if (!body.name?.trim()) throw new BadRequestException('Community name is required.');
    return this.prisma.community.create({
      data: {
        name: body.name.trim(),
        description: body.description?.trim() ?? '',
        category: body.category ?? 'GENERAL',
        requireApproval: body.requireApproval ?? false,
        ownerId: user.sub,
        groups: {
          create: {
            type: ConversationType.COMMUNITY_ANNOUNCEMENT,
            title: `${body.name.trim()} Announcements`,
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

  @Post('communities/:id/join')
  async requestJoinCommunity(@CurrentUser() user: AuthUserPayload, @Param('id') communityId: string) {
    const community = await this.prisma.community.findUnique({
      where: { id: communityId },
      include: { groups: { where: { type: ConversationType.COMMUNITY_ANNOUNCEMENT }, take: 1 } },
    });
    if (!community) throw new NotFoundException('Community not found.');
    if (community.requireApproval) {
      return this.prisma.communityJoinRequest.upsert({
        where: { communityId_userId: { communityId, userId: user.sub } },
        update: { status: 'PENDING' },
        create: { communityId, userId: user.sub, status: 'PENDING' },
      });
    }
    const announcementGroup = community.groups[0];
    if (announcementGroup) {
      await this.prisma.conversationMember.upsert({
        where: { conversationId_userId: { conversationId: announcementGroup.id, userId: user.sub } },
        update: {},
        create: { conversationId: announcementGroup.id, userId: user.sub, role: MemberRole.MEMBER },
      });
    }
    return { joined: true, communityId };
  }

  @Get('communities/:id/join-requests')
  async listJoinRequests(@CurrentUser() user: AuthUserPayload, @Param('id') communityId: string) {
    const community = await this.prisma.community.findUnique({ where: { id: communityId } });
    if (!community || community.ownerId !== user.sub) {
      throw new ForbiddenException('Only the community owner can review join requests.');
    }
    return this.prisma.communityJoinRequest.findMany({ where: { communityId, status: 'PENDING' } });
  }

  @Patch('communities/:id/join-requests/:requestId')
  async reviewJoinRequest(
    @CurrentUser() user: AuthUserPayload,
    @Param('id') communityId: string,
    @Param('requestId') requestId: string,
    @Body() body: { status: 'APPROVED' | 'REJECTED' },
  ) {
    const community = await this.prisma.community.findUnique({
      where: { id: communityId },
      include: { groups: { where: { type: ConversationType.COMMUNITY_ANNOUNCEMENT }, take: 1 } },
    });
    if (!community || community.ownerId !== user.sub) {
      throw new ForbiddenException('Only the community owner can review join requests.');
    }
    const updated = await this.prisma.communityJoinRequest.update({
      where: { id: requestId },
      data: { status: body.status },
    });
    if (body.status === 'APPROVED' && community.groups[0]) {
      await this.prisma.conversationMember.upsert({
        where: { conversationId_userId: { conversationId: community.groups[0].id, userId: updated.userId } },
        update: {},
        create: { conversationId: community.groups[0].id, userId: updated.userId, role: MemberRole.MEMBER },
      });
    }
    return updated;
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
        posts: { orderBy: [{ isPinned: 'desc' }, { publishAt: 'desc' }], take: 10 },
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
    const cleanHandle = (body.handle || '').toLowerCase().replace(/[^a-z0-9_]/g, '');
    if (cleanHandle.length < 3) throw new BadRequestException('Channel handle must be at least 3 characters.');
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
    const channel = await this.prisma.channel.findUnique({ where: { id: channelId } });
    if (!channel) throw new NotFoundException('Channel not found.');
    if (channel.ownerId !== user.sub) {
      throw new ForbiddenException('Only the channel owner can publish posts.');
    }
    return this.prisma.channelPost.create({
      data: {
        channelId,
        content: body.content,
        isPinned: body.isPinned ?? false,
        publishAt: body.publishAt ? new Date(body.publishAt) : new Date(),
      },
    });
  }

  @Post('channels/posts/:postId/react')
  async reactChannelPost(
    @CurrentUser() _user: AuthUserPayload,
    @Param('postId') postId: string,
    @Body() body: { emoji: string },
  ) {
    const post = await this.prisma.channelPost.findUnique({ where: { id: postId } });
    if (!post) throw new NotFoundException('Channel post not found.');
    const reactions = { ...((post.reactions as Record<string, number>) || {}) };
    const key = (body.emoji || '').trim().slice(0, 8);
    if (!key) throw new BadRequestException('emoji is required.');
    reactions[key] = (reactions[key] || 0) + 1;
    return this.prisma.channelPost.update({ where: { id: postId }, data: { reactions } });
  }
}
