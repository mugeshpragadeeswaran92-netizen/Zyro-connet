import {
  BadRequestException,
  ForbiddenException,
  Injectable,
  NotFoundException,
} from '@nestjs/common';
import { ConversationType, MemberRole, MessageType, ReceiptStatus } from '@prisma/client';
import { PrismaService } from '../common/prisma.service';
import * as crypto from 'crypto';

@Injectable()
export class MessagingService {
  constructor(private readonly prisma: PrismaService) {}

  async listConversations(userId: string) {
    const memberships = await this.prisma.conversationMember.findMany({
      where: { userId },
      include: {
        conversation: {
          include: {
            members: {
              include: {
                user: {
                  select: {
                    id: true,
                    username: true,
                    displayName: true,
                    bio: true,
                    avatarUrl: true,
                    isOnline: true,
                    lastSeenAt: true,
                    accountMode: true,
                    devices: {
                      where: { isRevoked: false },
                      select: { id: true, deviceName: true, identityKeyPub: true },
                    },
                  },
                },
              },
            },
            messages: {
              orderBy: { createdAt: 'desc' },
              take: 1,
              include: {
                reactions: true,
                receipts: true,
              },
            },
            polls: { include: { options: { include: { votes: true } } }, orderBy: { createdAt: 'desc' }, take: 5 },
            events: { orderBy: { startsAt: 'asc' }, take: 5 },
          },
        },
      },
      orderBy: { conversation: { updatedAt: 'desc' } },
    });

    const enriched = await Promise.all(
      memberships.map(async (m) => {
        const unreadCount = await this.prisma.message.count({
          where: {
            conversationId: m.conversationId,
            senderId: { not: userId },
            deletedForEveryone: false,
            ...(m.lastReadAt ? { createdAt: { gt: m.lastReadAt } } : {}),
          },
        });
        return {
          ...m.conversation,
          membership: {
            role: m.role,
            isMuted: m.isMuted,
            isArchived: m.isArchived,
            isLocked: m.isLocked,
            wallpaper: m.wallpaper,
            label: m.label,
            lastReadAt: m.lastReadAt,
          },
          unreadCount,
          lastMessage: m.conversation.messages[0] ?? null,
        };
      }),
    );

    return enriched;
  }

  async createDirectConversation(userId: string, targetUserId: string) {
    if (userId === targetUserId) throw new BadRequestException('Cannot create a direct chat with yourself.');

    // Check blocking
    const blocked = await this.prisma.blockedUser.findFirst({
      where: {
        OR: [
          { blockerId: userId, blockedId: targetUserId },
          { blockerId: targetUserId, blockedId: userId },
        ],
      },
    });
    if (blocked) throw new ForbiddenException('Cannot message this user due to block settings.');

    const target = await this.prisma.user.findUnique({ where: { id: targetUserId } });
    if (!target || target.deletedAt) throw new NotFoundException('Target user not found.');

    const directKey = [userId, targetUserId].sort().join(':');
    const existing = await this.prisma.conversation.findUnique({
      where: { directKey },
      include: {
        members: {
          include: {
            user: {
              select: {
                id: true,
                username: true,
                displayName: true,
                avatarUrl: true,
                isOnline: true,
                lastSeenAt: true,
                devices: { where: { isRevoked: false }, select: { id: true, deviceName: true, identityKeyPub: true } },
              },
            },
          },
        },
      },
    });
    if (existing) return existing;

    return this.prisma.conversation.create({
      data: {
        type: ConversationType.DIRECT,
        directKey,
        createdById: userId,
        members: {
          create: [
            { userId, role: MemberRole.MEMBER },
            { userId: targetUserId, role: MemberRole.MEMBER },
          ],
        },
      },
      include: {
        members: {
          include: {
            user: {
              select: {
                id: true,
                username: true,
                displayName: true,
                avatarUrl: true,
                isOnline: true,
                lastSeenAt: true,
                devices: { where: { isRevoked: false }, select: { id: true, deviceName: true, identityKeyPub: true } },
              },
            },
          },
        },
      },
    });
  }

  async createGroup(params: {
    ownerId: string;
    title: string;
    description?: string;
    memberIds: string[];
    adminOnlyMessaging?: boolean;
    communityId?: string;
    disappearingSeconds?: number;
  }) {
    const uniqueMembers = Array.from(new Set([params.ownerId, ...params.memberIds]));
    return this.prisma.conversation.create({
      data: {
        type: params.communityId ? ConversationType.COMMUNITY_ANNOUNCEMENT : ConversationType.GROUP,
        title: params.title.trim(),
        description: params.description?.trim() || '',
        inviteCode: crypto.randomBytes(8).toString('base64url'),
        adminOnlyMessaging: params.adminOnlyMessaging ?? false,
        disappearingSeconds: params.disappearingSeconds ?? 0,
        communityId: params.communityId || null,
        createdById: params.ownerId,
        members: {
          create: uniqueMembers.map((uid) => ({
            userId: uid,
            role: uid === params.ownerId ? MemberRole.OWNER : MemberRole.MEMBER,
          })),
        },
      },
      include: {
        members: {
          include: {
            user: { select: { id: true, username: true, displayName: true, avatarUrl: true, isOnline: true } },
          },
        },
      },
    });
  }

  async assertMember(conversationId: string, userId: string) {
    const member = await this.prisma.conversationMember.findUnique({
      where: { conversationId_userId: { conversationId, userId } },
      include: { conversation: true },
    });
    if (!member) throw new ForbiddenException('You are not a member of this conversation.');
    return member;
  }

  async getMessages(conversationId: string, userId: string, limit = 50, before?: string) {
    await this.assertMember(conversationId, userId);

    // Filter out expired disappearing messages
    const now = new Date();
    const messages = await this.prisma.message.findMany({
      where: {
        conversationId,
        NOT: { deletedForUserIds: { has: userId } },
        OR: [{ expiresAt: null }, { expiresAt: { gt: now } }],
        ...(before ? { createdAt: { lt: new Date(before) } } : {}),
      },
      include: {
        sender: { select: { id: true, username: true, displayName: true, avatarUrl: true } },
        reactions: true,
        receipts: true,
        attachments: true,
        starredBy: { where: { userId }, select: { id: true } },
      },
      orderBy: { createdAt: 'desc' },
      take: Math.min(Math.max(limit, 1), 100),
    });

    return messages.reverse();
  }

  /**
   * Sends a message with strict idempotency on (conversationId, senderId, clientMessageId).
   * For E2EE conversations, server only stores ciphertext, IV, and key wraps — never plaintext!
   */
  async sendMessage(params: {
    conversationId: string;
    senderId: string;
    senderDeviceId?: string;
    clientMessageId: string;
    type?: MessageType;
    isEncrypted?: boolean;
    protocol?: string;
    ciphertext?: string;
    iv?: string;
    keyWrapsJson?: string;
    plaintextContent?: string;
    replyToMessageId?: string;
    forwardedFromId?: string;
    isViewOnce?: boolean;
  }) {
    const membership = await this.assertMember(params.conversationId, params.senderId);
    const conv = membership.conversation;

    if (
      conv.adminOnlyMessaging &&
      membership.role === MemberRole.MEMBER &&
      conv.type !== ConversationType.DIRECT
    ) {
      throw new ForbiddenException('Only group administrators can send messages in this conversation.');
    }

    // Idempotency check to prevent duplicate messages on reconnect retry
    const existing = await this.prisma.message.findUnique({
      where: {
        conversationId_senderId_clientMessageId: {
          conversationId: params.conversationId,
          senderId: params.senderId,
          clientMessageId: params.clientMessageId,
        },
      },
      include: {
        sender: { select: { id: true, username: true, displayName: true, avatarUrl: true } },
        reactions: true,
        receipts: true,
      },
    });
    if (existing) return existing;

    const isEncrypted = conv.type === ConversationType.CHANNEL ? false : (params.isEncrypted ?? true);
    if (isEncrypted && (!params.ciphertext || !params.iv)) {
      throw new BadRequestException('Encrypted messages must provide ciphertext and iv.');
    }

    const expiresAt =
      conv.disappearingSeconds > 0 ? new Date(Date.now() + conv.disappearingSeconds * 1000) : null;

    const message = await this.prisma.message.create({
      data: {
        conversationId: params.conversationId,
        senderId: params.senderId,
        senderDeviceId: params.senderDeviceId,
        clientMessageId: params.clientMessageId,
        type: params.type ?? MessageType.TEXT,
        isEncrypted,
        protocol: params.protocol || 'e2ee-ecdh-p256-aes256gcm-v1',
        ciphertext: isEncrypted ? params.ciphertext : null,
        iv: isEncrypted ? params.iv : null,
        keyWrapsJson: isEncrypted ? params.keyWrapsJson : null,
        plaintextContent: isEncrypted ? null : params.plaintextContent ?? null,
        replyToMessageId: params.replyToMessageId,
        forwardedFromId: params.forwardedFromId,
        isViewOnce: params.isViewOnce ?? false,
        expiresAt,
      },
      include: {
        sender: { select: { id: true, username: true, displayName: true, avatarUrl: true } },
        reactions: true,
        receipts: true,
      },
    });

    await this.prisma.conversation.update({
      where: { id: params.conversationId },
      data: { updatedAt: new Date() },
    });

    // Privacy-preserving notifications (no private message plaintext!)
    const otherMembers = await this.prisma.conversationMember.findMany({
      where: { conversationId: params.conversationId, userId: { not: params.senderId }, isMuted: false },
      select: { userId: true },
    });
    if (otherMembers.length > 0) {
      await this.prisma.notification.createMany({
        data: otherMembers.map((m) => ({
          userId: m.userId,
          type: 'MESSAGE',
          title: conv.title ? `${conv.title}` : message.sender.displayName,
          body: 'New encrypted message',
        })),
      });
    }

    return message;
  }

  async editMessage(messageId: string, userId: string, ciphertext: string, iv: string) {
    const msg = await this.prisma.message.findUnique({ where: { id: messageId } });
    if (!msg || msg.senderId !== userId) throw new ForbiddenException('Cannot edit this message.');
    if (msg.deletedForEveryone) throw new BadRequestException('Cannot edit a deleted message.');

    return this.prisma.message.update({
      where: { id: messageId },
      data: { ciphertext, iv, editedAt: new Date() },
      include: { reactions: true, receipts: true, sender: { select: { id: true, username: true, displayName: true } } },
    });
  }

  async deleteMessage(messageId: string, userId: string, forEveryone: boolean) {
    const msg = await this.prisma.message.findUnique({ where: { id: messageId } });
    if (!msg) throw new NotFoundException('Message not found.');
    await this.assertMember(msg.conversationId, userId);

    if (forEveryone) {
      if (msg.senderId !== userId) throw new ForbiddenException('Only sender can delete for everyone.');
      return this.prisma.message.update({
        where: { id: messageId },
        data: { deletedForEveryone: true, ciphertext: null, iv: null, plaintextContent: null },
      });
    }

    const updatedIds = Array.from(new Set([...msg.deletedForUserIds, userId]));
    return this.prisma.message.update({
      where: { id: messageId },
      data: { deletedForUserIds: updatedIds },
    });
  }

  async toggleReaction(messageId: string, userId: string, emoji: string) {
    const msg = await this.prisma.message.findUnique({ where: { id: messageId } });
    if (!msg) throw new NotFoundException('Message not found.');
    await this.assertMember(msg.conversationId, userId);

    const existing = await this.prisma.messageReaction.findUnique({
      where: { messageId_userId_emoji: { messageId, userId, emoji } },
    });
    if (existing) {
      await this.prisma.messageReaction.delete({ where: { id: existing.id } });
    } else {
      await this.prisma.messageReaction.create({ data: { messageId, userId, emoji } });
    }
    return this.prisma.messageReaction.findMany({ where: { messageId } });
  }

  async toggleStar(messageId: string, userId: string) {
    const msg = await this.prisma.message.findUnique({ where: { id: messageId } });
    if (!msg) throw new NotFoundException('Message not found.');
    await this.assertMember(msg.conversationId, userId);

    const existing = await this.prisma.starredMessage.findUnique({
      where: { userId_messageId: { userId, messageId } },
    });
    if (existing) {
      await this.prisma.starredMessage.delete({ where: { id: existing.id } });
      return { starred: false };
    }
    await this.prisma.starredMessage.create({ data: { userId, messageId } });
    return { starred: true };
  }

  async togglePin(messageId: string, userId: string) {
    const msg = await this.prisma.message.findUnique({ where: { id: messageId } });
    if (!msg) throw new NotFoundException('Message not found.');
    await this.assertMember(msg.conversationId, userId);
    return this.prisma.message.update({
      where: { id: messageId },
      data: { isPinned: !msg.isPinned },
    });
  }

  async markRead(conversationId: string, userId: string, messageIds?: string[]) {
    await this.assertMember(conversationId, userId);
    await this.prisma.conversationMember.update({
      where: { conversationId_userId: { conversationId, userId } },
      data: { lastReadAt: new Date() },
    });

    const targets = messageIds?.length
      ? messageIds
      : (
          await this.prisma.message.findMany({
            where: { conversationId, senderId: { not: userId } },
            select: { id: true },
            orderBy: { createdAt: 'desc' },
            take: 50,
          })
        ).map((m) => m.id);

    for (const mid of targets) {
      await this.prisma.messageReceipt.upsert({
        where: { messageId_userId: { messageId: mid, userId } },
        update: { status: ReceiptStatus.READ },
        create: { messageId: mid, userId, status: ReceiptStatus.READ },
      });
    }
    return { readCount: targets.length };
  }

  async updateMemberPrefs(
    conversationId: string,
    userId: string,
    prefs: { isMuted?: boolean; isArchived?: boolean; isLocked?: boolean; wallpaper?: string; label?: string },
  ) {
    await this.assertMember(conversationId, userId);
    return this.prisma.conversationMember.update({
      where: { conversationId_userId: { conversationId, userId } },
      data: prefs,
    });
  }

  async updateGroupSettings(
    conversationId: string,
    userId: string,
    settings: { title?: string; description?: string; adminOnlyMessaging?: boolean; disappearingSeconds?: number },
  ) {
    const member = await this.assertMember(conversationId, userId);
    if (member.role === MemberRole.MEMBER && member.conversation.type !== ConversationType.DIRECT) {
      throw new ForbiddenException('Admin role required.');
    }
    return this.prisma.conversation.update({
      where: { id: conversationId },
      data: settings,
    });
  }

  async createPoll(conversationId: string, userId: string, question: string, options: string[], allowMultiple = false) {
    await this.assertMember(conversationId, userId);
    return this.prisma.poll.create({
      data: {
        conversationId,
        createdById: userId,
        question,
        allowMultiple,
        options: { create: options.filter((o) => o.trim()).map((label) => ({ label: label.trim() })) },
      },
      include: { options: { include: { votes: true } } },
    });
  }

  async votePoll(optionId: string, userId: string) {
    const opt = await this.prisma.pollOption.findUnique({ where: { id: optionId }, include: { poll: true } });
    if (!opt) throw new NotFoundException('Poll option not found.');
    await this.assertMember(opt.poll.conversationId, userId);
    await this.prisma.pollVote.upsert({
      where: { optionId_userId: { optionId, userId } },
      update: {},
      create: { optionId, userId },
    });
    return this.prisma.poll.findUnique({
      where: { id: opt.pollId },
      include: { options: { include: { votes: true } } },
    });
  }

  async createEvent(conversationId: string, userId: string, title: string, description: string, location: string, startsAt: string) {
    await this.assertMember(conversationId, userId);
    return this.prisma.groupEvent.create({
      data: { conversationId, createdById: userId, title, description, location, startsAt: new Date(startsAt) },
    });
  }

  async getCallHistory(userId: string) {
    return this.prisma.call.findMany({
      where: { conversation: { members: { some: { userId } } } },
      include: {
        initiator: { select: { id: true, username: true, displayName: true, avatarUrl: true } },
        conversation: {
          select: {
            id: true,
            type: true,
            title: true,
            members: { include: { user: { select: { id: true, username: true, displayName: true, avatarUrl: true } } } },
          },
        },
      },
      orderBy: { startedAt: 'desc' },
      take: 50,
    });
  }
}
