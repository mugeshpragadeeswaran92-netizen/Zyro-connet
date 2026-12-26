import {
  BadRequestException,
  ForbiddenException,
  Injectable,
  NotFoundException,
} from '@nestjs/common';
import { ConversationType, MemberRole, MessageType, ReceiptStatus } from '@prisma/client';
import { PrismaService } from '../common/prisma.service';
import {
  DIRECT_E2EE_PROTOCOL,
  FORBIDDEN_LEGACY_PROTOCOLS,
  GROUP_E2EE_PROTOCOL,
} from '../common/config';
import {
  base64ToBytes,
  MLS_PQC_CIPHER_SUITE,
  PQC_ALGORITHM_ID,
  PQC_PROTOCOL_ID,
  validateEnvelopeNoDowngrade,
  verifyCanonicalMessageAuth,
} from '@zyro/shared';
import * as crypto from 'crypto';

const PRIVATE_CONVERSATION_TYPES: ConversationType[] = [
  ConversationType.DIRECT,
  ConversationType.GROUP,
  ConversationType.COMMUNITY_ANNOUNCEMENT,
];

@Injectable()
export class MessagingService {
  constructor(private readonly prisma: PrismaService) {}

  isPrivateConversation(type: ConversationType): boolean {
    return PRIVATE_CONVERSATION_TYPES.includes(type);
  }

  async listConversations(userId: string) {
    const memberships = await this.prisma.conversationMember.findMany({
      where: { userId, conversation: { deletedAt: null } },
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
        groupEpoch: 1,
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
            user: {
              select: {
                id: true,
                username: true,
                displayName: true,
                avatarUrl: true,
                isOnline: true,
                devices: { where: { isRevoked: false }, select: { id: true, deviceName: true, identityKeyPub: true } },
              },
            },
          },
        },
      },
    });
  }

  async addGroupMember(conversationId: string, actorUserId: string, targetUserId: string) {
    const actor = await this.assertMember(conversationId, actorUserId);
    const conv = actor.conversation;
    if (conv.type === ConversationType.DIRECT) {
      throw new BadRequestException('Cannot add members to a direct 1:1 conversation.');
    }
    if (actor.role === MemberRole.MEMBER) {
      throw new ForbiddenException('Only group admins or owners can add members.');
    }
    const target = await this.prisma.user.findUnique({ where: { id: targetUserId } });
    if (!target || target.deletedAt || target.isSuspended) {
      throw new NotFoundException('Target user not found or unavailable.');
    }

    const updated = await this.prisma.$transaction(async (tx) => {
      // PostgreSQL row-level lock serializes concurrent membership & epoch transitions
      await tx.$queryRaw`SELECT id FROM "Conversation" WHERE id = ${conversationId} FOR UPDATE`;

      await tx.conversationMember.upsert({
        where: { conversationId_userId: { conversationId, userId: targetUserId } },
        update: {},
        create: { conversationId, userId: targetUserId, role: MemberRole.MEMBER },
      });

      const nextConv = await tx.conversation.update({
        where: { id: conversationId },
        data: { groupEpoch: { increment: 1 } },
        include: {
          members: {
            include: {
              user: {
                select: {
                  id: true,
                  username: true,
                  displayName: true,
                  devices: { where: { isRevoked: false }, select: { id: true, deviceName: true, identityKeyPub: true } },
                },
              },
            },
          },
        },
      });

      await tx.groupAuditEvent.create({
        data: {
          conversationId,
          actorId: actorUserId,
          action: 'MEMBER_ADDED',
          targetUserId,
          metadata: { newEpoch: nextConv.groupEpoch },
        },
      });

      return nextConv;
    });

    return { conversationId, groupEpoch: updated.groupEpoch, addedUserId: targetUserId, members: updated.members };
  }

  async removeGroupMember(conversationId: string, actorUserId: string, targetUserId: string) {
    const actor = await this.assertMember(conversationId, actorUserId);
    const conv = actor.conversation;
    if (conv.type === ConversationType.DIRECT) {
      throw new BadRequestException('Cannot remove members from a direct 1:1 conversation.');
    }
    const isSelfLeave = actorUserId === targetUserId;
    if (!isSelfLeave && actor.role === MemberRole.MEMBER) {
      throw new ForbiddenException('Only group admins or owners can remove other members.');
    }

    const updated = await this.prisma.$transaction(async (tx) => {
      // PostgreSQL row-level lock prevents concurrent removal/distribution/send races
      const [lockedConv] = await tx.$queryRaw<Array<{ id: string; groupEpoch: number }>>`
        SELECT id, "groupEpoch" FROM "Conversation" WHERE id = ${conversationId} FOR UPDATE
      `;
      if (!lockedConv) throw new NotFoundException('Conversation not found.');

      const targetMembership = await tx.conversationMember.findUnique({
        where: { conversationId_userId: { conversationId, userId: targetUserId } },
      });
      if (!targetMembership) throw new NotFoundException('User is not a member of this group.');
      if (!isSelfLeave && targetMembership.role === MemberRole.OWNER) {
        throw new ForbiddenException('Cannot remove the group owner.');
      }

      await tx.conversationMember.delete({
        where: { conversationId_userId: { conversationId, userId: targetUserId } },
      });

      // Purge any sender-key envelopes previously addressed to the removed user for current epoch onward
      await tx.groupKeyEnvelope.deleteMany({
        where: {
          conversationId,
          recipientUserId: targetUserId,
          epoch: { gte: lockedConv.groupEpoch },
        },
      });

      const nextConv = await tx.conversation.update({
        where: { id: conversationId },
        data: { groupEpoch: { increment: 1 } },
        select: { id: true, groupEpoch: true },
      });

      await tx.groupAuditEvent.create({
        data: {
          conversationId,
          actorId: actorUserId,
          action: isSelfLeave ? 'MEMBER_LEFT' : 'MEMBER_REMOVED',
          targetUserId,
          metadata: { newEpoch: nextConv.groupEpoch },
        },
      });

      return nextConv;
    });

    return { conversationId, groupEpoch: updated.groupEpoch, removedUserId: targetUserId };
  }

  async logGroupAudit(conversationId: string, actorId: string, action: string, targetUserId?: string, metadata: Record<string, any> = {}) {
    await this.prisma.groupAuditEvent.create({
      data: { conversationId, actorId, action, targetUserId: targetUserId ?? null, metadata },
    });
  }

  async rotateGroupEpoch(conversationId: string, actorUserId: string) {
    const actor = await this.assertMember(conversationId, actorUserId);
    if (actor.conversation.type === ConversationType.DIRECT) {
      throw new BadRequestException('Group key rotation only applies to group conversations.');
    }
    return this.prisma.$transaction(async (tx) => {
      await tx.$queryRaw`SELECT id FROM "Conversation" WHERE id = ${conversationId} FOR UPDATE`;
      const updated = await tx.conversation.update({
        where: { id: conversationId },
        data: { groupEpoch: { increment: 1 } },
        select: { id: true, groupEpoch: true },
      });
      await tx.groupAuditEvent.create({
        data: {
          conversationId,
          actorId: actorUserId,
          action: 'EPOCH_ROTATED',
          metadata: { newEpoch: updated.groupEpoch },
        },
      });
      return updated;
    });
  }

  async updateGroupMemberRole(conversationId: string, actorUserId: string, targetUserId: string, role: MemberRole) {
    const actor = await this.assertMember(conversationId, actorUserId);
    if (actor.conversation.type === ConversationType.DIRECT) throw new BadRequestException('Not a group.');
    if (actor.role !== MemberRole.OWNER && actor.role !== MemberRole.ADMIN) {
      throw new ForbiddenException('Only group admins or owners can modify member roles.');
    }
    if (role === MemberRole.OWNER) {
      throw new BadRequestException('Use transfer-ownership endpoint to assign OWNER role.');
    }
    const target = await this.prisma.conversationMember.findUnique({
      where: { conversationId_userId: { conversationId, userId: targetUserId } },
    });
    if (!target) throw new NotFoundException('Target user is not a member of this group.');
    if (target.role === MemberRole.OWNER) throw new ForbiddenException('Cannot demote the group owner.');
    const updated = await this.prisma.conversationMember.update({
      where: { conversationId_userId: { conversationId, userId: targetUserId } },
      data: { role },
    });
    await this.logGroupAudit(conversationId, actorUserId, 'ROLE_CHANGED', targetUserId, { role });
    return updated;
  }

  async transferGroupOwnership(conversationId: string, actorUserId: string, newOwnerUserId: string) {
    const actor = await this.assertMember(conversationId, actorUserId);
    if (actor.role !== MemberRole.OWNER) {
      throw new ForbiddenException('Only the current group owner can transfer ownership.');
    }
    const target = await this.prisma.conversationMember.findUnique({
      where: { conversationId_userId: { conversationId, userId: newOwnerUserId } },
    });
    if (!target) throw new NotFoundException('New owner must be an existing member of this group.');
    await this.prisma.$transaction([
      this.prisma.conversationMember.update({
        where: { conversationId_userId: { conversationId, userId: actorUserId } },
        data: { role: MemberRole.ADMIN },
      }),
      this.prisma.conversationMember.update({
        where: { conversationId_userId: { conversationId, userId: newOwnerUserId } },
        data: { role: MemberRole.OWNER },
      }),
    ]);
    await this.logGroupAudit(conversationId, actorUserId, 'OWNER_TRANSFERRED', newOwnerUserId);
    return { conversationId, newOwnerUserId };
  }

  async regenerateGroupInvite(conversationId: string, actorUserId: string) {
    const actor = await this.assertMember(conversationId, actorUserId);
    if (actor.role === MemberRole.MEMBER) {
      throw new ForbiddenException('Only group admins or owners can regenerate invite links.');
    }
    const inviteCode = crypto.randomBytes(12).toString('base64url');
    const updated = await this.prisma.conversation.update({
      where: { id: conversationId },
      data: { inviteCode },
      select: { id: true, inviteCode: true },
    });
    await this.logGroupAudit(conversationId, actorUserId, 'INVITE_REGENERATED');
    return updated;
  }

  async joinGroupByInvite(userId: string, inviteCode: string) {
    const found = await this.prisma.conversation.findUnique({ where: { inviteCode }, select: { id: true, deletedAt: true } });
    if (!found || found.deletedAt) throw new NotFoundException('Invalid or expired invite code.');
    return this.prisma.$transaction(async (tx) => {
      const [conv] = await tx.$queryRaw<Array<{ id: string; title: string; deletedAt: Date | null }>>`
        SELECT id, title, "deletedAt" FROM "Conversation" WHERE id = ${found.id} FOR UPDATE
      `;
      if (!conv || conv.deletedAt) throw new NotFoundException('Invalid or expired invite code.');
      await tx.conversationMember.upsert({
        where: { conversationId_userId: { conversationId: conv.id, userId } },
        update: {},
        create: { conversationId: conv.id, userId, role: MemberRole.MEMBER },
      });
      const updated = await tx.conversation.update({
        where: { id: conv.id },
        data: { groupEpoch: { increment: 1 } },
        select: { id: true, title: true, groupEpoch: true },
      });
      await tx.groupAuditEvent.create({
        data: {
          conversationId: conv.id,
          actorId: userId,
          action: 'MEMBER_ADDED',
          targetUserId: userId,
          metadata: { via: 'invite_code', newEpoch: updated.groupEpoch },
        },
      });
      return updated;
    });
  }

  async deleteGroup(conversationId: string, actorUserId: string) {
    const actor = await this.assertMember(conversationId, actorUserId);
    if (actor.role !== MemberRole.OWNER) {
      throw new ForbiddenException('Only the group owner can delete this group.');
    }
    await this.prisma.conversation.update({
      where: { id: conversationId },
      data: { deletedAt: new Date(), inviteCode: null },
    });
    await this.logGroupAudit(conversationId, actorUserId, 'GROUP_DELETED');
    return { deleted: true, conversationId };
  }

  async listGroupAuditEvents(conversationId: string, actorUserId: string) {
    await this.assertMember(conversationId, actorUserId);
    return this.prisma.groupAuditEvent.findMany({
      where: { conversationId },
      orderBy: { createdAt: 'desc' },
      take: 100,
    });
  }

  async markDelivered(conversationId: string, userId: string, messageIds: string[]) {
    await this.assertMember(conversationId, userId);
    const targets = (messageIds || []).slice(0, 100);
    for (const mid of targets) {
      const existing = await this.prisma.messageReceipt.findUnique({
        where: { messageId_userId: { messageId: mid, userId } },
      });
      if (!existing) {
        await this.prisma.messageReceipt.create({
          data: { messageId: mid, userId, status: ReceiptStatus.DELIVERED },
        });
      }
    }
    return { deliveredCount: targets.length };
  }

  /**
   * Stores client-generated ECDH-wrapped group sender key envelopes for authorized active devices.
   * The server NEVER sees the plaintext group sender key.
   */
  async distributeGroupKeyEnvelopes(params: {
    conversationId: string;
    senderUserId: string;
    senderDeviceId: string;
    epoch: number;
    senderPublicKeyJwk: string;
    envelopes: Array<{ recipientUserId: string; recipientDeviceId: string; wrappedKey: string; wrapIv: string }>;
  }) {
    const { canonicalizeP256Jwk, isValidE2eeDeviceKey, parseStrictPublicP256Jwk } = await import('../common/crypto-identity');
    await this.assertMember(params.conversationId, params.senderUserId);
    if (!params.envelopes || params.envelopes.length === 0) {
      throw new BadRequestException('At least one recipient device key envelope is required.');
    }

    // 1. Validate senderPublicKeyJwk strictly (zero placeholder/adminPortal bypasses)
    try {
      parseStrictPublicP256Jwk(params.senderPublicKeyJwk);
    } catch (err: any) {
      throw new BadRequestException(err?.message || 'Invalid senderPublicKeyJwk.');
    }

    // 2. Reject duplicate recipientDeviceId entries
    const seenDevices = new Set<string>();
    for (const env of params.envelopes) {
      if (!env.recipientUserId || !env.recipientDeviceId || !env.wrappedKey?.trim() || !env.wrapIv?.trim()) {
        throw new BadRequestException('Every key envelope must include recipientUserId, recipientDeviceId, wrappedKey, and wrapIv.');
      }
      if (seenDevices.has(env.recipientDeviceId)) {
        throw new BadRequestException(`Duplicate recipientDeviceId rejected: ${env.recipientDeviceId}`);
      }
      seenDevices.add(env.recipientDeviceId);
    }

    // 3. Entire validation + write runs inside a single PostgreSQL FOR UPDATE locked transaction
    const stored = await this.prisma.$transaction(async (tx) => {
      const [conv] = await tx.$queryRaw<Array<{ id: string; type: ConversationType; groupEpoch: number }>>`
        SELECT id, type, "groupEpoch" FROM "Conversation" WHERE id = ${params.conversationId} FOR UPDATE
      `;
      if (!conv) throw new NotFoundException('Conversation not found.');
      if (conv.type === ConversationType.DIRECT || conv.type === ConversationType.CHANNEL) {
        throw new BadRequestException('Sender key distribution only applies to GROUP / COMMUNITY_ANNOUNCEMENT chats.');
      }
      if (params.epoch < conv.groupEpoch) {
        throw new BadRequestException(`Stale group epoch ${params.epoch} rejected (current epoch: ${conv.groupEpoch}).`);
      }
      if (params.epoch > conv.groupEpoch + 1) {
        throw new BadRequestException(`Skipped group epoch ${params.epoch} rejected (current epoch: ${conv.groupEpoch}).`);
      }

      const senderDevice = await tx.device.findFirst({
        where: { id: params.senderDeviceId, userId: params.senderUserId, isRevoked: false },
        select: { id: true, identityKeyPub: true },
      });
      if (!senderDevice) {
        throw new ForbiddenException('Sender device is revoked or unauthorized.');
      }
      let senderCanon: string;
      try {
        senderCanon = canonicalizeP256Jwk(senderDevice.identityKeyPub);
      } catch {
        throw new ForbiddenException('Sender device does not hold a valid E2EE P-256 identity key (placeholder/admin devices rejected).');
      }
      if (senderCanon !== canonicalizeP256Jwk(params.senderPublicKeyJwk)) {
        throw new ForbiddenException('Sender public key does not match the registered device identity key.');
      }

      const currentMembers = await tx.conversationMember.findMany({
        where: { conversationId: params.conversationId },
        select: {
          userId: true,
          user: {
            select: {
              devices: {
                where: { isRevoked: false },
                select: { id: true, identityKeyPub: true },
              },
            },
          },
        },
      });
      const memberSet = new Set(currentMembers.map((m) => m.userId));

      const recipientDeviceIds = [...seenDevices];
      const devices = await tx.device.findMany({
        where: { id: { in: recipientDeviceIds }, isRevoked: false },
        select: { id: true, userId: true, identityKeyPub: true },
      });
      const deviceMap = new Map(devices.map((d) => [d.id, d]));

      for (const env of params.envelopes) {
        if (!memberSet.has(env.recipientUserId)) {
          throw new ForbiddenException(`Recipient user ${env.recipientUserId} is not a member of this conversation.`);
        }
        const dev = deviceMap.get(env.recipientDeviceId);
        if (!dev || dev.userId !== env.recipientUserId) {
          throw new BadRequestException(`Device ${env.recipientDeviceId} is revoked or does not belong to user ${env.recipientUserId}.`);
        }
        if (!isValidE2eeDeviceKey(dev.identityKeyPub)) {
          throw new BadRequestException(`Recipient device ${env.recipientDeviceId} lacks a valid E2EE P-256 identity key.`);
        }
      }

      // Require complete coverage across ALL active E2EE-capable devices in the group
      const expectedActiveDeviceIds: string[] = [];
      for (const m of currentMembers) {
        for (const d of m.user.devices) {
          if (isValidE2eeDeviceKey(d.identityKeyPub)) {
            expectedActiveDeviceIds.push(d.id);
          }
        }
      }
      const missingDevices = expectedActiveDeviceIds.filter((id) => !seenDevices.has(id));
      if (missingDevices.length > 0) {
        throw new BadRequestException(
          `Incomplete group key distribution: missing ${missingDevices.length} active authorized device(s).`,
        );
      }

      const results: Array<{ id: string; epoch: number; senderDeviceId: string; recipientDeviceId: string }> = [];
      for (const env of params.envelopes) {
        const row = await tx.groupKeyEnvelope.upsert({
          where: {
            conversationId_epoch_senderDeviceId_recipientDeviceId: {
              conversationId: params.conversationId,
              epoch: params.epoch,
              senderDeviceId: params.senderDeviceId,
              recipientDeviceId: env.recipientDeviceId,
            },
          },
          update: {
            senderPublicKeyJwk: params.senderPublicKeyJwk,
            wrappedKey: env.wrappedKey,
            wrapIv: env.wrapIv,
          },
          create: {
            conversationId: params.conversationId,
            epoch: params.epoch,
            senderUserId: params.senderUserId,
            senderDeviceId: params.senderDeviceId,
            senderPublicKeyJwk: params.senderPublicKeyJwk,
            recipientUserId: env.recipientUserId,
            recipientDeviceId: env.recipientDeviceId,
            wrappedKey: env.wrappedKey,
            wrapIv: env.wrapIv,
          },
          select: { id: true, epoch: true, senderDeviceId: true, recipientDeviceId: true },
        });
        results.push(row);
      }

      if (params.epoch > conv.groupEpoch) {
        await tx.conversation.update({
          where: { id: params.conversationId },
          data: { groupEpoch: params.epoch },
        });
      }

      await tx.groupAuditEvent.create({
        data: {
          conversationId: params.conversationId,
          actorId: params.senderUserId,
          action: 'KEY_EPOCH_DISTRIBUTED',
          metadata: { epoch: params.epoch, deviceCount: results.length, senderDeviceId: params.senderDeviceId },
        },
      });

      return results;
    });

    return { storedCount: stored.length, epoch: params.epoch, envelopes: stored };
  }

  async getGroupKeyEnvelopesForDevice(
    conversationId: string,
    userId: string,
    deviceId: string,
    epoch?: number,
  ) {
    const member = await this.assertMember(conversationId, userId);
    const conv = member.conversation;
    const envelopes = await this.prisma.groupKeyEnvelope.findMany({
      where: {
        conversationId,
        recipientUserId: userId,
        recipientDeviceId: deviceId,
        ...(epoch !== undefined ? { epoch } : {}),
      },
      orderBy: [{ epoch: 'desc' }, { createdAt: 'desc' }],
    });

    const members = await this.prisma.conversationMember.findMany({
      where: { conversationId },
      select: {
        userId: true,
        role: true,
        user: {
          select: {
            id: true,
            username: true,
            displayName: true,
            devices: {
              where: { isRevoked: false },
              select: { id: true, deviceName: true, identityKeyPub: true },
            },
          },
        },
      },
    });

    return {
      conversationId,
      groupEpoch: conv.groupEpoch,
      envelopes,
      members,
    };
  }

  async assertMember(conversationId: string, userId: string) {
    if (!conversationId) throw new BadRequestException('conversationId is required.');
    const member = await this.prisma.conversationMember.findUnique({
      where: { conversationId_userId: { conversationId, userId } },
      include: { conversation: true },
    });
    if (!member) throw new ForbiddenException('You are not a member of this conversation.');
    return member;
  }

  async getMessages(conversationId: string, userId: string, limit = 50, before?: string) {
    await this.assertMember(conversationId, userId);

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
   * Phase 1 Security Enforcement:
   * - Every private conversation (DIRECT, GROUP, COMMUNITY_ANNOUNCEMENT) MUST be encrypted.
   * - plaintextContent is STRICTLY REJECTED for private conversations.
   * - Legacy conversation-ID-derived protocol (zyro-group-envelope-v1) is STRICTLY REJECTED.
   * - Group messages must use e2ee-sender-key-v1 with an explicit groupEpoch.
   */
  async sendMessage(params: {
    conversationId: string;
    senderId: string;
    senderDeviceId?: string;
    clientMessageId: string;
    type?: MessageType;
    isEncrypted?: boolean;
    protocol?: string;
    envelopeVersion?: number;
    algorithm?: string;
    keyId?: string;
    groupEpoch?: number;
    ciphertext?: string;
    iv?: string;
    keyWrapsJson?: string;
    senderAuthSigB64?: string;
    senderPqcFingerprint?: string;
    policyVersion?: number;
    plaintextContent?: string;
    replyToMessageId?: string;
    forwardedFromId?: string;
    isViewOnce?: boolean;
  }) {
    const membership = await this.assertMember(params.conversationId, params.senderId);
    const conv = membership.conversation;
    if (conv.deletedAt) throw new NotFoundException('This conversation has been deleted.');

    if (
      conv.adminOnlyMessaging &&
      membership.role === MemberRole.MEMBER &&
      conv.type !== ConversationType.DIRECT
    ) {
      throw new ForbiddenException('Only group administrators can send messages in this conversation.');
    }

    const isPrivate = this.isPrivateConversation(conv.type);
    const isEncrypted = isPrivate ? true : (params.isEncrypted ?? false);

    let protocol: string = isPrivate ? DIRECT_E2EE_PROTOCOL : (params.protocol || 'public-channel-plaintext');
    let algorithm: string = isPrivate ? 'ECDH-P256+HKDF-SHA256+AES-256-GCM' : 'NONE-PUBLIC-CHANNEL';
    let envelopeVersion: number = params.envelopeVersion ?? 2;
    let resolvedPolicyVersion = 1;
    let resolvedSenderFingerprint: string | null = params.senderPqcFingerprint ?? null;
    let isPqProto = false;

    // Enforce encrypted-only rules & crypto-agility no-downgrade check
    if (isPrivate) {
      if (params.plaintextContent !== undefined && params.plaintextContent !== null && String(params.plaintextContent).length > 0) {
        throw new BadRequestException('plaintextContent is strictly rejected for private conversations.');
      }
      if (params.isEncrypted === false) {
        throw new BadRequestException('Private conversations require end-to-end encrypted messages (isEncrypted must be true).');
      }
      const policy = await this.prisma.conversationSecurityPolicy.findUnique({
        where: { conversationId: params.conversationId },
      });
      const minSecurityRank = policy?.minSecurityRank ?? 200;
      resolvedPolicyVersion = policy?.policyVersion ?? 1;

      const effectiveProto =
        params.protocol || (conv.type === ConversationType.DIRECT ? DIRECT_E2EE_PROTOCOL : GROUP_E2EE_PROTOCOL);
      const isHybridDmProto = effectiveProto === PQC_PROTOCOL_ID;
      const isMlsProto = effectiveProto === MLS_PQC_CIPHER_SUITE;
      isPqProto = isHybridDmProto || isMlsProto;

      const effectiveAlg =
        params.algorithm ||
        (isHybridDmProto
          ? PQC_ALGORITHM_ID
          : isMlsProto
            ? 'MLS-256-XWING-AES256GCM-MLDSA65'
            : conv.type === ConversationType.DIRECT
              ? 'ECDH-P256+HKDF-SHA256+AES-256-GCM'
              : 'SENDER-KEY-P256+HKDF-SHA256+AES-256-GCM');

      const check = validateEnvelopeNoDowngrade({
        protocol: effectiveProto,
        algorithm: effectiveAlg,
        envelopeVersion: params.envelopeVersion,
        minSecurityRank,
      });
      if (!check.allowed) {
        if (minSecurityRank >= 300) {
          await this.prisma.securityMonitorEvent
            .create({
              data: {
                eventType: 'DOWNGRADE_REJECTED',
                severity: 'HIGH',
                userId: params.senderId,
                deviceId: params.senderDeviceId || null,
                metadata: { conversationId: params.conversationId, attemptedProtocol: effectiveProto, minSecurityRank },
              },
            })
            .catch(() => {});
        }
        throw new BadRequestException(check.reason || 'Cryptographic envelope rejected by downgrade policy.');
      }
      if (params.protocol && FORBIDDEN_LEGACY_PROTOCOLS.includes(params.protocol.toLowerCase())) {
        throw new BadRequestException(
          `Protocol "${params.protocol}" is insecure and rejected. Use ${conv.type === ConversationType.DIRECT ? DIRECT_E2EE_PROTOCOL : GROUP_E2EE_PROTOCOL}.`,
        );
      }
      if (!params.ciphertext || !params.ciphertext.trim() || !params.iv || !params.iv.trim()) {
        throw new BadRequestException('Encrypted messages in private conversations must provide non-empty ciphertext and iv.');
      }

      if (conv.type === ConversationType.DIRECT) {
        if (params.protocol && params.protocol !== DIRECT_E2EE_PROTOCOL && !isHybridDmProto && !isMlsProto) {
          throw new BadRequestException(
            `Direct conversations must use "${DIRECT_E2EE_PROTOCOL}", "${PQC_PROTOCOL_ID}", or "${MLS_PQC_CIPHER_SUITE}".`,
          );
        }
        if (isMlsProto && (params.groupEpoch === undefined || params.groupEpoch === null || !Number.isInteger(params.groupEpoch))) {
          throw new BadRequestException('2-party MLS direct messages must explicitly specify an integer groupEpoch.');
        }
      } else {
        if (effectiveProto !== GROUP_E2EE_PROTOCOL && !isPqProto) {
          throw new BadRequestException(
            `Group conversations must use "${GROUP_E2EE_PROTOCOL}" or "${MLS_PQC_CIPHER_SUITE}".`,
          );
        }
        // V2.1 FIX: STRICT epoch equality required — stale or future epochs rejected!
        if (params.groupEpoch === undefined || params.groupEpoch === null || !Number.isInteger(params.groupEpoch)) {
          throw new BadRequestException('Group encrypted messages must explicitly specify an integer groupEpoch.');
        }
      }

      // V2.6 FIX: Verify active sender PQC device identity and ML-DSA-65 detached signature
      if (isPqProto) {
        if (!params.senderDeviceId) {
          throw new ForbiddenException('PQC messages require an authenticated senderDeviceId.');
        }
        const senderPqc = await this.prisma.devicePqcIdentity.findFirst({
          where: { deviceId: params.senderDeviceId, userId: params.senderId, revokedAt: null },
        });
        if (!senderPqc) {
          throw new ForbiddenException('Sender device does not hold an active, non-revoked PQC identity.');
        }
        if (params.senderPqcFingerprint && params.senderPqcFingerprint !== senderPqc.hybridFingerprint) {
          throw new ForbiddenException('Sender PQC fingerprint does not match registered device identity.');
        }
        resolvedSenderFingerprint = senderPqc.hybridFingerprint;

        if (params.senderAuthSigB64) {
          let recipientContext = isMlsProto ? `group:${params.groupEpoch}` : '';
          let kemOrMlsContext = isMlsProto ? `mls-epoch:${params.groupEpoch}` : '';
          if (!isMlsProto && params.keyWrapsJson) {
            try {
              const parsed = JSON.parse(params.keyWrapsJson);
              if (parsed.recipientContext && parsed.kemOrMlsContext) {
                recipientContext = String(parsed.recipientContext);
                kemOrMlsContext = String(parsed.kemOrMlsContext);
              } else {
                recipientContext = String(parsed.recipientDeviceId || '');
                kemOrMlsContext = String(parsed.kemCiphertextB64 || '');
              }
            } catch {
              throw new BadRequestException('Malformed keyWrapsJson for PQC sender authentication.');
            }
          }
          const sigValid = verifyCanonicalMessageAuth(
            {
              envelopeVersion: params.envelopeVersion ?? 3,
              protocol: effectiveProto,
              algorithm: effectiveAlg,
              conversationId: params.conversationId,
              senderDeviceId: params.senderDeviceId,
              recipientContext,
              clientMessageId: params.clientMessageId,
              kemOrMlsContext,
              ivB64: params.iv,
              ciphertextB64: params.ciphertext,
              policyVersion: params.policyVersion ?? resolvedPolicyVersion,
            },
            params.senderAuthSigB64,
            base64ToBytes(senderPqc.mlDsa65PublicKeyB64),
          );
          if (!sigValid) {
            await this.prisma.securityMonitorEvent
              .create({
                data: {
                  eventType: 'AUTH_FAILED',
                  severity: 'CRITICAL',
                  userId: params.senderId,
                  deviceId: params.senderDeviceId,
                  metadata: { conversationId: params.conversationId, reason: 'INVALID_MLDSA65_SENDER_AUTH_SIG' },
                },
              })
              .catch(() => {});
            throw new ForbiddenException('Invalid ML-DSA-65 sender authentication signature on message envelope.');
          }
        }
      }

      // V2.6 CRITICAL FIX (V26-002): NEVER overwrite validated PQC/MLS protocol & algorithm!
      protocol = effectiveProto;
      algorithm = effectiveAlg;
      envelopeVersion = params.envelopeVersion ?? (isPqProto ? 3 : 2);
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

    const message = await this.prisma.$transaction(async (tx) => {
      // Lock conversation row so concurrent member removal, epoch rotation, or policy upgrades cannot race past sendMessage
      const lockedRows = await tx.$queryRaw<
        Array<{ id: string; groupEpoch: number; deletedAt: Date | null; adminOnlyMessaging: boolean; disappearingSeconds: number }>
      >`
        SELECT id, "groupEpoch", "deletedAt", "adminOnlyMessaging", "disappearingSeconds"
        FROM "Conversation"
        WHERE id = ${params.conversationId}
        FOR UPDATE
      `;
      const lockedConv = lockedRows[0];
      if (!lockedConv || lockedConv.deletedAt) {
        throw new NotFoundException('This conversation has been deleted.');
      }
      const liveMember = await tx.conversationMember.findUnique({
        where: { conversationId_userId: { conversationId: params.conversationId, userId: params.senderId } },
      });
      if (!liveMember) {
        throw new ForbiddenException('You are no longer a member of this conversation.');
      }
      if (isPrivate && conv.type !== ConversationType.DIRECT && lockedConv.adminOnlyMessaging && liveMember.role === MemberRole.MEMBER) {
        throw new ForbiddenException('Only group administrators can send messages in this conversation.');
      }

      if (isPrivate) {
        const lockedPolicy = await tx.conversationSecurityPolicy.findUnique({
          where: { conversationId: params.conversationId },
        });
        const lockedMinRank = lockedPolicy?.minSecurityRank ?? 200;
        resolvedPolicyVersion = lockedPolicy?.policyVersion ?? resolvedPolicyVersion;
        const lockedCheck = validateEnvelopeNoDowngrade({
          protocol,
          algorithm,
          envelopeVersion,
          minSecurityRank: lockedMinRank,
        });
        if (!lockedCheck.allowed) {
          throw new BadRequestException(lockedCheck.reason || 'Concurrent policy lock rejected classical envelope.');
        }
      }

      const lockedEpoch = lockedConv.groupEpoch;
      const lockedDisappearing = lockedConv.disappearingSeconds;
      if (isPrivate && (conv.type !== ConversationType.DIRECT || protocol === MLS_PQC_CIPHER_SUITE)) {
        if (params.groupEpoch !== lockedEpoch) {
          throw new BadRequestException(
            `Group epoch mismatch: message specifies epoch ${params.groupEpoch}, but current active groupEpoch is ${lockedEpoch}. Rotate and re-encrypt.`,
          );
        }
        // Classical sender-key groups require GroupKeyEnvelope; MLS PQC groups validate DevicePqcIdentity above
        if (protocol === GROUP_E2EE_PROTOCOL && params.senderDeviceId) {
          const hasEnvelope = await tx.groupKeyEnvelope.count({
            where: {
              conversationId: params.conversationId,
              epoch: lockedEpoch,
              senderDeviceId: params.senderDeviceId,
            },
          });
          if (hasEnvelope === 0) {
            throw new BadRequestException(
              `No sender key envelopes distributed for epoch ${lockedEpoch} from this device. Distribute keys first.`,
            );
          }
        }
      }

      const expiresAt =
        lockedDisappearing > 0 ? new Date(Date.now() + lockedDisappearing * 1000) : null;

      const created = await tx.message.create({
        data: {
          conversationId: params.conversationId,
          senderId: params.senderId,
          senderDeviceId: params.senderDeviceId,
          clientMessageId: params.clientMessageId,
          type: params.type ?? MessageType.TEXT,
          isEncrypted,
          envelopeVersion,
          algorithm,
          keyId: params.keyId ?? null,
          protocol,
          groupEpoch:
            isPrivate && (conv.type !== ConversationType.DIRECT || protocol === MLS_PQC_CIPHER_SUITE)
              ? lockedEpoch
              : null,
          ciphertext: isEncrypted ? params.ciphertext : null,
          iv: isEncrypted ? params.iv : null,
          keyWrapsJson: isEncrypted ? params.keyWrapsJson : null,
          senderAuthSigB64: isEncrypted ? (params.senderAuthSigB64 ?? null) : null,
          senderPqcFingerprint: isEncrypted ? resolvedSenderFingerprint : null,
          policyVersion: params.policyVersion ?? resolvedPolicyVersion,
          plaintextContent: isEncrypted ? null : (params.plaintextContent ?? null),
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

      await tx.conversation.update({
        where: { id: params.conversationId },
        data: { updatedAt: new Date() },
      });

      return created;
    });

    // Privacy-preserving notifications (never contain private message plaintext)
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
          body: isEncrypted ? 'New encrypted message' : 'New channel update',
        })),
      });
    }

    return message;
  }

  async editMessage(messageId: string, userId: string, ciphertext: string, iv: string) {
    const msg = await this.prisma.message.findUnique({ where: { id: messageId } });
    if (!msg || msg.senderId !== userId) throw new ForbiddenException('Cannot edit this message.');
    if (msg.deletedForEveryone) throw new BadRequestException('Cannot edit a deleted message.');
    if (!ciphertext?.trim() || !iv?.trim()) {
      throw new BadRequestException('Edited messages must provide non-empty ciphertext and iv.');
    }

    return this.prisma.message.update({
      where: { id: messageId },
      data: { ciphertext, iv, plaintextContent: null, editedAt: new Date() },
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
