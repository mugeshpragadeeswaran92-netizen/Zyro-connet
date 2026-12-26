import {
  ConnectedSocket,
  MessageBody,
  OnGatewayConnection,
  OnGatewayDisconnect,
  SubscribeMessage,
  WebSocketGateway,
  WebSocketServer,
} from '@nestjs/websockets';
import { ForbiddenException, Logger, NotFoundException } from '@nestjs/common';
import { JwtService } from '@nestjs/jwt';
import { Server, Socket } from 'socket.io';
import { CallStatus, CallType } from '@prisma/client';
import { PrismaService } from '../common/prisma.service';
import { RedisService } from '../common/redis.service';
import { MessagingService } from '../messaging/messaging.service';
import { AuthUserPayload } from '../common/auth.guards';
import { getJwtAccessSecret, isOriginAllowed } from '../common/config';

const MAX_SIGNALING_JSON_BYTES = 64 * 1024; // 64 KB cap for SDP/ICE payloads

function assertPayloadSize(obj: unknown, maxBytes = MAX_SIGNALING_JSON_BYTES) {
  if (obj === undefined || obj === null) return;
  const serialized = typeof obj === 'string' ? obj : JSON.stringify(obj);
  if (Buffer.byteLength(serialized, 'utf8') > maxBytes) {
    throw new ForbiddenException('Payload exceeds maximum permitted size.');
  }
}

@WebSocketGateway({
  cors: {
    origin: (origin, callback) => {
      if (isOriginAllowed(origin)) {
        callback(null, true);
      } else {
        callback(new Error(`WebSocket origin ${origin} not allowed by CORS policy`), false);
      }
    },
    credentials: true,
  },
  transports: ['websocket', 'polling'],
})
export class RealtimeGateway implements OnGatewayConnection, OnGatewayDisconnect {
  @WebSocketServer()
  server: Server;

  private readonly logger = new Logger(RealtimeGateway.name);

  constructor(
    private readonly jwtService: JwtService,
    private readonly prisma: PrismaService,
    private readonly redis: RedisService,
    private readonly messaging: MessagingService,
  ) {}

  /**
   * Emits presence updates ONLY to authorized peers respecting onlineStatusVisibility,
   * lastSeenVisibility, and BlockedUser privacy settings (NEVER broadcasts globally!).
   */
  private async emitPrivacyFilteredPresence(userId: string, isOnline: boolean, lastSeenAt: Date) {
    const privacy = await this.prisma.userPrivacySettings.findUnique({ where: { userId } });
    const onlineVis = privacy?.onlineStatusVisibility || 'EVERYONE';
    const lastSeenVis = privacy?.lastSeenVisibility || 'CONTACTS';

    if (onlineVis === 'NOBODY' && lastSeenVis === 'NOBODY') {
      return;
    }

    // Determine candidate peers sharing conversations or contacts
    const [memberships, contacts, blocks] = await Promise.all([
      this.prisma.conversationMember.findMany({
        where: { conversation: { members: { some: { userId } } }, userId: { not: userId } },
        select: { userId: true },
      }),
      this.prisma.contact.findMany({
        where: { OR: [{ ownerId: userId }, { contactUserId: userId }] },
        select: { ownerId: true, contactUserId: true },
      }),
      this.prisma.blockedUser.findMany({
        where: { OR: [{ blockerId: userId }, { blockedId: userId }] },
        select: { blockerId: true, blockedId: true },
      }),
    ]);

    const blockedSet = new Set(blocks.map((b) => (b.blockerId === userId ? b.blockedId : b.blockerId)));
    const contactSet = new Set(contacts.map((c) => (c.ownerId === userId ? c.contactUserId : c.ownerId)));
    const peerIds = new Set<string>([
      ...memberships.map((m) => m.userId),
      ...contactSet,
    ]);

    for (const peerId of peerIds) {
      if (blockedSet.has(peerId)) continue;
      const isContact = contactSet.has(peerId);
      const canSeeOnline = onlineVis === 'EVERYONE' || (onlineVis === 'CONTACTS' && isContact);
      const canSeeLastSeen = lastSeenVis === 'EVERYONE' || (lastSeenVis === 'CONTACTS' && isContact);
      if (!canSeeOnline && !canSeeLastSeen) continue;

      this.server.to(`user:${peerId}`).emit('presence:update', {
        userId,
        ...(canSeeOnline ? { isOnline } : {}),
        ...(canSeeLastSeen ? { lastSeenAt: lastSeenAt.toISOString() } : {}),
      });
    }
  }

  /**
   * Immediately evicts a removed user's sockets from a conversation room.
   */
  async evictUserFromConversation(conversationId: string, userId: string) {
    if (!this.server) return;
    const sockets = await this.server.in(`user:${userId}`).fetchSockets();
    for (const sock of sockets) {
      sock.leave(`conv:${conversationId}`);
      sock.emit('conversation:removed', { conversationId });
    }
  }

  /**
   * Immediately disconnects all live WebSocket connections belonging to a revoked device.
   */
  async forceDisconnectDevice(deviceId: string) {
    if (!this.server) return;
    const sockets = await this.server.in(`device:${deviceId}`).fetchSockets();
    for (const sock of sockets) {
      sock.emit('security:device_revoked', { deviceId });
      sock.disconnect(true);
    }
  }

  private async checkRateLimit(bucket: string, limit: number, windowSec: number): Promise<void> {
    const count = await this.redis.incrWithExpiry(`ws_rl:${bucket}`, windowSec);
    if (count > limit) {
      throw new ForbiddenException('Rate limit exceeded. Slow down and retry shortly.');
    }
  }

  async handleConnection(client: Socket) {
    try {
      const origin = client.handshake.headers?.origin;
      if (origin && !isOriginAllowed(origin)) {
        this.logger.warn(`WS origin rejected: ${origin}`);
        client.disconnect(true);
        return;
      }

      const token =
        client.handshake.auth?.token ||
        (typeof client.handshake.headers?.authorization === 'string'
          ? client.handshake.headers.authorization.replace(/^Bearer\s+/i, '')
          : null);

      if (!token) {
        client.disconnect(true);
        return;
      }

      const payload = await this.jwtService.verifyAsync<AuthUserPayload>(token, {
        secret: getJwtAccessSecret(),
      });

      if (payload.tokenType && payload.tokenType !== 'access') {
        client.disconnect(true);
        return;
      }

      const session = await this.prisma.session.findUnique({
        where: { id: payload.sessionId },
        select: {
          revokedAt: true,
          expiresAt: true,
          device: { select: { id: true, isRevoked: true } },
          user: { select: { id: true, isSuspended: true, deletedAt: true } },
        },
      });
      if (
        !session ||
        session.revokedAt ||
        new Date() > session.expiresAt ||
        !session.device ||
        session.device.isRevoked ||
        !session.user ||
        session.user.isSuspended ||
        session.user.deletedAt
      ) {
        this.logger.warn(`WS rejected revoked/suspended session for @${payload.username}`);
        client.disconnect(true);
        return;
      }

      client.data.user = payload;
      await client.join(`user:${payload.sub}`);
      await client.join(`device:${payload.deviceId}`);

      const memberships = await this.prisma.conversationMember.findMany({
        where: { userId: payload.sub, conversation: { deletedAt: null } },
        select: { conversationId: true },
      });
      for (const m of memberships) {
        await client.join(`conv:${m.conversationId}`);
      }

      const now = new Date();
      await this.redis.sadd('online_users', payload.sub);
      await this.prisma.user.update({
        where: { id: payload.sub },
        data: { isOnline: true, lastSeenAt: now },
      });

      await this.emitPrivacyFilteredPresence(payload.sub, true, now);
      this.logger.log(`WS connected: @${payload.username} (${client.id})`);
    } catch (err: any) {
      this.logger.warn(`WS auth rejected: ${err?.message}`);
      client.disconnect(true);
    }
  }

  async handleDisconnect(client: Socket) {
    const user: AuthUserPayload | undefined = client.data.user;
    if (!user) return;

    const userRoom = this.server?.sockets?.adapter?.rooms?.get(`user:${user.sub}`);
    if (!userRoom || userRoom.size === 0) {
      await this.redis.srem('online_users', user.sub);
      const now = new Date();
      await this.prisma.user.update({
        where: { id: user.sub },
        data: { isOnline: false, lastSeenAt: now },
      });
      await this.emitPrivacyFilteredPresence(user.sub, false, now);
    }
  }

  private async verifySocketActive(client: Socket): Promise<AuthUserPayload | null> {
    const user: AuthUserPayload | undefined = client.data.user;
    if (!user) return null;
    const session = await this.prisma.session.findUnique({
      where: { id: user.sessionId },
      select: {
        revokedAt: true,
        expiresAt: true,
        device: { select: { isRevoked: true } },
        user: { select: { isSuspended: true, deletedAt: true } },
      },
    });
    if (
      !session ||
      session.revokedAt ||
      new Date() > session.expiresAt ||
      !session.device ||
      session.device.isRevoked ||
      !session.user ||
      session.user.isSuspended ||
      session.user.deletedAt
    ) {
      client.disconnect(true);
      return null;
    }
    return user;
  }

  private async assertCallParticipant(
    callId: string,
    callerUserId: string,
    targetUserId?: string,
    allowedStatuses?: CallStatus[],
  ) {
    if (!callId || typeof callId !== 'string' || callId.length > 100) {
      throw new NotFoundException('Valid callId is required.');
    }
    const call = await this.prisma.call.findUnique({ where: { id: callId } });
    if (!call) {
      throw new NotFoundException('Call not found.');
    }
    if (allowedStatuses && !allowedStatuses.includes(call.status)) {
      throw new ForbiddenException(`Call action not allowed in status ${call.status}.`);
    }

    await this.messaging.assertMember(call.conversationId, callerUserId);
    if (targetUserId) {
      if (typeof targetUserId !== 'string' || targetUserId.length > 100) {
        throw new ForbiddenException('Invalid targetUserId.');
      }
      await this.messaging.assertMember(call.conversationId, targetUserId);
    }
    return call;
  }

  @SubscribeMessage('conversation:join')
  async handleJoinConversation(@ConnectedSocket() client: Socket, @MessageBody() data: { conversationId: string }) {
    try {
      const user = await this.verifySocketActive(client);
      if (!user) return { ok: false, error: 'Unauthorized' };
      await this.checkRateLimit(`join:${user.sub}`, 60, 60);
      if (!data?.conversationId || typeof data.conversationId !== 'string') {
        return { ok: false, error: 'conversationId required' };
      }
      await this.messaging.assertMember(data.conversationId, user.sub);
      await client.join(`conv:${data.conversationId}`);
      return { ok: true, joined: true, conversationId: data.conversationId };
    } catch (err: any) {
      return { ok: false, error: err?.message || 'Forbidden' };
    }
  }

  @SubscribeMessage('message:send')
  async handleSendMessage(
    @ConnectedSocket() client: Socket,
    @MessageBody()
    body: {
      conversationId: string;
      clientMessageId: string;
      ciphertext?: string;
      iv?: string;
      keyWrapsJson?: string;
      plaintextContent?: string;
      isEncrypted?: boolean;
      protocol?: string;
      envelopeVersion?: number;
      algorithm?: string;
      keyId?: string;
      groupEpoch?: number;
      senderAuthSigB64?: string;
      senderPqcFingerprint?: string;
      policyVersion?: number;
      type?: any;
      replyToMessageId?: string;
      isViewOnce?: boolean;
    },
  ) {
    try {
      const user = await this.verifySocketActive(client);
      if (!user) return { ok: false, error: 'Unauthorized' };
      await this.checkRateLimit(`msg:${user.sub}`, 60, 10);
      assertPayloadSize(body?.ciphertext, 256 * 1024);
      if (!body?.conversationId || !body?.clientMessageId) {
        return { ok: false, error: 'conversationId and clientMessageId are required.' };
      }

      const message = await this.messaging.sendMessage({
        conversationId: body.conversationId,
        senderId: user.sub,
        senderDeviceId: user.deviceId,
        clientMessageId: body.clientMessageId,
        type: body.type,
        isEncrypted: body.isEncrypted,
        protocol: body.protocol,
        envelopeVersion: body.envelopeVersion,
        algorithm: body.algorithm,
        keyId: body.keyId,
        groupEpoch: body.groupEpoch,
        ciphertext: body.ciphertext,
        iv: body.iv,
        keyWrapsJson: body.keyWrapsJson,
        senderAuthSigB64: body.senderAuthSigB64,
        senderPqcFingerprint: body.senderPqcFingerprint,
        policyVersion: body.policyVersion,
        plaintextContent: body.plaintextContent,
        replyToMessageId: body.replyToMessageId,
        isViewOnce: body.isViewOnce,
      });

      const members = await this.prisma.conversationMember.findMany({
        where: { conversationId: body.conversationId },
        select: { userId: true },
      });
      for (const m of members) {
        this.server.to(`user:${m.userId}`).emit('message:new', message);
      }

      return { ok: true, message };
    } catch (err: any) {
      return { ok: false, error: err?.message || 'Message rejected' };
    }
  }

  @SubscribeMessage('typing:start')
  async handleTypingStart(@ConnectedSocket() client: Socket, @MessageBody() data: { conversationId: string }) {
    try {
      const user = await this.verifySocketActive(client);
      if (!user) return { ok: false, error: 'Unauthorized' };
      await this.checkRateLimit(`typing:${user.sub}`, 30, 10);
      await this.messaging.assertMember(data?.conversationId, user.sub);

      client.to(`conv:${data.conversationId}`).emit('typing:update', {
        conversationId: data.conversationId,
        userId: user.sub,
        username: user.username,
        isTyping: true,
      });
      return { ok: true };
    } catch (err: any) {
      return { ok: false, error: err?.message || 'Forbidden' };
    }
  }

  @SubscribeMessage('typing:stop')
  async handleTypingStop(@ConnectedSocket() client: Socket, @MessageBody() data: { conversationId: string }) {
    try {
      const user = await this.verifySocketActive(client);
      if (!user) return { ok: false, error: 'Unauthorized' };
      await this.messaging.assertMember(data?.conversationId, user.sub);

      client.to(`conv:${data.conversationId}`).emit('typing:update', {
        conversationId: data.conversationId,
        userId: user.sub,
        username: user.username,
        isTyping: false,
      });
      return { ok: true };
    } catch (err: any) {
      return { ok: false, error: err?.message || 'Forbidden' };
    }
  }

  @SubscribeMessage('message:read')
  async handleRead(
    @ConnectedSocket() client: Socket,
    @MessageBody() data: { conversationId: string; messageIds?: string[] },
  ) {
    try {
      const user = await this.verifySocketActive(client);
      if (!user) return { ok: false, error: 'Unauthorized' };
      await this.checkRateLimit(`read:${user.sub}`, 60, 10);
      const ids = Array.isArray(data?.messageIds) ? data.messageIds.slice(0, 100) : undefined;
      await this.messaging.markRead(data.conversationId, user.sub, ids);
      client.to(`conv:${data.conversationId}`).emit('receipt:read', {
        conversationId: data.conversationId,
        userId: user.sub,
        messageIds: ids,
        readAt: new Date().toISOString(),
      });
      return { ok: true };
    } catch (err: any) {
      return { ok: false, error: err?.message || 'Forbidden' };
    }
  }

  @SubscribeMessage('message:delivered')
  async handleDelivered(
    @ConnectedSocket() client: Socket,
    @MessageBody() data: { conversationId: string; messageIds: string[] },
  ) {
    try {
      const user = await this.verifySocketActive(client);
      if (!user) return { ok: false, error: 'Unauthorized' };
      await this.checkRateLimit(`dlv:${user.sub}`, 60, 10);
      const ids = Array.isArray(data?.messageIds) ? data.messageIds.slice(0, 100) : [];
      await this.messaging.markDelivered(data.conversationId, user.sub, ids);
      client.to(`conv:${data.conversationId}`).emit('receipt:delivered', {
        conversationId: data.conversationId,
        userId: user.sub,
        messageIds: ids,
        deliveredAt: new Date().toISOString(),
      });
      return { ok: true };
    } catch (err: any) {
      return { ok: false, error: err?.message || 'Forbidden' };
    }
  }

  // --- Hardened WebRTC Call Signaling (Rate-Limited, Size-Validated & Participant-Verified) ---
  @SubscribeMessage('call:initiate')
  async handleCallInitiate(
    @ConnectedSocket() client: Socket,
    @MessageBody() data: { conversationId: string; callType: 'VOICE' | 'VIDEO'; offer?: any },
  ) {
    try {
      const user = await this.verifySocketActive(client);
      if (!user) return { ok: false, error: 'Unauthorized' };
      await this.checkRateLimit(`call_init:${user.sub}`, 10, 60);
      assertPayloadSize(data?.offer);
      await this.messaging.assertMember(data.conversationId, user.sub);

      const call = await this.prisma.call.create({
        data: {
          conversationId: data.conversationId,
          initiatorId: user.sub,
          type: data.callType === 'VIDEO' ? CallType.VIDEO : CallType.VOICE,
          status: CallStatus.RINGING,
          participantIds: [user.sub],
        },
        include: { initiator: { select: { id: true, username: true, displayName: true, avatarUrl: true } } },
      });

      const members = await this.prisma.conversationMember.findMany({
        where: { conversationId: data.conversationId, userId: { not: user.sub } },
        select: { userId: true },
      });
      for (const m of members) {
        this.server.to(`user:${m.userId}`).emit('call:incoming', {
          call,
          offer: data.offer,
        });
      }
      return { ok: true, call };
    } catch (err: any) {
      return { ok: false, error: err?.message || 'Call initiation rejected' };
    }
  }

  @SubscribeMessage('call:answer')
  async handleCallAnswer(
    @ConnectedSocket() client: Socket,
    @MessageBody() data: { callId: string; targetUserId: string; answer: any },
  ) {
    try {
      const user = await this.verifySocketActive(client);
      if (!user) return { ok: false, error: 'Unauthorized' };
      assertPayloadSize(data?.answer);
      const call = await this.assertCallParticipant(data.callId, user.sub, data.targetUserId, [
        CallStatus.RINGING,
        CallStatus.ACTIVE,
      ]);

      await this.prisma.call.update({
        where: { id: call.id },
        data: {
          status: CallStatus.ACTIVE,
          answeredAt: call.answeredAt ?? new Date(),
          participantIds: Array.from(new Set([...call.participantIds, user.sub])),
        },
      });
      this.server.to(`user:${data.targetUserId}`).emit('call:answered', {
        callId: call.id,
        fromUserId: user.sub,
        answer: data.answer,
      });
      return { ok: true };
    } catch (err: any) {
      return { ok: false, error: err?.message || 'Unauthorized call answer' };
    }
  }

  @SubscribeMessage('call:ice')
  async handleCallIce(
    @ConnectedSocket() client: Socket,
    @MessageBody() data: { callId: string; targetUserId: string; candidate: any },
  ) {
    try {
      const user = await this.verifySocketActive(client);
      if (!user) return { ok: false, error: 'Unauthorized' };
      await this.checkRateLimit(`ice:${user.sub}`, 120, 10);
      assertPayloadSize(data?.candidate, 16 * 1024);
      const call = await this.assertCallParticipant(data.callId, user.sub, data.targetUserId, [
        CallStatus.RINGING,
        CallStatus.ACTIVE,
      ]);

      this.server.to(`user:${data.targetUserId}`).emit('call:ice', {
        callId: call.id,
        fromUserId: user.sub,
        candidate: data.candidate,
      });
      return { ok: true };
    } catch (err: any) {
      return { ok: false, error: err?.message || 'Unauthorized ICE forwarding' };
    }
  }

  @SubscribeMessage('call:reject')
  async handleCallReject(
    @ConnectedSocket() client: Socket,
    @MessageBody() data: { callId: string; targetUserId: string },
  ) {
    try {
      const user = await this.verifySocketActive(client);
      if (!user) return { ok: false, error: 'Unauthorized' };
      const call = await this.assertCallParticipant(data.callId, user.sub, data.targetUserId, [
        CallStatus.RINGING,
      ]);

      await this.prisma.call.update({
        where: { id: call.id },
        data: { status: CallStatus.REJECTED, endedAt: new Date() },
      });
      this.server.to(`user:${data.targetUserId}`).emit('call:rejected', {
        callId: call.id,
        fromUserId: user.sub,
      });
      return { ok: true };
    } catch (err: any) {
      return { ok: false, error: err?.message || 'Unauthorized call reject' };
    }
  }

  @SubscribeMessage('call:end')
  async handleCallEnd(
    @ConnectedSocket() client: Socket,
    @MessageBody() data: { callId: string; conversationId?: string },
  ) {
    try {
      const user = await this.verifySocketActive(client);
      if (!user) return { ok: false, error: 'Unauthorized' };
      const call = await this.assertCallParticipant(data.callId, user.sub);

      if (call.status !== CallStatus.ENDED && call.status !== CallStatus.REJECTED && call.status !== CallStatus.MISSED) {
        const now = new Date();
        const durationSeconds = call.answeredAt
          ? Math.max(0, Math.round((now.getTime() - call.answeredAt.getTime()) / 1000))
          : 0;
        await this.prisma.call.update({
          where: { id: call.id },
          data: {
            status: call.answeredAt ? CallStatus.ENDED : CallStatus.MISSED,
            endedAt: now,
            durationSeconds,
          },
        });
      }

      this.server.to(`conv:${call.conversationId}`).emit('call:ended', {
        callId: call.id,
        endedBy: user.sub,
      });
      return { ok: true };
    } catch (err: any) {
      return { ok: false, error: err?.message || 'Unauthorized call termination' };
    }
  }
}
