import {
  ConnectedSocket,
  MessageBody,
  OnGatewayConnection,
  OnGatewayDisconnect,
  SubscribeMessage,
  WebSocketGateway,
  WebSocketServer,
} from '@nestjs/websockets';
import { Logger } from '@nestjs/common';
import { JwtService } from '@nestjs/jwt';
import { Server, Socket } from 'socket.io';
import { CallStatus, CallType } from '@prisma/client';
import { PrismaService } from '../common/prisma.service';
import { RedisService } from '../common/redis.service';
import { MessagingService } from '../messaging/messaging.service';
import { AuthUserPayload } from '../common/auth.guards';

@WebSocketGateway({
  cors: { origin: true, credentials: true },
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

  async handleConnection(client: Socket) {
    try {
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
        secret: process.env.JWT_ACCESS_SECRET || 'dev_access_secret_zyro_connect_change_me',
      });

      // Reject revoked devices
      const device = await this.prisma.device.findUnique({ where: { id: payload.deviceId } });
      if (!device || device.isRevoked) {
        client.disconnect(true);
        return;
      }

      client.data.user = payload;
      await client.join(`user:${payload.sub}`);

      // Join all user conversation rooms
      const memberships = await this.prisma.conversationMember.findMany({
        where: { userId: payload.sub },
        select: { conversationId: true },
      });
      for (const m of memberships) {
        await client.join(`conv:${m.conversationId}`);
      }

      await this.redis.sadd('online_users', payload.sub);
      await this.prisma.user.update({
        where: { id: payload.sub },
        data: { isOnline: true, lastSeenAt: new Date() },
      });

      this.server.emit('presence:update', { userId: payload.sub, isOnline: true, lastSeenAt: new Date().toISOString() });
      this.logger.log(`WS connected: @${payload.username} (${client.id})`);
    } catch (err: any) {
      this.logger.warn(`WS auth rejected: ${err?.message}`);
      client.disconnect(true);
    }
  }

  async handleDisconnect(client: Socket) {
    const user: AuthUserPayload | undefined = client.data.user;
    if (!user) return;

    const userRoom = this.server.sockets.adapter.rooms.get(`user:${user.sub}`);
    if (!userRoom || userRoom.size === 0) {
      await this.redis.srem('online_users', user.sub);
      const now = new Date();
      await this.prisma.user.update({
        where: { id: user.sub },
        data: { isOnline: false, lastSeenAt: now },
      });
      this.server.emit('presence:update', { userId: user.sub, isOnline: false, lastSeenAt: now.toISOString() });
    }
  }

  @SubscribeMessage('conversation:join')
  async handleJoinConversation(@ConnectedSocket() client: Socket, @MessageBody() data: { conversationId: string }) {
    const user: AuthUserPayload = client.data.user;
    if (!user) return;
    await this.messaging.assertMember(data.conversationId, user.sub);
    await client.join(`conv:${data.conversationId}`);
    return { joined: true, conversationId: data.conversationId };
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
      type?: any;
      replyToMessageId?: string;
      isViewOnce?: boolean;
    },
  ) {
    const user: AuthUserPayload = client.data.user;
    if (!user) return { ok: false, error: 'Unauthorized' };

    const message = await this.messaging.sendMessage({
      conversationId: body.conversationId,
      senderId: user.sub,
      senderDeviceId: user.deviceId,
      clientMessageId: body.clientMessageId,
      type: body.type,
      isEncrypted: body.isEncrypted,
      protocol: body.protocol,
      ciphertext: body.ciphertext,
      iv: body.iv,
      keyWrapsJson: body.keyWrapsJson,
      plaintextContent: body.plaintextContent,
      replyToMessageId: body.replyToMessageId,
      isViewOnce: body.isViewOnce,
    });

    // Ensure all members receive the event (even if their socket hasn't joined this new room yet)
    const members = await this.prisma.conversationMember.findMany({
      where: { conversationId: body.conversationId },
      select: { userId: true },
    });
    for (const m of members) {
      this.server.to(`user:${m.userId}`).emit('message:new', message);
    }

    return { ok: true, message };
  }

  @SubscribeMessage('typing:start')
  handleTypingStart(@ConnectedSocket() client: Socket, @MessageBody() data: { conversationId: string }) {
    const user: AuthUserPayload = client.data.user;
    if (!user) return;
    client.to(`conv:${data.conversationId}`).emit('typing:update', {
      conversationId: data.conversationId,
      userId: user.sub,
      username: user.username,
      isTyping: true,
    });
  }

  @SubscribeMessage('typing:stop')
  handleTypingStop(@ConnectedSocket() client: Socket, @MessageBody() data: { conversationId: string }) {
    const user: AuthUserPayload = client.data.user;
    if (!user) return;
    client.to(`conv:${data.conversationId}`).emit('typing:update', {
      conversationId: data.conversationId,
      userId: user.sub,
      username: user.username,
      isTyping: false,
    });
  }

  @SubscribeMessage('message:read')
  async handleRead(
    @ConnectedSocket() client: Socket,
    @MessageBody() data: { conversationId: string; messageIds?: string[] },
  ) {
    const user: AuthUserPayload = client.data.user;
    if (!user) return;
    await this.messaging.markRead(data.conversationId, user.sub, data.messageIds);
    client.to(`conv:${data.conversationId}`).emit('receipt:read', {
      conversationId: data.conversationId,
      userId: user.sub,
      messageIds: data.messageIds,
      readAt: new Date().toISOString(),
    });
  }

  // --- WebRTC Signaling (1:1 and Group Calls) ---
  @SubscribeMessage('call:initiate')
  async handleCallInitiate(
    @ConnectedSocket() client: Socket,
    @MessageBody() data: { conversationId: string; callType: 'VOICE' | 'VIDEO'; offer?: any },
  ) {
    const user: AuthUserPayload = client.data.user;
    if (!user) return;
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
  }

  @SubscribeMessage('call:answer')
  async handleCallAnswer(
    @ConnectedSocket() client: Socket,
    @MessageBody() data: { callId: string; targetUserId: string; answer: any },
  ) {
    const user: AuthUserPayload = client.data.user;
    if (!user) return;
    const call = await this.prisma.call.findUnique({ where: { id: data.callId } });
    if (call) {
      await this.prisma.call.update({
        where: { id: data.callId },
        data: {
          status: CallStatus.ACTIVE,
          answeredAt: call.answeredAt ?? new Date(),
          participantIds: Array.from(new Set([...call.participantIds, user.sub])),
        },
      });
    }
    this.server.to(`user:${data.targetUserId}`).emit('call:answered', {
      callId: data.callId,
      fromUserId: user.sub,
      answer: data.answer,
    });
  }

  @SubscribeMessage('call:ice')
  handleCallIce(
    @ConnectedSocket() client: Socket,
    @MessageBody() data: { callId: string; targetUserId: string; candidate: any },
  ) {
    const user: AuthUserPayload = client.data.user;
    if (!user) return;
    this.server.to(`user:${data.targetUserId}`).emit('call:ice', {
      callId: data.callId,
      fromUserId: user.sub,
      candidate: data.candidate,
    });
  }

  @SubscribeMessage('call:reject')
  async handleCallReject(
    @ConnectedSocket() client: Socket,
    @MessageBody() data: { callId: string; targetUserId: string },
  ) {
    const user: AuthUserPayload = client.data.user;
    if (!user) return;
    await this.prisma.call.update({
      where: { id: data.callId },
      data: { status: CallStatus.REJECTED, endedAt: new Date() },
    });
    this.server.to(`user:${data.targetUserId}`).emit('call:rejected', {
      callId: data.callId,
      fromUserId: user.sub,
    });
  }

  @SubscribeMessage('call:end')
  async handleCallEnd(
    @ConnectedSocket() client: Socket,
    @MessageBody() data: { callId: string; conversationId: string },
  ) {
    const user: AuthUserPayload = client.data.user;
    if (!user) return;
    const call = await this.prisma.call.findUnique({ where: { id: data.callId } });
    if (call) {
      const now = new Date();
      const durationSeconds = call.answeredAt
        ? Math.max(0, Math.round((now.getTime() - call.answeredAt.getTime()) / 1000))
        : 0;
      await this.prisma.call.update({
        where: { id: data.callId },
        data: {
          status: call.answeredAt ? CallStatus.ENDED : CallStatus.MISSED,
          endedAt: now,
          durationSeconds,
        },
      });
    }
    this.server.to(`conv:${data.conversationId}`).emit('call:ended', {
      callId: data.callId,
      endedBy: user.sub,
    });
  }
}
