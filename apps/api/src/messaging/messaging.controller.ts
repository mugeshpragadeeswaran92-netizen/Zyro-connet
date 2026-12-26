import { Body, Controller, Delete, Get, Param, Patch, Post, Query, UseGuards } from '@nestjs/common';
import { ApiBearerAuth, ApiTags } from '@nestjs/swagger';
import { MessageType } from '@prisma/client';
import { Type } from 'class-transformer';
import { IsArray, IsBoolean, IsEnum, IsInt, IsNumber, IsOptional, IsString, Min, ValidateNested } from 'class-validator';
import { MessagingService } from './messaging.service';
import { AuthUserPayload, CurrentUser, JwtAuthGuard } from '../common/auth.guards';
import { PrismaService } from '../common/prisma.service';
import { RealtimeGateway } from '../realtime/realtime.gateway';

class CreateDirectDto {
  @IsString() targetUserId: string;
}

class CreateGroupDto {
  @IsString() title: string;
  @IsOptional() @IsString() description?: string;
  @IsArray() memberIds: string[];
  @IsOptional() @IsBoolean() adminOnlyMessaging?: boolean;
  @IsOptional() @IsString() communityId?: string;
  @IsOptional() @IsNumber() disappearingSeconds?: number;
}

class AddMemberDto {
  @IsString() userId: string;
}

class KeyEnvelopeDto {
  @IsString() recipientUserId: string;
  @IsString() recipientDeviceId: string;
  @IsString() wrappedKey: string;
  @IsString() wrapIv: string;
}

class DistributeGroupKeysDto {
  @IsInt() @Min(1) epoch: number;
  @IsString() senderPublicKeyJwk: string;
  @IsArray() @ValidateNested({ each: true }) @Type(() => KeyEnvelopeDto) envelopes: KeyEnvelopeDto[];
}

class SendMessageDto {
  @IsString() clientMessageId: string;
  @IsOptional() @IsEnum(MessageType) type?: MessageType;
  @IsOptional() @IsBoolean() isEncrypted?: boolean;
  @IsOptional() @IsString() protocol?: string;
  @IsOptional() @IsInt() @Min(1) envelopeVersion?: number;
  @IsOptional() @IsString() algorithm?: string;
  @IsOptional() @IsString() keyId?: string;
  @IsOptional() @IsInt() @Min(1) groupEpoch?: number;
  @IsOptional() @IsString() ciphertext?: string;
  @IsOptional() @IsString() iv?: string;
  @IsOptional() @IsString() keyWrapsJson?: string;
  @IsOptional() @IsString() senderAuthSigB64?: string;
  @IsOptional() @IsString() senderPqcFingerprint?: string;
  @IsOptional() @IsInt() @Min(1) policyVersion?: number;
  @IsOptional() @IsString() plaintextContent?: string;
  @IsOptional() @IsString() replyToMessageId?: string;
  @IsOptional() @IsString() forwardedFromId?: string;
  @IsOptional() @IsBoolean() isViewOnce?: boolean;
}

class EditMessageDto {
  @IsString() ciphertext: string;
  @IsString() iv: string;
  @IsOptional() @IsString() senderAuthSigB64?: string;
}

class ReactionDto {
  @IsString() emoji: string;
}

class ScheduleMessageDto {
  @IsString() ciphertext: string;
  @IsString() iv: string;
  @IsString() sendAt: string;
}

@ApiTags('Conversations & Messaging')
@ApiBearerAuth()
@UseGuards(JwtAuthGuard)
@Controller('conversations')
export class MessagingController {
  constructor(
    private readonly messaging: MessagingService,
    private readonly prisma: PrismaService,
    private readonly realtime: RealtimeGateway,
  ) {}

  @Get()
  list(@CurrentUser() user: AuthUserPayload) {
    return this.messaging.listConversations(user.sub);
  }

  @Post('direct')
  createDirect(@CurrentUser() user: AuthUserPayload, @Body() dto: CreateDirectDto) {
    return this.messaging.createDirectConversation(user.sub, dto.targetUserId);
  }

  @Post('group')
  createGroup(@CurrentUser() user: AuthUserPayload, @Body() dto: CreateGroupDto) {
    return this.messaging.createGroup({ ownerId: user.sub, ...dto });
  }

  @Post(':id/members')
  addMember(@CurrentUser() user: AuthUserPayload, @Param('id') id: string, @Body() dto: AddMemberDto) {
    return this.messaging.addGroupMember(id, user.sub, dto.userId);
  }

  @Delete(':id/members/:userId')
  async removeMember(@CurrentUser() user: AuthUserPayload, @Param('id') id: string, @Param('userId') targetUserId: string) {
    const res = await this.messaging.removeGroupMember(id, user.sub, targetUserId);
    await this.realtime.evictUserFromConversation(id, targetUserId);
    return res;
  }

  @Post(':id/keys/rotate')
  rotateGroupEpoch(@CurrentUser() user: AuthUserPayload, @Param('id') id: string) {
    return this.messaging.rotateGroupEpoch(id, user.sub);
  }

  @Patch(':id/members/:userId/role')
  updateMemberRole(
    @CurrentUser() user: AuthUserPayload,
    @Param('id') id: string,
    @Param('userId') targetUserId: string,
    @Body() body: { role: 'ADMIN' | 'MEMBER' },
  ) {
    return this.messaging.updateGroupMemberRole(id, user.sub, targetUserId, body.role);
  }

  @Post(':id/transfer-ownership')
  transferOwnership(
    @CurrentUser() user: AuthUserPayload,
    @Param('id') id: string,
    @Body() body: { newOwnerUserId: string },
  ) {
    return this.messaging.transferGroupOwnership(id, user.sub, body.newOwnerUserId);
  }

  @Post(':id/invite/regenerate')
  regenerateInvite(@CurrentUser() user: AuthUserPayload, @Param('id') id: string) {
    return this.messaging.regenerateGroupInvite(id, user.sub);
  }

  @Post('join/:inviteCode')
  joinByInvite(@CurrentUser() user: AuthUserPayload, @Param('inviteCode') inviteCode: string) {
    return this.messaging.joinGroupByInvite(user.sub, inviteCode);
  }

  @Delete(':id')
  deleteGroup(@CurrentUser() user: AuthUserPayload, @Param('id') id: string) {
    return this.messaging.deleteGroup(id, user.sub);
  }

  @Get(':id/audit-events')
  listGroupAudit(@CurrentUser() user: AuthUserPayload, @Param('id') id: string) {
    return this.messaging.listGroupAuditEvents(id, user.sub);
  }

  @Post(':id/delivered')
  markDelivered(@CurrentUser() user: AuthUserPayload, @Param('id') id: string, @Body() body: { messageIds: string[] }) {
    return this.messaging.markDelivered(id, user.sub, body.messageIds || []);
  }

  @Post(':id/keys/distribute')
  distributeKeys(
    @CurrentUser() user: AuthUserPayload,
    @Param('id') id: string,
    @Body() dto: DistributeGroupKeysDto,
  ) {
    return this.messaging.distributeGroupKeyEnvelopes({
      conversationId: id,
      senderUserId: user.sub,
      senderDeviceId: user.deviceId,
      epoch: dto.epoch,
      senderPublicKeyJwk: dto.senderPublicKeyJwk,
      envelopes: dto.envelopes,
    });
  }

  @Get(':id/keys')
  getGroupKeys(
    @CurrentUser() user: AuthUserPayload,
    @Param('id') id: string,
    @Query('epoch') epoch?: string,
  ) {
    return this.messaging.getGroupKeyEnvelopesForDevice(
      id,
      user.sub,
      user.deviceId,
      epoch ? parseInt(epoch, 10) : undefined,
    );
  }

  @Get(':id/messages')
  getMessages(
    @CurrentUser() user: AuthUserPayload,
    @Param('id') id: string,
    @Query('limit') limit?: string,
    @Query('before') before?: string,
  ) {
    return this.messaging.getMessages(id, user.sub, limit ? parseInt(limit, 10) : 50, before);
  }

  @Post(':id/messages')
  sendMessage(@CurrentUser() user: AuthUserPayload, @Param('id') id: string, @Body() dto: SendMessageDto) {
    return this.messaging.sendMessage({
      conversationId: id,
      senderId: user.sub,
      senderDeviceId: user.deviceId,
      ...dto,
    });
  }

  @Post(':id/read')
  markRead(@CurrentUser() user: AuthUserPayload, @Param('id') id: string, @Body() body: { messageIds?: string[] }) {
    return this.messaging.markRead(id, user.sub, body.messageIds);
  }

  @Patch(':id/preferences')
  updatePrefs(
    @CurrentUser() user: AuthUserPayload,
    @Param('id') id: string,
    @Body() body: { isMuted?: boolean; isArchived?: boolean; isLocked?: boolean; wallpaper?: string; label?: string },
  ) {
    return this.messaging.updateMemberPrefs(id, user.sub, body);
  }

  @Patch(':id/settings')
  updateSettings(
    @CurrentUser() user: AuthUserPayload,
    @Param('id') id: string,
    @Body() body: { title?: string; description?: string; adminOnlyMessaging?: boolean; disappearingSeconds?: number },
  ) {
    return this.messaging.updateGroupSettings(id, user.sub, body);
  }

  @Post(':id/polls')
  createPoll(
    @CurrentUser() user: AuthUserPayload,
    @Param('id') id: string,
    @Body() body: { question: string; options: string[]; allowMultiple?: boolean },
  ) {
    return this.messaging.createPoll(id, user.sub, body.question, body.options, body.allowMultiple);
  }

  @Post('polls/:optionId/vote')
  votePoll(@CurrentUser() user: AuthUserPayload, @Param('optionId') optionId: string) {
    return this.messaging.votePoll(optionId, user.sub);
  }

  @Post(':id/events')
  createEvent(
    @CurrentUser() user: AuthUserPayload,
    @Param('id') id: string,
    @Body() body: { title: string; description?: string; location?: string; startsAt: string },
  ) {
    return this.messaging.createEvent(id, user.sub, body.title, body.description || '', body.location || '', body.startsAt);
  }

  @Post(':id/schedule')
  async scheduleMessage(
    @CurrentUser() user: AuthUserPayload,
    @Param('id') id: string,
    @Body() dto: ScheduleMessageDto,
  ) {
    await this.messaging.assertMember(id, user.sub);
    return this.prisma.scheduledMessage.create({
      data: {
        conversationId: id,
        senderId: user.sub,
        ciphertext: dto.ciphertext,
        iv: dto.iv,
        sendAt: new Date(dto.sendAt),
      },
    });
  }

  @Patch('messages/:messageId')
  editMessage(@CurrentUser() user: AuthUserPayload, @Param('messageId') messageId: string, @Body() dto: EditMessageDto) {
    return this.messaging.editMessage(messageId, user.sub, dto.ciphertext, dto.iv);
  }

  @Delete('messages/:messageId')
  deleteMessage(
    @CurrentUser() user: AuthUserPayload,
    @Param('messageId') messageId: string,
    @Query('forEveryone') forEveryone?: string,
  ) {
    return this.messaging.deleteMessage(messageId, user.sub, forEveryone === 'true');
  }

  @Post('messages/:messageId/react')
  react(@CurrentUser() user: AuthUserPayload, @Param('messageId') messageId: string, @Body() dto: ReactionDto) {
    return this.messaging.toggleReaction(messageId, user.sub, dto.emoji);
  }

  @Post('messages/:messageId/star')
  star(@CurrentUser() user: AuthUserPayload, @Param('messageId') messageId: string) {
    return this.messaging.toggleStar(messageId, user.sub);
  }

  @Post('messages/:messageId/pin')
  pin(@CurrentUser() user: AuthUserPayload, @Param('messageId') messageId: string) {
    return this.messaging.togglePin(messageId, user.sub);
  }

  @Get('calls/history')
  callHistory(@CurrentUser() user: AuthUserPayload) {
    return this.messaging.getCallHistory(user.sub);
  }
}
