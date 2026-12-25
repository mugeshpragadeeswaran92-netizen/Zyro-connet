import {
  BadRequestException,
  Body,
  Controller,
  Delete,
  Get,
  NotFoundException,
  Param,
  Patch,
  Post,
  Put,
  Query,
  UseGuards,
} from '@nestjs/common';
import { ApiBearerAuth, ApiTags } from '@nestjs/swagger';
import { IsBoolean, IsEnum, IsOptional, IsString } from 'class-validator';
import { AccountMode } from '@prisma/client';
import { PrismaService } from '../common/prisma.service';
import { AuthUserPayload, CurrentUser, JwtAuthGuard } from '../common/auth.guards';

class UpdateProfileDto {
  @IsOptional() @IsString() displayName?: string;
  @IsOptional() @IsString() bio?: string;
  @IsOptional() @IsString() avatarUrl?: string;
  @IsOptional() @IsString() preferredLocale?: string;
  @IsOptional() @IsEnum(AccountMode) accountMode?: AccountMode;
  @IsOptional() @IsBoolean() aiEnabled?: boolean;
}

class UpdateDeviceKeyDto {
  @IsString() identityKeyPub: string;
  @IsOptional() @IsString() signingKeyPub?: string;
  @IsOptional() @IsString() registrationProof?: string;
}

class ReportDto {
  @IsString() targetType: string;
  @IsString() targetId: string;
  @IsOptional() @IsString() reportedUserId?: string;
  @IsString() reason: string;
  @IsOptional() @IsString() evidenceNote?: string;
}

@ApiTags('Users, Privacy & Contacts')
@ApiBearerAuth()
@UseGuards(JwtAuthGuard)
@Controller('users')
export class UsersController {
  constructor(private readonly prisma: PrismaService) {}

  @Get('me')
  async getMe(@CurrentUser() user: AuthUserPayload) {
    return this.prisma.user.findUnique({
      where: { id: user.sub },
      select: {
        id: true,
        username: true,
        displayName: true,
        bio: true,
        avatarUrl: true,
        phoneE164: true,
        email: true,
        role: true,
        accountMode: true,
        preferredLocale: true,
        aiEnabled: true,
        isOnline: true,
        lastSeenAt: true,
        privacySettings: true,
      },
    });
  }

  @Patch('me')
  async updateMe(@CurrentUser() user: AuthUserPayload, @Body() dto: UpdateProfileDto) {
    return this.prisma.user.update({
      where: { id: user.sub },
      data: dto,
      select: {
        id: true,
        username: true,
        displayName: true,
        bio: true,
        avatarUrl: true,
        accountMode: true,
        preferredLocale: true,
        aiEnabled: true,
      },
    });
  }

  @Put('me/device-key')
  async updateDeviceKey(@CurrentUser() user: AuthUserPayload, @Body() dto: UpdateDeviceKeyDto) {
    const {
      parseStrictPublicP256Jwk,
      computeIdentityFingerprint,
      verifyEcdsaP256Proof,
    } = await import('../common/crypto-identity');

    try {
      parseStrictPublicP256Jwk(dto.identityKeyPub);
    } catch (err: any) {
      throw new BadRequestException(err?.message || 'identityKeyPub must be a valid public EC P-256 JWK.');
    }
    if (dto.signingKeyPub) {
      try {
        parseStrictPublicP256Jwk(dto.signingKeyPub);
      } catch (err: any) {
        throw new BadRequestException(err?.message || 'signingKeyPub must be a valid public EC P-256 JWK.');
      }
    }

    const newFingerprint = computeIdentityFingerprint(dto.identityKeyPub);

    const current = await this.prisma.device.findFirst({
      where: { id: user.deviceId, userId: user.sub, isRevoked: false },
    });
    if (!current) throw new NotFoundException('Active device not found.');
    if (current.identityKeyPub.includes('"adminPortal"')) {
      throw new BadRequestException('Administrative portal devices cannot register E2EE messaging keys.');
    }

    const keyChanged = current.identityKeyFingerprint !== newFingerprint;

    // Require cryptographic ECDSA P-256 proof signed by the device's bound signingKeyPub when rotating keys
    if (keyChanged && current.signingKeyPub) {
      const proofMsg = `zyro-key-rotate:${current.id}:${newFingerprint}`;
      if (!dto.registrationProof || !verifyEcdsaP256Proof(current.signingKeyPub, proofMsg, dto.registrationProof)) {
        throw new BadRequestException(
          'Device key rotation requires a valid ECDSA P-256 registrationProof signed by the existing device signing key.',
        );
      }
    } else if (dto.signingKeyPub && dto.registrationProof) {
      const proofMsg = `zyro-key-rotate:${current.id}:${newFingerprint}`;
      if (!verifyEcdsaP256Proof(dto.signingKeyPub, proofMsg, dto.registrationProof)) {
        throw new BadRequestException('Invalid ECDSA P-256 registrationProof for supplied signingKeyPub.');
      }
    }

    const updated = await this.prisma.$transaction(async (tx) => {
      if (keyChanged) {
        await tx.deviceKeyHistory.create({
          data: {
            userId: user.sub,
            deviceId: current.id,
            previousKeyPub: current.identityKeyPub,
            previousFingerprint: current.identityKeyFingerprint,
            newKeyPub: dto.identityKeyPub,
            newFingerprint,
            reason: 'KEY_ROTATED',
          },
        });
        await tx.notification.create({
          data: {
            userId: user.sub,
            type: 'SECURITY',
            title: 'Identity key changed',
            body: `Your device "${current.deviceName}" rotated its identity key (fingerprint ${newFingerprint.slice(0, 12)}…).`,
          },
        });
      }
      return tx.device.update({
        where: { id: current.id },
        data: {
          identityKeyPub: dto.identityKeyPub,
          identityKeyFingerprint: newFingerprint,
          identityKeyVersion: keyChanged ? { increment: 1 } : current.identityKeyVersion,
          identityKeyUpdatedAt: keyChanged ? new Date() : current.identityKeyUpdatedAt,
          signingKeyPub: dto.signingKeyPub ?? current.signingKeyPub,
          lastActiveAt: new Date(),
        },
        select: {
          id: true,
          deviceName: true,
          identityKeyPub: true,
          identityKeyFingerprint: true,
          identityKeyVersion: true,
        },
      });
    });

    return { ...updated, keyChanged };
  }

  @Post('devices/:deviceId/verify-key')
  async verifyDeviceKey(@CurrentUser() _user: AuthUserPayload, @Param('deviceId') deviceId: string) {
    const dev = await this.prisma.device.findUnique({ where: { id: deviceId } });
    if (!dev || dev.isRevoked) throw new NotFoundException('Active device not found.');
    return this.prisma.device.update({
      where: { id: deviceId },
      data: { keyVerifiedAt: new Date() },
      select: { id: true, identityKeyFingerprint: true, keyVerifiedAt: true },
    });
  }

  @Put('me/privacy')
  async updatePrivacy(@CurrentUser() user: AuthUserPayload, @Body() body: Record<string, any>) {
    const allowed = [
      'profilePhotoVisibility',
      'onlineStatusVisibility',
      'lastSeenVisibility',
      'readReceiptsEnabled',
      'phoneNumberVisibility',
      'usernameDiscoverable',
      'statusVisibility',
      'groupInvitePolicy',
      'incomingCallPolicy',
      'silenceUnknownCallers',
      'showNotificationPreview',
      'aiDataSharingConsent',
    ];
    const data: Record<string, any> = {};
    for (const k of allowed) {
      if (k in body) data[k] = body[k];
    }
    return this.prisma.userPrivacySettings.upsert({
      where: { userId: user.sub },
      update: data,
      create: { userId: user.sub, ...data },
    });
  }

  /**
   * Username-based discovery — never exposes phone numbers to prevent enumeration.
   */
  @Get('search')
  async searchByUsername(@CurrentUser() user: AuthUserPayload, @Query('q') q: string) {
    const query = (q || '').trim().toLowerCase().replace(/^@/, '');
    if (query.length < 2) return [];
    const results = await this.prisma.user.findMany({
      where: {
        id: { not: user.sub },
        deletedAt: null,
        isSuspended: false,
        OR: [
          { username: { contains: query, mode: 'insensitive' } },
          { displayName: { contains: query, mode: 'insensitive' } },
        ],
        privacySettings: { usernameDiscoverable: true },
      },
      take: 20,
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
          select: { id: true, deviceName: true, identityKeyPub: true, identityKeyFingerprint: true, identityKeyVersion: true },
        },
      },
    });
    return results;
  }

  /**
   * Fetch active public key bundles & key-change history for a user.
   */
  @Get(':userId/keys')
  async getPublicKeys(@Param('userId') userId: string) {
    const target = await this.prisma.user.findUnique({
      where: { id: userId },
      select: {
        id: true,
        username: true,
        displayName: true,
        devices: {
          where: { isRevoked: false },
          select: {
            id: true,
            deviceName: true,
            deviceType: true,
            identityKeyPub: true,
            identityKeyFingerprint: true,
            identityKeyVersion: true,
            identityKeyUpdatedAt: true,
            keyVerifiedAt: true,
            signingKeyPub: true,
            createdAt: true,
            keyHistory: { orderBy: { createdAt: 'desc' }, take: 5 },
          },
        },
      },
    });
    if (!target) throw new NotFoundException('User not found');
    return target;
  }

  @Get('contacts')
  async listContacts(@CurrentUser() user: AuthUserPayload) {
    return this.prisma.contact.findMany({
      where: { ownerId: user.sub },
      include: {
        contactUser: {
          select: { id: true, username: true, displayName: true, bio: true, avatarUrl: true, isOnline: true, lastSeenAt: true },
        },
      },
      orderBy: [{ isFavorite: 'desc' }, { createdAt: 'desc' }],
    });
  }

  @Post('contacts/:contactUserId')
  async addContact(
    @CurrentUser() user: AuthUserPayload,
    @Param('contactUserId') contactUserId: string,
    @Body() body: { alias?: string; isFavorite?: boolean },
  ) {
    return this.prisma.contact.upsert({
      where: { ownerId_contactUserId: { ownerId: user.sub, contactUserId } },
      update: { alias: body.alias, isFavorite: body.isFavorite ?? false },
      create: { ownerId: user.sub, contactUserId, alias: body.alias, isFavorite: body.isFavorite ?? false },
    });
  }

  @Post('block/:targetId')
  async blockUser(@CurrentUser() user: AuthUserPayload, @Param('targetId') targetId: string) {
    return this.prisma.blockedUser.upsert({
      where: { blockerId_blockedId: { blockerId: user.sub, blockedId: targetId } },
      update: {},
      create: { blockerId: user.sub, blockedId: targetId },
    });
  }

  @Delete('block/:targetId')
  async unblockUser(@CurrentUser() user: AuthUserPayload, @Param('targetId') targetId: string) {
    await this.prisma.blockedUser.deleteMany({ where: { blockerId: user.sub, blockedId: targetId } });
    return { unblocked: true };
  }

  @Get('blocked')
  async listBlocked(@CurrentUser() user: AuthUserPayload) {
    return this.prisma.blockedUser.findMany({
      where: { blockerId: user.sub },
      include: { blocked: { select: { id: true, username: true, displayName: true } } },
    });
  }

  @Post('reports')
  async createReport(@CurrentUser() user: AuthUserPayload, @Body() dto: ReportDto) {
    return this.prisma.report.create({
      data: {
        reporterId: user.sub,
        reportedUserId: dto.reportedUserId,
        targetType: dto.targetType,
        targetId: dto.targetId,
        reason: dto.reason,
        evidenceNote: dto.evidenceNote,
      },
    });
  }

  @Get('notifications')
  async getNotifications(@CurrentUser() user: AuthUserPayload) {
    return this.prisma.notification.findMany({
      where: { userId: user.sub },
      orderBy: { createdAt: 'desc' },
      take: 50,
    });
  }

  @Patch('notifications/read-all')
  async markNotificationsRead(@CurrentUser() user: AuthUserPayload) {
    await this.prisma.notification.updateMany({ where: { userId: user.sub, isRead: false }, data: { isRead: true } });
    return { ok: true };
  }

  @Get('me/notification-preferences')
  async getNotificationPrefs(@CurrentUser() user: AuthUserPayload) {
    return this.prisma.notificationPreference.upsert({
      where: { userId: user.sub },
      update: {},
      create: { userId: user.sub },
    });
  }

  @Put('me/notification-preferences')
  async updateNotificationPrefs(@CurrentUser() user: AuthUserPayload, @Body() body: Record<string, any>) {
    const allowed = [
      'messagePush',
      'callPush',
      'groupPush',
      'channelPush',
      'mentionPush',
      'quietHoursEnabled',
      'quietHoursStart',
      'quietHoursEnd',
      'soundEnabled',
    ];
    const data: Record<string, any> = {};
    for (const k of allowed) {
      if (k in body) data[k] = body[k];
    }
    return this.prisma.notificationPreference.upsert({
      where: { userId: user.sub },
      update: data,
      create: { userId: user.sub, ...data },
    });
  }

  @Get('me/qr')
  async getMyProfileQr(@CurrentUser() user: AuthUserPayload) {
    const u = await this.prisma.user.findUnique({
      where: { id: user.sub },
      select: { id: true, username: true, displayName: true },
    });
    if (!u) throw new NotFoundException('User not found.');
    return {
      payload: JSON.stringify({ type: 'ZYRO_PROFILE', userId: u.id, username: u.username, displayName: u.displayName }),
      username: u.username,
    };
  }

  @Get('me/sessions')
  async listMySessions(@CurrentUser() user: AuthUserPayload) {
    return this.prisma.session.findMany({
      where: { userId: user.sub, revokedAt: null },
      select: {
        id: true,
        deviceId: true,
        ipAddress: true,
        userAgent: true,
        createdAt: true,
        expiresAt: true,
        device: { select: { deviceName: true, deviceType: true, lastActiveAt: true } },
      },
      orderBy: { createdAt: 'desc' },
    });
  }
}
