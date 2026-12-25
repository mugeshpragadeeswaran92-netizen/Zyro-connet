import {
  BadRequestException,
  ConflictException,
  ForbiddenException,
  Injectable,
  UnauthorizedException,
  Logger,
} from '@nestjs/common';
import { JwtService } from '@nestjs/jwt';
import * as bcrypt from 'bcryptjs';
import * as crypto from 'crypto';
import { PrismaService } from '../common/prisma.service';
import { RedisService } from '../common/redis.service';
import { AuditService } from '../common/audit.service';
import { AdminRole } from '@prisma/client';

function sha256(val: string): string {
  return crypto.createHash('sha256').update(val).digest('hex');
}

function normalizePhone(countryCode: string, phone: string): string {
  const cc = countryCode.startsWith('+') ? countryCode : `+${countryCode}`;
  const digits = phone.replace(/\D/g, '');
  if (digits.length < 7 || digits.length > 14) {
    throw new BadRequestException('Invalid mobile phone number format');
  }
  return `${cc}${digits}`;
}

@Injectable()
export class AuthService {
  private readonly logger = new Logger(AuthService.name);

  constructor(
    private readonly prisma: PrismaService,
    private readonly redis: RedisService,
    private readonly jwtService: JwtService,
    private readonly audit: AuditService,
  ) {}

  private get accessSecret() {
    return process.env.JWT_ACCESS_SECRET || 'dev_access_secret_zyro_connect_change_me';
  }
  private get refreshSecret() {
    return process.env.JWT_REFRESH_SECRET || 'dev_refresh_secret_zyro_connect_change_me';
  }
  private get isDevOtpEnabled() {
    return process.env.NODE_ENV !== 'production' && process.env.DEV_ALLOW_TEST_OTP !== 'false';
  }

  async requestOtp(countryCode: string, phone: string) {
    const phoneE164 = normalizePhone(countryCode, phone);

    // Rate limit: max 5 OTP requests per phone per 10 minutes
    const rateKey = `otp_rate:${phoneE164}`;
    const count = await this.redis.incrWithExpiry(rateKey, 600);
    if (count > 5) {
      throw new ForbiddenException('Too many OTP requests. Please wait 10 minutes before retrying.');
    }

    const code = String(crypto.randomInt(100000, 999999));
    const codeHash = await bcrypt.hash(code, 8);
    const ttlSeconds = parseInt(process.env.OTP_TTL_SECONDS || '300', 10);
    const maxAttempts = parseInt(process.env.OTP_MAX_ATTEMPTS || '5', 10);
    const expiresAt = new Date(Date.now() + ttlSeconds * 1000);

    const challenge = await this.prisma.otpChallenge.create({
      data: { phoneE164, codeHash, maxAttempts, expiresAt },
    });

    const smsProvider = process.env.SMS_PROVIDER || 'dev_log';
    if (smsProvider === 'dev_log') {
      this.logger.log(`[DEV SMS OTP] To ${phoneE164}: ${code} (expires in ${ttlSeconds}s)`);
    }
    // External adapters (Twilio / MSG91) can be plugged in here once credentials are configured.

    const existingUser = await this.prisma.user.findUnique({
      where: { phoneE164 },
      select: { id: true, username: true, displayName: true },
    });

    return {
      challengeId: challenge.id,
      phoneE164,
      expiresInSeconds: ttlSeconds,
      isExistingUser: Boolean(existingUser),
      provider: smsProvider,
      // Explicitly labeled development-only OTP preview
      ...(this.isDevOtpEnabled ? { devOtpCode: code, devModeNotice: 'Development mode only. Configure Twilio or MSG91 for real SMS.' } : {}),
    };
  }

  async verifyOtpAndAuth(params: {
    countryCode: string;
    phone: string;
    otp: string;
    username?: string;
    displayName?: string;
    email?: string;
    deviceName?: string;
    deviceType?: string;
    identityKeyPub?: string;
    signingKeyPub?: string;
  }) {
    const phoneE164 = normalizePhone(params.countryCode, params.phone);
    const challenge = await this.prisma.otpChallenge.findFirst({
      where: { phoneE164, consumedAt: null },
      orderBy: { createdAt: 'desc' },
    });

    if (!challenge) {
      throw new BadRequestException('No active OTP challenge found. Request a new code.');
    }
    if (new Date() > challenge.expiresAt) {
      throw new BadRequestException('OTP code has expired. Request a new code.');
    }
    if (challenge.attempts >= challenge.maxAttempts) {
      throw new ForbiddenException('Maximum OTP verification attempts exceeded.');
    }

    const match = await bcrypt.compare(params.otp.trim(), challenge.codeHash);
    if (!match) {
      await this.prisma.otpChallenge.update({
        where: { id: challenge.id },
        data: { attempts: { increment: 1 } },
      });
      throw new UnauthorizedException('Invalid OTP code.');
    }

    await this.prisma.otpChallenge.update({
      where: { id: challenge.id },
      data: { consumedAt: new Date() },
    });

    let user = await this.prisma.user.findUnique({ where: { phoneE164 } });

    if (!user) {
      const rawUsername = (params.username || `user_${crypto.randomBytes(3).toString('hex')}`)
        .toLowerCase()
        .replace(/[^a-z0-9_]/g, '')
        .slice(0, 24);
      if (rawUsername.length < 3) {
        throw new BadRequestException('Username must be at least 3 alphanumeric characters.');
      }
      const existingUsername = await this.prisma.user.findUnique({ where: { username: rawUsername } });
      if (existingUsername) {
        throw new ConflictException(`Username "@${rawUsername}" is already taken.`);
      }

      user = await this.prisma.user.create({
        data: {
          phoneE164,
          countryCode: params.countryCode.startsWith('+') ? params.countryCode : `+${params.countryCode}`,
          username: rawUsername,
          email: params.email?.trim() || null,
          displayName: params.displayName?.trim() || rawUsername,
          privacySettings: { create: {} },
        },
      });
      await this.audit.log({
        actorId: user.id,
        action: 'USER_REGISTERED',
        entityType: 'User',
        entityId: user.id,
        metadata: { username: user.username },
      });
    }

    if (user.isSuspended || user.deletedAt) {
      throw new ForbiddenException('This account is suspended or deactivated.');
    }

    return this.createDeviceAndSession({
      user,
      deviceName: params.deviceName || 'ZYRO Web Client',
      deviceType: params.deviceType || 'WEB',
      identityKeyPub: params.identityKeyPub || JSON.stringify({ pending: true }),
      signingKeyPub: params.signingKeyPub,
    });
  }

  async loginWithEmailPassword(email: string, password: string, deviceName = 'ZYRO Admin Portal') {
    const user = await this.prisma.user.findUnique({ where: { email: email.trim().toLowerCase() } });
    if (!user || !user.passwordHash) {
      throw new UnauthorizedException('Invalid email or password.');
    }
    if (user.isSuspended || user.deletedAt) {
      throw new ForbiddenException('Account suspended or deleted.');
    }
    const ok = await bcrypt.compare(password, user.passwordHash);
    if (!ok) {
      throw new UnauthorizedException('Invalid email or password.');
    }
    await this.audit.log({
      actorId: user.id,
      action: 'PASSWORD_LOGIN',
      entityType: 'User',
      entityId: user.id,
      metadata: { role: user.role },
    });
    return this.createDeviceAndSession({
      user,
      deviceName,
      deviceType: 'WEB',
      identityKeyPub: JSON.stringify({ adminPortal: true }),
    });
  }

  private async createDeviceAndSession(params: {
    user: { id: string; username: string; displayName: string; role: AdminRole; email: string | null; avatarUrl: string | null; bio: string; accountMode: string; preferredLocale: string; aiEnabled: boolean };
    deviceName: string;
    deviceType: string;
    identityKeyPub: string;
    signingKeyPub?: string;
    ipAddress?: string;
    userAgent?: string;
  }) {
    const device = await this.prisma.device.create({
      data: {
        userId: params.user.id,
        deviceName: params.deviceName.slice(0, 64),
        deviceType: params.deviceType,
        identityKeyPub: params.identityKeyPub,
        signingKeyPub: params.signingKeyPub,
      },
    });

    const rawRefresh = crypto.randomBytes(48).toString('hex');
    const refreshTokenHash = sha256(rawRefresh);
    const expiresAt = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000);

    const session = await this.prisma.session.create({
      data: {
        userId: params.user.id,
        deviceId: device.id,
        refreshTokenHash,
        userAgent: params.userAgent,
        ipAddress: params.ipAddress,
        expiresAt,
      },
    });

    const accessToken = await this.jwtService.signAsync(
      {
        sub: params.user.id,
        username: params.user.username,
        role: params.user.role,
        deviceId: device.id,
        sessionId: session.id,
      },
      { secret: this.accessSecret, expiresIn: (process.env.JWT_ACCESS_TTL || '15m') as any },
    );

    await this.prisma.notification.create({
      data: {
        userId: params.user.id,
        type: 'DEVICE_LOGIN',
        title: 'New device sign-in',
        body: `Signed in from "${device.deviceName}" (${device.deviceType}). Review devices in Settings if unexpected.`,
      },
    });

    return {
      accessToken,
      refreshToken: rawRefresh,
      deviceId: device.id,
      sessionId: session.id,
      user: {
        id: params.user.id,
        username: params.user.username,
        displayName: params.user.displayName,
        bio: params.user.bio,
        avatarUrl: params.user.avatarUrl,
        role: params.user.role,
        accountMode: params.user.accountMode,
        preferredLocale: params.user.preferredLocale,
        aiEnabled: params.user.aiEnabled,
      },
    };
  }

  async refreshTokens(rawRefreshToken: string) {
    const hash = sha256(rawRefreshToken);
    const session = await this.prisma.session.findUnique({
      where: { refreshTokenHash: hash },
      include: { user: true, device: true },
    });
    if (!session || session.revokedAt || session.device.isRevoked || new Date() > session.expiresAt) {
      throw new UnauthorizedException('Refresh token invalid, revoked, or expired.');
    }

    const newRaw = crypto.randomBytes(48).toString('hex');
    await this.prisma.session.update({
      where: { id: session.id },
      data: {
        refreshTokenHash: sha256(newRaw),
        expiresAt: new Date(Date.now() + 30 * 24 * 60 * 60 * 1000),
      },
    });

    const accessToken = await this.jwtService.signAsync(
      {
        sub: session.user.id,
        username: session.user.username,
        role: session.user.role,
        deviceId: session.deviceId,
        sessionId: session.id,
      },
      { secret: this.accessSecret, expiresIn: (process.env.JWT_ACCESS_TTL || '15m') as any },
    );

    return { accessToken, refreshToken: newRaw, deviceId: session.deviceId };
  }

  async listDevices(userId: string) {
    return this.prisma.device.findMany({
      where: { userId },
      orderBy: { lastActiveAt: 'desc' },
      select: {
        id: true,
        deviceName: true,
        deviceType: true,
        isRevoked: true,
        revokedAt: true,
        lastActiveAt: true,
        createdAt: true,
        identityKeyPub: true,
      },
    });
  }

  async revokeDevice(userId: string, deviceId: string) {
    const device = await this.prisma.device.findFirst({ where: { id: deviceId, userId } });
    if (!device) throw new BadRequestException('Device not found.');

    await this.prisma.device.update({
      where: { id: deviceId },
      data: { isRevoked: true, revokedAt: new Date() },
    });
    await this.prisma.session.updateMany({
      where: { deviceId, userId },
      data: { revokedAt: new Date() },
    });
    await this.audit.log({
      actorId: userId,
      action: 'DEVICE_REVOKED',
      entityType: 'Device',
      entityId: deviceId,
    });
    return { revoked: true, deviceId };
  }

  async createDeviceLinkToken(newDeviceName: string, newDevicePubKey: string) {
    const token = crypto.randomBytes(24).toString('base64url');
    const expiresAt = new Date(Date.now() + 5 * 60 * 1000);
    const req = await this.prisma.deviceLinkRequest.create({
      data: { token, newDeviceName, newDevicePubKey, expiresAt },
    });
    return {
      id: req.id,
      token: req.token,
      qrPayload: JSON.stringify({ type: 'ZYRO_DEVICE_LINK', token: req.token }),
      expiresAt: req.expiresAt,
    };
  }

  async approveDeviceLink(userId: string, token: string) {
    const req = await this.prisma.deviceLinkRequest.findUnique({ where: { token } });
    if (!req || req.status !== 'PENDING' || new Date() > req.expiresAt) {
      throw new BadRequestException('Device link QR expired or invalid.');
    }
    await this.prisma.deviceLinkRequest.update({
      where: { id: req.id },
      data: { status: 'APPROVED', approvedByUserId: userId },
    });
    return { approved: true, newDeviceName: req.newDeviceName };
  }

  async exportUserData(userId: string) {
    const user = await this.prisma.user.findUnique({
      where: { id: userId },
      select: {
        id: true,
        username: true,
        displayName: true,
        bio: true,
        email: true,
        phoneE164: true,
        accountMode: true,
        preferredLocale: true,
        createdAt: true,
        privacySettings: true,
        devices: { select: { id: true, deviceName: true, deviceType: true, createdAt: true, isRevoked: true } },
        contactsOwned: { select: { alias: true, isFavorite: true, createdAt: true, contactUser: { select: { username: true, displayName: true } } } },
        memberships: { select: { role: true, joinedAt: true, conversation: { select: { id: true, type: true, title: true } } } },
      },
    });
    return {
      exportedAt: new Date().toISOString(),
      notice: 'Private message plaintext is never stored on ZYRO Connect servers. Export encrypted history locally from your device.',
      data: user,
    };
  }

  async deleteAccount(userId: string) {
    await this.prisma.session.updateMany({ where: { userId }, data: { revokedAt: new Date() } });
    await this.prisma.device.updateMany({ where: { userId }, data: { isRevoked: true, revokedAt: new Date() } });
    await this.prisma.user.update({
      where: { id: userId },
      data: {
        deletedAt: new Date(),
        isSuspended: true,
        displayName: 'Deleted User',
        bio: '',
        avatarUrl: null,
        phoneE164: `deleted_${userId.slice(0, 8)}_${Date.now()}`,
        username: `deleted_${userId.slice(0, 8)}_${Date.now()}`,
      },
    });
    await this.audit.log({
      actorId: userId,
      action: 'ACCOUNT_DELETED',
      entityType: 'User',
      entityId: userId,
    });
    return { deleted: true };
  }
}
