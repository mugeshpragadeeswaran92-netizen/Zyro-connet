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
import { AdminRole } from '@prisma/client';
import { PrismaService } from '../common/prisma.service';
import { RedisService } from '../common/redis.service';
import { AuditService } from '../common/audit.service';
import { getJwtAccessSecret } from '../common/config';
import {
  buildOtpAuthUri,
  decryptMfaSecret,
  encryptMfaSecret,
  generateBackupCodes,
  generateTotpSecret,
  verifyTotp,
} from '../common/totp';
import { sendOtpSms } from './sms.provider';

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
    return getJwtAccessSecret();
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

    const smsRes = await sendOtpSms(phoneE164, code, ttlSeconds);

    const existingUser = await this.prisma.user.findUnique({
      where: { phoneE164 },
      select: { id: true, username: true, displayName: true },
    });

    return {
      challengeId: challenge.id,
      phoneE164,
      expiresInSeconds: ttlSeconds,
      isExistingUser: Boolean(existingUser),
      provider: smsRes.provider,
      delivered: smsRes.delivered,
      ...(process.env.NODE_ENV !== 'production' && this.isDevOtpEnabled
        ? { devOtpCode: code, devModeNotice: 'Development mode only. Configure Twilio or MSG91 for real SMS.' }
        : {}),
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

    // Admin accounts cannot bypass MFA via OTP login
    if (user.role !== AdminRole.USER) {
      if (user.mfaEnabled) {
        const mfaChallengeToken = await this.signScopedMfaToken(user.id, user.username, user.role, 'mfa_challenge');
        return { mfaRequired: true, mfaChallengeToken, user: { id: user.id, username: user.username, role: user.role } };
      }
      const mfaSetupToken = await this.signScopedMfaToken(user.id, user.username, user.role, 'mfa_setup');
      return { mfaSetupRequired: true, mfaSetupToken, user: { id: user.id, username: user.username, role: user.role } };
    }

    return this.createDeviceAndSession({
      user,
      deviceName: params.deviceName || 'ZYRO Web Client',
      deviceType: params.deviceType || 'WEB',
      identityKeyPub: params.identityKeyPub || JSON.stringify({ pending: true }),
      signingKeyPub: params.signingKeyPub,
      mfaVerified: false,
    });
  }

  private async signScopedMfaToken(
    userId: string,
    username: string,
    role: AdminRole,
    tokenType: 'mfa_challenge' | 'mfa_setup',
  ): Promise<string> {
    return this.jwtService.signAsync(
      { sub: userId, username, role, deviceId: 'mfa_pending', sessionId: 'mfa_pending', tokenType, mfaVerified: false },
      { secret: this.accessSecret, expiresIn: '5m' },
    );
  }

  private async verifyScopedMfaToken(token: string, expected: 'mfa_challenge' | 'mfa_setup') {
    try {
      const payload = await this.jwtService.verifyAsync<any>(token, { secret: this.accessSecret });
      if (payload.tokenType !== expected) {
        throw new UnauthorizedException('Invalid MFA token scope.');
      }
      return payload as { sub: string; username: string; role: AdminRole };
    } catch {
      throw new UnauthorizedException('Invalid or expired MFA token.');
    }
  }

  async registerWithEmail(params: {
    email: string;
    password: string;
    username: string;
    displayName: string;
    phoneE164?: string;
    deviceName?: string;
    deviceType?: string;
    identityKeyPub?: string;
  }) {
    const email = params.email.trim().toLowerCase();
    const rawUsername = params.username.toLowerCase().replace(/[^a-z0-9_]/g, '').slice(0, 24);
    if (rawUsername.length < 3) throw new BadRequestException('Username must be at least 3 alphanumeric characters.');
    if (!params.password || params.password.length < 10) {
      throw new BadRequestException('Password must be at least 10 characters long.');
    }

    const existing = await this.prisma.user.findFirst({
      where: { OR: [{ email }, { username: rawUsername }] },
    });
    if (existing) throw new ConflictException('Email or username is already registered.');

    const phonePlaceholder = params.phoneE164 || `+00${crypto.randomInt(1000000000, 9999999999)}`;
    const passwordHash = await bcrypt.hash(params.password, 12);

    const user = await this.prisma.user.create({
      data: {
        email,
        passwordHash,
        username: rawUsername,
        displayName: params.displayName.trim() || rawUsername,
        phoneE164: phonePlaceholder,
        countryCode: '+00',
        privacySettings: { create: {} },
        notificationPref: { create: {} },
      },
    });

    await this.audit.log({
      actorId: user.id,
      action: 'USER_REGISTERED_EMAIL',
      entityType: 'User',
      entityId: user.id,
      metadata: { username: user.username },
    });

    return this.createDeviceAndSession({
      user,
      deviceName: params.deviceName || 'ZYRO Web Client',
      deviceType: params.deviceType || 'WEB',
      identityKeyPub: params.identityKeyPub || JSON.stringify({ pending: true }),
      mfaVerified: false,
    });
  }

  async logoutSession(userId: string, sessionId: string) {
    await this.prisma.session.updateMany({
      where: { id: sessionId, userId },
      data: { revokedAt: new Date() },
    });
    await this.audit.log({ actorId: userId, action: 'SESSION_LOGOUT', entityType: 'Session', entityId: sessionId });
    return { loggedOut: true };
  }

  async requestPasswordReset(email: string) {
    const normalized = email.trim().toLowerCase();
    const user = await this.prisma.user.findUnique({ where: { email: normalized } });
    // Constant-shape response prevents email enumeration
    if (!user || user.deletedAt) {
      return { ok: true, message: 'If the email is registered, a password recovery link has been issued.' };
    }
    const rawToken = crypto.randomBytes(32).toString('base64url');
    const tokenHash = sha256(rawToken);
    const expiresAt = new Date(Date.now() + 30 * 60 * 1000);
    await this.prisma.passwordResetToken.create({
      data: { userId: user.id, tokenHash, expiresAt },
    });
    await this.audit.log({ actorId: user.id, action: 'PASSWORD_RESET_REQUESTED', entityType: 'User', entityId: user.id });

    return {
      ok: true,
      message: 'If the email is registered, a password recovery link has been issued.',
      // Never return reset token in production API responses
      ...(this.isDevOtpEnabled ? { devResetToken: rawToken } : {}),
    };
  }

  async confirmPasswordReset(token: string, newPassword: string) {
    if (!newPassword || newPassword.length < 10) {
      throw new BadRequestException('New password must be at least 10 characters long.');
    }
    const tokenHash = sha256(token.trim());
    const rec = await this.prisma.passwordResetToken.findUnique({ where: { tokenHash } });
    if (!rec || rec.usedAt || new Date() > rec.expiresAt) {
      throw new BadRequestException('Password reset token is invalid or expired.');
    }
    const passwordHash = await bcrypt.hash(newPassword, 12);
    await this.prisma.$transaction([
      this.prisma.user.update({
        where: { id: rec.userId },
        data: { passwordHash, failedLoginAttempts: 0, lockedUntil: null },
      }),
      this.prisma.passwordResetToken.update({
        where: { id: rec.id },
        data: { usedAt: new Date() },
      }),
      // Revoke all existing sessions on password reset
      this.prisma.session.updateMany({ where: { userId: rec.userId }, data: { revokedAt: new Date() } }),
    ]);
    await this.audit.log({ actorId: rec.userId, action: 'PASSWORD_RESET_COMPLETED', entityType: 'User', entityId: rec.userId });
    return { reset: true };
  }

  async loginWithEmailPassword(
    email: string,
    password: string,
    deviceName = 'ZYRO Admin Portal',
    totpCode?: string,
    backupCode?: string,
  ) {
    const user = await this.prisma.user.findUnique({ where: { email: email.trim().toLowerCase() } });
    if (!user || !user.passwordHash) {
      throw new UnauthorizedException('Invalid email or password.');
    }
    if (user.isSuspended || user.deletedAt) {
      throw new ForbiddenException('Account suspended or deleted.');
    }
    if (user.lockedUntil && user.lockedUntil > new Date()) {
      throw new ForbiddenException('Account temporarily locked due to repeated failed login attempts.');
    }
    const ok = await bcrypt.compare(password, user.passwordHash);
    if (!ok) {
      const attempts = user.failedLoginAttempts + 1;
      const shouldLock = attempts >= 5;
      await this.prisma.user.update({
        where: { id: user.id },
        data: {
          failedLoginAttempts: attempts,
          lockedUntil: shouldLock ? new Date(Date.now() + 15 * 60 * 1000) : null,
        },
      });
      await this.audit.log({
        actorId: user.id,
        action: shouldLock ? 'ACCOUNT_LOCKED_BRUTE_FORCE' : 'PASSWORD_LOGIN_FAILED',
        entityType: 'User',
        entityId: user.id,
        metadata: { role: user.role, attempts },
      });
      throw new UnauthorizedException('Invalid email or password.');
    }

    if (user.failedLoginAttempts > 0 || user.lockedUntil) {
      await this.prisma.user.update({
        where: { id: user.id },
        data: { failedLoginAttempts: 0, lockedUntil: null },
      });
    }

    // Administrator accounts MUST complete MFA verification before receiving an access token
    if (user.role !== AdminRole.USER) {
      if (!user.mfaEnabled) {
        const mfaSetupToken = await this.signScopedMfaToken(user.id, user.username, user.role, 'mfa_setup');
        return {
          mfaSetupRequired: true,
          mfaSetupToken,
          message: 'Administrator MFA enrollment is required before accessing the Admin Portal.',
          user: { id: user.id, username: user.username, role: user.role },
        };
      }

      if (!totpCode && !backupCode) {
        const mfaChallengeToken = await this.signScopedMfaToken(user.id, user.username, user.role, 'mfa_challenge');
        return {
          mfaRequired: true,
          mfaChallengeToken,
          message: 'Enter your 6-digit authenticator TOTP code or a recovery backup code.',
          user: { id: user.id, username: user.username, role: user.role },
        };
      }

      await this.verifyAdminMfaFactor(user, totpCode, backupCode);
    }

    await this.audit.log({
      actorId: user.id,
      action: 'PASSWORD_LOGIN',
      entityType: 'User',
      entityId: user.id,
      metadata: { role: user.role, mfaVerified: user.role !== AdminRole.USER },
    });

    return this.createDeviceAndSession({
      user,
      deviceName,
      deviceType: 'WEB',
      identityKeyPub: JSON.stringify({ adminPortal: true }),
      mfaVerified: user.role !== AdminRole.USER,
    });
  }

  async setupAdminMfa(mfaSetupToken: string) {
    const payload = await this.verifyScopedMfaToken(mfaSetupToken, 'mfa_setup');
    const user = await this.prisma.user.findUnique({ where: { id: payload.sub } });
    if (!user || user.role === AdminRole.USER) {
      throw new ForbiddenException('MFA setup is only available for administrator accounts here.');
    }
    if (user.mfaEnabled) {
      throw new ConflictException('MFA is already enabled for this administrator account.');
    }

    const secret = generateTotpSecret();
    const encrypted = encryptMfaSecret(secret);
    await this.prisma.user.update({
      where: { id: user.id },
      data: { mfaSecretEnc: encrypted },
    });

    const otpauthUri = buildOtpAuthUri(secret, user.email || user.username);
    return {
      secret,
      otpauthUri,
      issuer: 'ZYRO Connect Admin',
      account: user.email || user.username,
    };
  }

  async enableAdminMfa(mfaSetupToken: string, totpCode: string, deviceName = 'ZYRO Admin Portal') {
    const payload = await this.verifyScopedMfaToken(mfaSetupToken, 'mfa_setup');
    const user = await this.prisma.user.findUnique({ where: { id: payload.sub } });
    if (!user || !user.mfaSecretEnc) {
      throw new BadRequestException('Call /auth/mfa/setup first to generate an authenticator secret.');
    }
    if (user.mfaEnabled) {
      throw new ConflictException('MFA is already enabled.');
    }

    const secret = decryptMfaSecret(user.mfaSecretEnc);
    const matchedStep = verifyTotp(secret, totpCode);
    if (matchedStep === null) {
      throw new UnauthorizedException('Invalid 6-digit TOTP verification code.');
    }

    const backupCodes = generateBackupCodes(8);
    const backupCodeHashes = await Promise.all(backupCodes.map((c) => bcrypt.hash(c, 10)));

    const updated = await this.prisma.user.update({
      where: { id: user.id },
      data: {
        mfaEnabled: true,
        mfaBackupCodeHashes: backupCodeHashes,
      },
    });

    await this.redis.set(`mfa_used:${user.id}:${matchedStep}`, '1', 120);
    await this.audit.log({
      actorId: user.id,
      action: 'ADMIN_MFA_ENABLED',
      entityType: 'User',
      entityId: user.id,
    });

    const session = await this.createDeviceAndSession({
      user: updated,
      deviceName,
      deviceType: 'WEB',
      identityKeyPub: JSON.stringify({ adminPortal: true }),
      mfaVerified: true,
    });

    return {
      ...session,
      mfaEnabled: true,
      backupCodes,
      backupCodesNotice: 'Store these one-time recovery codes safely. They will not be shown again.',
    };
  }

  async verifyAdminMfaChallenge(params: {
    mfaChallengeToken: string;
    totpCode?: string;
    backupCode?: string;
    deviceName?: string;
  }) {
    const payload = await this.verifyScopedMfaToken(params.mfaChallengeToken, 'mfa_challenge');
    const user = await this.prisma.user.findUnique({ where: { id: payload.sub } });
    if (!user || !user.mfaEnabled || user.isSuspended || user.deletedAt) {
      throw new UnauthorizedException('MFA verification unavailable for this account.');
    }

    await this.verifyAdminMfaFactor(user, params.totpCode, params.backupCode);

    await this.audit.log({
      actorId: user.id,
      action: 'ADMIN_MFA_VERIFIED',
      entityType: 'User',
      entityId: user.id,
      metadata: { method: params.totpCode ? 'totp' : 'backup_code' },
    });

    return this.createDeviceAndSession({
      user,
      deviceName: params.deviceName || 'ZYRO Admin Portal',
      deviceType: 'WEB',
      identityKeyPub: JSON.stringify({ adminPortal: true }),
      mfaVerified: true,
    });
  }

  private async verifyAdminMfaFactor(
    user: { id: string; mfaSecretEnc: string | null; mfaBackupCodeHashes: string[] },
    totpCode?: string,
    backupCode?: string,
  ) {
    // Rate limit MFA attempts: max 8 attempts per 5 minutes
    const rateKey = `mfa_rate:${user.id}`;
    const count = await this.redis.incrWithExpiry(rateKey, 300);
    if (count > 8) {
      throw new ForbiddenException('Too many MFA attempts. Wait 5 minutes before retrying.');
    }

    if (totpCode) {
      if (!user.mfaSecretEnc) {
        throw new UnauthorizedException('MFA secret is not configured.');
      }
      const secret = decryptMfaSecret(user.mfaSecretEnc);
      const matchedStep = verifyTotp(secret, totpCode);
      if (matchedStep === null) {
        throw new UnauthorizedException('Invalid TOTP code.');
      }
      // Replay protection: reject reuse of a TOTP code within its validity window
      const replayKey = `mfa_used:${user.id}:${matchedStep}`;
      const alreadyUsed = await this.redis.get(replayKey);
      if (alreadyUsed) {
        throw new UnauthorizedException('TOTP code has already been used. Wait for the next code.');
      }
      await this.redis.set(replayKey, '1', 120);
      return;
    }

    if (backupCode) {
      const normalized = backupCode.trim().toUpperCase();
      let matchedIndex = -1;
      for (let i = 0; i < user.mfaBackupCodeHashes.length; i++) {
        if (await bcrypt.compare(normalized, user.mfaBackupCodeHashes[i])) {
          matchedIndex = i;
          break;
        }
      }
      if (matchedIndex === -1) {
        throw new UnauthorizedException('Invalid backup recovery code.');
      }
      // Single-use backup code: remove hash after consumption
      const remaining = user.mfaBackupCodeHashes.filter((_, idx) => idx !== matchedIndex);
      await this.prisma.user.update({
        where: { id: user.id },
        data: { mfaBackupCodeHashes: remaining },
      });
      return;
    }

    throw new BadRequestException('Provide either totpCode or backupCode.');
  }

  private async createDeviceAndSession(params: {
    user: {
      id: string;
      username: string;
      displayName: string;
      role: AdminRole;
      email: string | null;
      avatarUrl: string | null;
      bio: string;
      accountMode: string;
      preferredLocale: string;
      aiEnabled: boolean;
      mfaEnabled?: boolean;
    };
    deviceName: string;
    deviceType: string;
    identityKeyPub: string;
    signingKeyPub?: string;
    registrationProof?: string;
    mfaVerified: boolean;
    ipAddress?: string;
    userAgent?: string;
  }) {
    let identityKeyFingerprint: string | null = null;
    const isNonE2eePlaceholder =
      params.identityKeyPub.includes('"pending"') || params.identityKeyPub.includes('"adminPortal"');
    if (!isNonE2eePlaceholder) {
      const {
        parseStrictPublicP256Jwk,
        computeIdentityFingerprint,
        verifyEcdsaP256Proof,
      } = await import('../common/crypto-identity');
      try {
        parseStrictPublicP256Jwk(params.identityKeyPub);
      } catch (err: any) {
        throw new BadRequestException(err?.message || 'Invalid identityKeyPub.');
      }
      identityKeyFingerprint = computeIdentityFingerprint(params.identityKeyPub);
      if (params.signingKeyPub) {
        try {
          parseStrictPublicP256Jwk(params.signingKeyPub);
        } catch (err: any) {
          throw new BadRequestException(err?.message || 'Invalid signingKeyPub.');
        }
        if (params.registrationProof) {
          const proofMsg = `zyro-device-reg:${params.user.id}:${identityKeyFingerprint}`;
          if (!verifyEcdsaP256Proof(params.signingKeyPub, proofMsg, params.registrationProof)) {
            throw new BadRequestException('Invalid ECDSA P-256 registrationProof for device registration.');
          }
        }
      }
    }

    const device = await this.prisma.device.create({
      data: {
        userId: params.user.id,
        deviceName: params.deviceName.slice(0, 64),
        deviceType: params.deviceType,
        identityKeyPub: params.identityKeyPub,
        identityKeyFingerprint,
        signingKeyPub: params.signingKeyPub,
      },
    });

    const rawRefresh = crypto.randomBytes(48).toString('hex');
    const refreshTokenHash = sha256(rawRefresh);
    const csrfToken = crypto.randomBytes(24).toString('hex');
    const csrfTokenHash = sha256(csrfToken);
    const familyId = crypto.randomUUID();
    const expiresAt = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000);

    const session = await this.prisma.session.create({
      data: {
        userId: params.user.id,
        deviceId: device.id,
        familyId,
        refreshTokenHash,
        csrfTokenHash,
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
        mfaVerified: params.mfaVerified,
        tokenType: 'access',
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
      csrfToken,
      deviceId: device.id,
      sessionId: session.id,
      identityKeyFingerprint,
      mfaVerified: params.mfaVerified,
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
        mfaEnabled: Boolean(params.user.mfaEnabled),
      },
    };
  }

  async refreshTokens(rawRefreshToken: string, csrfToken?: string) {
    if (!rawRefreshToken) {
      throw new UnauthorizedException('Refresh token is required.');
    }
    const hash = sha256(rawRefreshToken);

    // V2.1 FIX: Refresh-token REPLAY detection!
    // If an already-rotated token is presented again, revoke the entire session family immediately.
    const replayed = await this.prisma.session.findUnique({
      where: { previousRefreshTokenHash: hash },
    });
    if (replayed) {
      const now = new Date();
      await this.prisma.session.updateMany({
        where: replayed.familyId ? { familyId: replayed.familyId } : { deviceId: replayed.deviceId },
        data: { revokedAt: now },
      });
      await this.prisma.device.update({
        where: { id: replayed.deviceId },
        data: { isRevoked: true, revokedAt: now },
      });
      await this.prisma.devicePqcIdentity.updateMany({
        where: { deviceId: replayed.deviceId },
        data: { revokedAt: now },
      });
      await this.audit.log({
        actorId: replayed.userId,
        action: 'REFRESH_TOKEN_REPLAY_DETECTED',
        entityType: 'Session',
        entityId: replayed.id,
        metadata: { deviceId: replayed.deviceId, familyId: replayed.familyId },
      });
      await this.prisma.securityMonitorEvent
        .create({
          data: {
            eventType: 'SUSPICIOUS_LOGIN',
            severity: 'CRITICAL',
            userId: replayed.userId,
            deviceId: replayed.deviceId,
            metadata: { reason: 'REFRESH_TOKEN_REPLAY_DETECTED' },
          },
        })
        .catch(() => {});
      throw new UnauthorizedException('Security alert: refresh token reuse detected. Device session revoked.');
    }

    const session = await this.prisma.session.findUnique({
      where: { refreshTokenHash: hash },
      include: { user: true, device: true },
    });
    if (
      !session ||
      session.revokedAt ||
      session.device.isRevoked ||
      session.user.isSuspended ||
      session.user.deletedAt ||
      new Date() > session.expiresAt
    ) {
      throw new UnauthorizedException('Refresh token invalid, revoked, or expired.');
    }

    if (csrfToken !== undefined) {
      if (!session.csrfTokenHash || sha256(csrfToken) !== session.csrfTokenHash) {
        await this.prisma.securityMonitorEvent
          .create({
            data: {
              eventType: 'AUTH_FAILED',
              severity: 'HIGH',
              userId: session.userId,
              deviceId: session.deviceId,
              metadata: { reason: 'REFRESH_CSRF_MISMATCH' },
            },
          })
          .catch(() => {});
        throw new UnauthorizedException('CSRF token mismatch on session refresh.');
      }
    }

    const mfaVerified = session.user.role !== AdminRole.USER ? session.user.mfaEnabled : false;
    if (session.user.role !== AdminRole.USER && !session.user.mfaEnabled) {
      throw new UnauthorizedException('Administrator MFA must be configured to refresh session.');
    }

    const newRaw = crypto.randomBytes(48).toString('hex');
    const newCsrf = crypto.randomBytes(24).toString('hex');
    await this.prisma.session.update({
      where: { id: session.id },
      data: {
        previousRefreshTokenHash: hash,
        refreshTokenHash: sha256(newRaw),
        csrfTokenHash: sha256(newCsrf),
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
        mfaVerified,
        tokenType: 'access',
      },
      { secret: this.accessSecret, expiresIn: (process.env.JWT_ACCESS_TTL || '15m') as any },
    );

    return { accessToken, refreshToken: newRaw, csrfToken: newCsrf, deviceId: session.deviceId, mfaVerified };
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

    const now = new Date();
    await this.prisma.device.update({
      where: { id: deviceId },
      data: { isRevoked: true, revokedAt: now },
    });
    await this.prisma.devicePqcIdentity.updateMany({
      where: { deviceId, userId },
      data: { revokedAt: now },
    });
    await this.prisma.session.updateMany({
      where: { deviceId, userId },
      data: { revokedAt: now },
    });

    // Bump groupEpoch on every group conversation this user belongs to so remaining clients rotate sender keys
    const memberships = await this.prisma.conversationMember.findMany({
      where: { userId },
      select: { conversationId: true, conversation: { select: { type: true } } },
    });
    for (const m of memberships) {
      if (m.conversation.type === 'GROUP' || m.conversation.type === 'COMMUNITY_ANNOUNCEMENT') {
        await this.prisma.conversation.update({
          where: { id: m.conversationId },
          data: { groupEpoch: { increment: 1 } },
        });
      }
    }

    await this.audit.log({
      actorId: userId,
      action: 'DEVICE_REVOKED',
      entityType: 'Device',
      entityId: deviceId,
    });
    await this.prisma.securityMonitorEvent
      .create({
        data: {
          eventType: 'DEVICE_REVOKED',
          severity: 'INFO',
          userId,
          deviceId,
          metadata: { source: 'USER_DEVICE_MANAGEMENT' },
        },
      })
      .catch(() => {});
    return { revoked: true, deviceId };
  }

  async createDeviceLinkToken(newDeviceName: string, newDevicePubKey: string, newDeviceType = 'WEB', newDevicePqcPubJson?: string) {
    const token = crypto.randomBytes(24).toString('base64url');
    const expiresAt = new Date(Date.now() + 5 * 60 * 1000);
    const req = await this.prisma.deviceLinkRequest.create({
      data: { token, newDeviceName, newDeviceType, newDevicePubKey, newDevicePqcPubJson: newDevicePqcPubJson ?? null, expiresAt },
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
    if (!req) {
      throw new BadRequestException('Device link QR expired or invalid.');
    }
    if (req.consumedAt || req.status !== 'PENDING') {
      await this.prisma.securityMonitorEvent
        .create({
          data: {
            eventType: 'DEVICE_LINK_REPLAY_REJECTED',
            severity: 'HIGH',
            userId,
            metadata: { linkId: req.id, status: req.status, reason: 'NON_PENDING_APPROVAL_ATTEMPT' },
          },
        })
        .catch(() => {});
      throw new BadRequestException('Device link QR has already been used or invalidated.');
    }
    if (new Date() > req.expiresAt) {
      await this.prisma.deviceLinkRequest.update({ where: { id: req.id }, data: { status: 'EXPIRED' } });
      throw new BadRequestException('Device link QR expired.');
    }
    await this.prisma.deviceLinkRequest.update({
      where: { id: req.id },
      data: { status: 'APPROVED', approvedByUserId: userId, approvedAt: new Date() },
    });
    await this.audit.log({
      actorId: userId,
      action: 'DEVICE_LINK_APPROVED',
      entityType: 'DeviceLinkRequest',
      entityId: req.id,
    });
    return { approved: true, newDeviceName: req.newDeviceName };
  }

  async completeDeviceLink(token: string) {
    const now = new Date();
    const existing = await this.prisma.deviceLinkRequest.findUnique({ where: { token } });
    if (!existing) {
      throw new BadRequestException('Invalid device link token.');
    }
    if (existing.consumedAt || existing.status === 'CONSUMED') {
      await this.prisma.securityMonitorEvent
        .create({
          data: {
            eventType: 'DEVICE_LINK_REPLAY_REJECTED',
            severity: 'CRITICAL',
            userId: existing.approvedByUserId || undefined,
            metadata: { linkId: existing.id, reason: 'SINGLE_USE_LINK_REPLAY_ATTEMPT' },
          },
        })
        .catch(() => {});
      throw new UnauthorizedException('Device link token has already been consumed (single-use only).');
    }
    if (existing.status !== 'APPROVED' || !existing.approvedByUserId || now > existing.expiresAt) {
      throw new BadRequestException('Device link token is not approved or has expired.');
    }

    // Atomic single-use transition APPROVED -> CONSUMED
    const claim = await this.prisma.deviceLinkRequest.updateMany({
      where: {
        id: existing.id,
        status: 'APPROVED',
        consumedAt: null,
        expiresAt: { gt: now },
      },
      data: { status: 'CONSUMED', consumedAt: now },
    });
    if (claim.count === 0) {
      throw new UnauthorizedException('Device link token already consumed concurrently.');
    }

    const user = await this.prisma.user.findUnique({ where: { id: existing.approvedByUserId } });
    if (!user || user.isSuspended || user.deletedAt) {
      throw new UnauthorizedException('Approving user account is not active.');
    }

    await this.audit.log({
      actorId: user.id,
      action: 'DEVICE_LINK_CONSUMED',
      entityType: 'DeviceLinkRequest',
      entityId: existing.id,
    });

    return this.createDeviceAndSession({
      user,
      deviceName: existing.newDeviceName,
      deviceType: existing.newDeviceType || 'WEB',
      identityKeyPub: existing.newDevicePubKey,
      mfaVerified: false,
    });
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
        contactsOwned: {
          select: {
            alias: true,
            isFavorite: true,
            createdAt: true,
            contactUser: { select: { username: true, displayName: true } },
          },
        },
        memberships: {
          select: { role: true, joinedAt: true, conversation: { select: { id: true, type: true, title: true } } },
        },
      },
    });
    return {
      exportedAt: new Date().toISOString(),
      notice:
        'Private message plaintext is never stored on ZYRO Connect servers. Export encrypted history locally from your device.',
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
