import {
  BadRequestException,
  ConflictException,
  ForbiddenException,
  HttpException,
  Injectable,
  Logger,
  NotFoundException,
} from '@nestjs/common';
import { PrismaService } from '../common/prisma.service';
import { canonicalizeP256Jwk, parseStrictPublicP256Jwk } from '../common/crypto-identity';
import { PQC_ALGORITHM_ID } from '@zyro/shared';
import {
  decryptSecretAtRest,
  encryptSecretAtRest,
  generatePkcePair,
  generateRandomToken,
  redactOAuthSecrets,
  sha256Hex,
} from './drive-crypto.util';
import {
  ALLOWED_DRIVE_SCOPES,
  ALLOWED_SIGN_IN_SCOPES,
  DriveProviderError,
  GoogleDriveProvider,
} from './drive-provider';

export const APP_STORAGE_QUOTA_BYTES = 1024 * 1024 * 1024; // 1 GiB (1,073,741,824 bytes)
const MAX_SINGLE_FILE_BYTES = 100 * 1024 * 1024; // 100 MiB
const OAUTH_STATE_TTL_MS = 10 * 60 * 1000;
const RESERVATION_TTL_MS = 60 * 60 * 1000; // 1 hour for resumable upload completion

const BLOCKED_MIME_PREFIXES = [
  'text/html',
  'image/svg+xml',
  'application/x-msdownload',
  'application/x-executable',
  'application/x-sh',
  'application/javascript',
];

const FORBIDDEN_BACKUP_KEY_FIELDS = new Set([
  'backupkey',
  'decryptionkey',
  'passphrase',
  'privatekey',
  'rawkey',
  'masterkey',
  'encryptionkey',
]);

@Injectable()
export class DriveService {
  private readonly logger = new Logger(DriveService.name);

  constructor(
    private readonly prisma: PrismaService,
    private readonly provider: GoogleDriveProvider,
  ) {}

  getUserQuotaLimitBytes(): number {
    const raw = Number(process.env.ZYRO_USER_QUOTA_BYTES || APP_STORAGE_QUOTA_BYTES);
    if (!Number.isFinite(raw) || raw < 1024) return APP_STORAGE_QUOTA_BYTES;
    return Math.min(raw, APP_STORAGE_QUOTA_BYTES);
  }

  private assertNoBackupKeyLeak(obj: any): void {
    if (!obj || typeof obj !== 'object') return;
    for (const key of Object.keys(obj)) {
      if (FORBIDDEN_BACKUP_KEY_FIELDS.has(key.toLowerCase())) {
        throw new BadRequestException(
          `SECURITY REJECTION: Server must NEVER receive backup key field "${key}". Encrypt backups client-side only.`,
        );
      }
      if (typeof obj[key] === 'object') this.assertNoBackupKeyLeak(obj[key]);
    }
  }

  private handleDriveError(userId: string, err: unknown): never {
    if (err instanceof HttpException) throw err;
    if (err instanceof DriveProviderError) {
      if (err.code === 'AUTH_REVOKED' || err.code === 'AUTH_EXPIRED') {
        this.prisma.googleAccountLink
          .updateMany({
            where: { userId },
            data: {
              driveStatus: err.code === 'AUTH_REVOKED' ? 'REVOKED' : 'EXPIRED',
              driveAuthorized: err.code === 'AUTH_REVOKED' ? false : undefined,
              lastError: redactOAuthSecrets(err.message),
            },
          })
          .catch(() => {});
      } else if (err.code === 'QUOTA_EXHAUSTED') {
        this.prisma.googleAccountLink
          .updateMany({
            where: { userId },
            data: { driveStatus: 'QUOTA_EXHAUSTED', lastError: redactOAuthSecrets(err.message) },
          })
          .catch(() => {});
      }
      throw new HttpException({ message: redactOAuthSecrets(err.message), code: err.code }, err.statusCode);
    }
    const safe = redactOAuthSecrets((err as any)?.message || 'Drive operation failed.');
    throw new HttpException({ message: safe, code: 'DRIVE_ERROR' }, 503);
  }

  // --- 1. Separate Google Sign-In & Google Drive OAuth (PKCE S256 + DB state/nonce) ---

  async startOAuthFlow(params: {
    userId: string;
    purpose: 'SIGN_IN' | 'DRIVE_CONNECT';
    redirectUri: string;
    requestedScopes?: string[];
    consentAccepted?: boolean;
  }) {
    if (params.purpose === 'DRIVE_CONNECT' && params.consentAccepted !== true) {
      throw new BadRequestException(
        'Explicit consent is required before authorizing Google Drive access (drive.file and drive.appdata).',
      );
    }

    const scopes =
      params.requestedScopes && params.requestedScopes.length > 0
        ? params.requestedScopes
        : params.purpose === 'SIGN_IN'
          ? [...ALLOWED_SIGN_IN_SCOPES]
          : [...ALLOWED_SIGN_IN_SCOPES, ...ALLOWED_DRIVE_SCOPES];

    // Strict least-privilege scope enforcement (blocks unrestricted https://www.googleapis.com/auth/drive)
    try {
      this.provider.assertNarrowScopes(scopes, params.purpose);
    } catch (err) {
      this.handleDriveError(params.userId, err);
    }

    const state = generateRandomToken(32);
    const nonce = generateRandomToken(24);
    const pkce = generatePkcePair();

    await this.prisma.driveOAuthState.create({
      data: {
        userId: params.userId,
        purpose: params.purpose,
        stateHash: sha256Hex(state),
        nonceHash: sha256Hex(nonce),
        codeVerifierEnc: encryptSecretAtRest(pkce.verifier),
        redirectUri: params.redirectUri,
        scopes,
        expiresAt: new Date(Date.now() + OAUTH_STATE_TTL_MS),
      },
    });

    let authorizationUrl: string;
    try {
      authorizationUrl = this.provider.buildAuthorizationUrl({
        redirectUri: params.redirectUri,
        scopes,
        state,
        nonce,
        codeChallenge: pkce.challenge,
        purpose: params.purpose,
      });
    } catch (err) {
      this.handleDriveError(params.userId, err);
    }

    return {
      authorizationUrl,
      purpose: params.purpose,
      scopes,
      state,
      nonce,
      pkceMethod: 'S256',
      expiresInSeconds: OAUTH_STATE_TTL_MS / 1000,
    };
  }

  async completeOAuthFlow(params: {
    userId: string;
    purpose: 'SIGN_IN' | 'DRIVE_CONNECT';
    code: string;
    state: string;
    nonce?: string;
    consentVersion?: string;
  }) {
    if (!params.code || !params.state) {
      throw new BadRequestException('OAuth code and state are required.');
    }

    const stateHash = sha256Hex(params.state);
    const oauthState = await this.prisma.driveOAuthState.findUnique({ where: { stateHash } });
    if (!oauthState || oauthState.userId !== params.userId || oauthState.purpose !== params.purpose) {
      throw new ForbiddenException('Invalid OAuth state.');
    }
    if (oauthState.consumedAt) {
      throw new ForbiddenException('OAuth state has already been consumed (replay rejected).');
    }
    if (oauthState.expiresAt.getTime() < Date.now()) {
      throw new ForbiddenException('OAuth state has expired.');
    }
    if (params.nonce && sha256Hex(params.nonce) !== oauthState.nonceHash) {
      throw new ForbiddenException('Invalid OAuth nonce.');
    }

    // Consume state atomically before exchanging code
    const consumed = await this.prisma.driveOAuthState.updateMany({
      where: { id: oauthState.id, consumedAt: null },
      data: { consumedAt: new Date() },
    });
    if (consumed.count === 0) {
      throw new ForbiddenException('OAuth state was already consumed.');
    }

    const codeVerifier = decryptSecretAtRest(oauthState.codeVerifierEnc);
    let tokens;
    let userInfo;
    try {
      tokens = await this.provider.exchangeCode({
        code: params.code,
        redirectUri: oauthState.redirectUri,
        codeVerifier,
      });
      userInfo = await this.provider.fetchUserInfo(tokens.accessToken);
    } catch (err) {
      this.handleDriveError(params.userId, err);
    }

    if (!userInfo.sub) {
      throw new BadRequestException('Google userinfo missing subject identifier.');
    }

    const grantedScopes = tokens.scope ? tokens.scope.split(/\s+/).filter(Boolean) : oauthState.scopes;
    const hasDriveScopes =
      grantedScopes.includes('https://www.googleapis.com/auth/drive.file') &&
      grantedScopes.includes('https://www.googleapis.com/auth/drive.appdata');

    if (params.purpose === 'DRIVE_CONNECT' && !hasDriveScopes) {
      throw new BadRequestException(
        'Google Drive authorization requires both drive.file and drive.appdata permissions.',
      );
    }

    // Prevent linking one Google subject to two different ZYRO accounts
    const conflict = await this.prisma.googleAccountLink.findUnique({ where: { googleSub: userInfo.sub } });
    if (conflict && conflict.userId !== params.userId) {
      throw new ConflictException('This Google account is already linked to another ZYRO Connect user.');
    }

    const existing = await this.prisma.googleAccountLink.findUnique({ where: { userId: params.userId } });
    const encryptedRefresh = tokens.refreshToken
      ? encryptSecretAtRest(tokens.refreshToken)
      : existing?.encryptedRefreshToken ?? null;

    const updated = await this.prisma.googleAccountLink.upsert({
      where: { userId: params.userId },
      update: {
        googleSub: userInfo.sub,
        googleEmail: userInfo.email,
        signInLinkedAt: params.purpose === 'SIGN_IN' ? new Date() : (existing?.signInLinkedAt ?? new Date()),
        ...(params.purpose === 'DRIVE_CONNECT'
          ? {
              driveAuthorized: true,
              driveScopes: grantedScopes,
              driveStatus: 'CONNECTED',
              encryptedRefreshToken: encryptedRefresh,
              accessTokenExpiresAt: new Date(Date.now() + tokens.expiresIn * 1000),
              consentAcceptedAt: new Date(),
              consentVersion: params.consentVersion || 'v2.4-drive-consent-1',
              lastVerifiedAt: new Date(),
              lastError: null,
              disconnectedAt: null,
            }
          : {}),
      },
      create: {
        userId: params.userId,
        googleSub: userInfo.sub,
        googleEmail: userInfo.email,
        signInLinkedAt: new Date(),
        driveAuthorized: params.purpose === 'DRIVE_CONNECT',
        driveScopes: params.purpose === 'DRIVE_CONNECT' ? grantedScopes : [],
        driveStatus: params.purpose === 'DRIVE_CONNECT' ? 'CONNECTED' : 'DISCONNECTED',
        encryptedRefreshToken: params.purpose === 'DRIVE_CONNECT' ? encryptedRefresh : null,
        accessTokenExpiresAt:
          params.purpose === 'DRIVE_CONNECT' ? new Date(Date.now() + tokens.expiresIn * 1000) : null,
        consentAcceptedAt: params.purpose === 'DRIVE_CONNECT' ? new Date() : null,
        consentVersion: params.purpose === 'DRIVE_CONNECT' ? (params.consentVersion || 'v2.4-drive-consent-1') : null,
        lastVerifiedAt: new Date(),
      },
      select: {
        googleEmail: true,
        signInLinkedAt: true,
        driveAuthorized: true,
        driveScopes: true,
        driveStatus: true,
        accessTokenExpiresAt: true,
        consentAcceptedAt: true,
        consentVersion: true,
        lastVerifiedAt: true,
        lastError: true,
      },
    });

    // Never return tokens or authorization codes
    this.logger.log(`OAuth ${params.purpose} completed for user=${params.userId} status=${updated.driveStatus}`);
    return updated;
  }

  async getConnectionStatus(userId: string) {
    const link = await this.prisma.googleAccountLink.findUnique({
      where: { userId },
      select: {
        googleEmail: true,
        signInLinkedAt: true,
        driveAuthorized: true,
        driveScopes: true,
        driveStatus: true,
        accessTokenExpiresAt: true,
        consentAcceptedAt: true,
        consentVersion: true,
        lastVerifiedAt: true,
        lastError: true,
        disconnectedAt: true,
      },
    });
    if (!link) {
      return {
        googleLinked: false,
        driveAuthorized: false,
        driveStatus: 'DISCONNECTED',
        driveScopes: [],
        note: 'Google Sign-In and Google Drive authorization are separate steps. Text messaging works even when Drive is disconnected.',
      };
    }
    return {
      googleLinked: Boolean(link.signInLinkedAt),
      ...link,
      note: 'Tokens are encrypted at rest and never exposed in API responses or logs.',
    };
  }

  private async getValidAccessToken(userId: string): Promise<{ accessToken: string; link: any }> {
    const link = await this.prisma.googleAccountLink.findUnique({ where: { userId } });
    if (!link || !link.driveAuthorized || !link.encryptedRefreshToken || link.driveStatus === 'DISCONNECTED' || link.driveStatus === 'REVOKED') {
      throw new HttpException(
        { message: 'Google Drive is not connected or authorization was revoked. Reconnect Drive in Settings.', code: 'AUTH_REVOKED' },
        401,
      );
    }
    const refreshToken = decryptSecretAtRest(link.encryptedRefreshToken);
    let refreshed;
    try {
      refreshed = await this.provider.refreshAccessToken(refreshToken);
    } catch (err) {
      this.handleDriveError(userId, err);
    }

    await this.prisma.googleAccountLink.update({
      where: { userId },
      data: {
        driveStatus: 'CONNECTED',
        accessTokenExpiresAt: new Date(Date.now() + refreshed.expiresIn * 1000),
        lastVerifiedAt: new Date(),
        lastError: null,
        ...(refreshed.refreshToken ? { encryptedRefreshToken: encryptSecretAtRest(refreshed.refreshToken) } : {}),
      },
    });

    return { accessToken: refreshed.accessToken, link };
  }

  async disconnectDrive(userId: string) {
    const link = await this.prisma.googleAccountLink.findUnique({ where: { userId } });
    if (!link) return { disconnected: true, remoteRevoked: false };

    let remoteRevoked = false;
    if (link.encryptedRefreshToken) {
      try {
        const token = decryptSecretAtRest(link.encryptedRefreshToken);
        remoteRevoked = await this.provider.revokeToken(token);
      } catch {
        remoteRevoked = false;
      }
    }

    await this.prisma.googleAccountLink.update({
      where: { userId },
      data: {
        driveAuthorized: false,
        driveStatus: 'DISCONNECTED',
        driveScopes: [],
        encryptedRefreshToken: null,
        accessTokenExpiresAt: null,
        disconnectedAt: new Date(),
        lastError: null,
      },
    });

    return { disconnected: true, remoteRevoked };
  }

  // --- 2. Strict 1 GB Per-User Application Quota & Atomic Concurrent Reservations ---

  async getStorageQuotaSummary(userId: string) {
    const limitBytes = this.getUserQuotaLimitBytes();
    const now = new Date();

    const committed = await this.prisma.driveFileRecord.groupBy({
      by: ['category'],
      where: {
        ownerId: userId,
        uploadState: 'COMMITTED',
        storageQuotaCounted: true,
        deletedAt: null,
      },
      _sum: { sizeBytes: true },
    });

    const activeReserved = await this.prisma.storageQuotaReservation.aggregate({
      where: { userId, status: 'RESERVED', expiresAt: { gt: now } },
      _sum: { bytesReserved: true },
    });

    const breakdown: Record<string, number> = {
      UPLOADED_MEDIA: 0,
      SAVED_FILE: 0,
      ENCRYPTED_BACKUP: 0,
    };
    let usedBytes = 0;
    for (const row of committed) {
      const b = Number(row._sum.sizeBytes || 0);
      breakdown[row.category] = b;
      usedBytes += b;
    }

    const reservedBytes = Number(activeReserved._sum.bytesReserved || 0);
    const remainingBytes = Math.max(0, limitBytes - usedBytes - reservedBytes);
    const usagePercent = Math.min(100, Number((((usedBytes + reservedBytes) / limitBytes) * 100).toFixed(2)));

    const alerts = await this.prisma.quotaAlertEvent.findMany({
      where: { userId },
      orderBy: { createdAt: 'desc' },
      take: 10,
    });

    return {
      limitBytes,
      usedBytes,
      reservedBytes,
      remainingBytes,
      usagePercent,
      breakdown,
      alerts,
      disclosure:
        'Application-level 1 GB allowance is tracked independently of your Google account storage. ZYRO does not guarantee every Google account has 1 GB of free space available.',
    };
  }

  private async maybeRecordQuotaAlert(tx: any, userId: string, usedAndReserved: number, limitBytes: number) {
    const pct = (usedAndReserved / limitBytes) * 100;
    const level = pct >= 100 ? 'LIMIT_100' : pct >= 95 ? 'WARN_95' : pct >= 80 ? 'WARN_80' : null;
    if (!level) return;
    await tx.quotaAlertEvent.create({
      data: {
        userId,
        level,
        usedBytes: usedAndReserved,
        limitBytes,
        message: `Application storage usage reached ${pct.toFixed(1)}% of your 1 GB ZYRO Connect allowance.`,
      },
    });
  }

  async cleanupExpiredFragments(userId?: string) {
    const now = new Date();
    const expiredRes = await this.prisma.storageQuotaReservation.updateMany({
      where: {
        ...(userId ? { userId } : {}),
        status: 'RESERVED',
        expiresAt: { lte: now },
      },
      data: { status: 'EXPIRED' },
    });

    const abandonedFiles = await this.prisma.driveFileRecord.updateMany({
      where: {
        ...(userId ? { ownerId: userId } : {}),
        uploadState: { in: ['PENDING', 'RESUMING'] },
        expiresAt: { lte: now },
      },
      data: { uploadState: 'ABORTED', resumableSessionUriEnc: null, storageQuotaCounted: false },
    });

    return { expiredReservations: expiredRes.count, abortedFragments: abandonedFiles.count };
  }

  // --- 3. Resumable Encrypted Media Upload, Commit, Abort, Download & Permissions ---

  async initiateEncryptedUpload(params: {
    userId: string;
    deviceId: string;
    conversationId?: string;
    category: 'UPLOADED_MEDIA' | 'SAVED_FILE' | 'ENCRYPTED_BACKUP';
    fileName: string;
    mimeType: string;
    sizeBytes: number;
    isEncrypted: boolean;
    iv: string;
    sha256: string;
    envelopeVersion?: number;
    algorithm?: string;
    aadEncoding?: string;
    clientFileId?: string;
  }) {
    if (params.isEncrypted !== true) {
      throw new BadRequestException('Only client-side encrypted files may be uploaded to Google Drive.');
    }
    if (!params.iv?.trim() || !params.sha256?.trim()) {
      throw new BadRequestException('Encrypted upload requires iv and sha256 digest.');
    }
    const lowerMime = (params.mimeType || '').toLowerCase();
    if (BLOCKED_MIME_PREFIXES.some((p) => lowerMime.startsWith(p))) {
      throw new BadRequestException(`Disallowed MIME type "${params.mimeType}".`);
    }
    if (!Number.isInteger(params.sizeBytes) || params.sizeBytes <= 0) {
      throw new BadRequestException('sizeBytes must be a positive integer.');
    }
    if (params.sizeBytes > MAX_SINGLE_FILE_BYTES) {
      throw new BadRequestException(`File exceeds maximum single-file limit of ${MAX_SINGLE_FILE_BYTES} bytes.`);
    }

    if (params.conversationId) {
      const member = await this.prisma.conversationMember.findUnique({
        where: { conversationId_userId: { conversationId: params.conversationId, userId: params.userId } },
      });
      if (!member) {
        throw new ForbiddenException('You are not a member of the target conversation.');
      }
    }

    const driveArea: 'DRIVE_FILE' | 'APP_DATA' =
      params.category === 'ENCRYPTED_BACKUP' ? 'APP_DATA' : 'DRIVE_FILE';

    // 1. Atomic 1 GB quota preflight + reservation inside User row FOR UPDATE lock
    const limitBytes = this.getUserQuotaLimitBytes();
    const reservationExpiry = new Date(Date.now() + RESERVATION_TTL_MS);

    const { reservation, fileRecord } = await this.prisma.$transaction(async (tx) => {
      await tx.$queryRaw`SELECT id FROM "User" WHERE id = ${params.userId} FOR UPDATE`;
      const now = new Date();
      // Expire stale reservations inline so concurrent uploads see accurate capacity
      await tx.storageQuotaReservation.updateMany({
        where: { userId: params.userId, status: 'RESERVED', expiresAt: { lte: now } },
        data: { status: 'EXPIRED' },
      });

      const usedAgg = await tx.driveFileRecord.aggregate({
        where: { ownerId: params.userId, uploadState: 'COMMITTED', storageQuotaCounted: true, deletedAt: null },
        _sum: { sizeBytes: true },
      });
      const resAgg = await tx.storageQuotaReservation.aggregate({
        where: { userId: params.userId, status: 'RESERVED', expiresAt: { gt: now } },
        _sum: { bytesReserved: true },
      });

      const usedBytes = Number(usedAgg._sum.sizeBytes || 0);
      const reservedBytes = Number(resAgg._sum.bytesReserved || 0);
      if (usedBytes + reservedBytes + params.sizeBytes > limitBytes) {
        await this.maybeRecordQuotaAlert(tx, params.userId, limitBytes, limitBytes);
        throw new HttpException(
          {
            message: 'Application 1 GB storage quota exceeded. Delete older files or backups to free space.',
            code: 'APP_QUOTA_EXCEEDED',
            usedBytes,
            reservedBytes,
            limitBytes,
          },
          507,
        );
      }

      const tempDriveId = `pending:${generateRandomToken(18)}`;
      const file = await tx.driveFileRecord.create({
        data: {
          ownerId: params.userId,
          conversationId: params.conversationId || null,
          category: params.category,
          providerMode: 'GOOGLE_DRIVE',
          driveArea,
          driveFileId: tempDriveId,
          fileName: params.fileName.slice(0, 180),
          mimeType: params.mimeType,
          sizeBytes: params.sizeBytes,
          isEncrypted: true,
          envelopeVersion: params.envelopeVersion ?? 2,
          algorithm: params.algorithm || 'MEDIA-AES-256-GCM+ECDH-P256-WRAP',
          aadEncoding: params.aadEncoding || null,
          iv: params.iv,
          sha256: params.sha256.toLowerCase(),
          uploadState: 'PENDING',
          storageQuotaCounted: false, // Uncommitted uploads NEVER count as used quota
          clientFileId: params.clientFileId || null,
          expiresAt: reservationExpiry,
        },
      });

      const res = await tx.storageQuotaReservation.create({
        data: {
          userId: params.userId,
          fileRecordId: file.id,
          category: params.category,
          bytesReserved: params.sizeBytes,
          status: 'RESERVED',
          expiresAt: reservationExpiry,
        },
      });

      await this.maybeRecordQuotaAlert(tx, params.userId, usedBytes + reservedBytes + params.sizeBytes, limitBytes);
      return { reservation: res, fileRecord: file };
    });

    // 2. Initiate resumable session with Google Drive (rollback reservation cleanly if Drive fails!)
    try {
      const { accessToken } = await this.getValidAccessToken(params.userId);
      const init = await this.provider.initResumableUpload({
        accessToken,
        fileName: `${fileRecord.id}.zyro.enc`,
        mimeType: 'application/octet-stream',
        sizeBytes: params.sizeBytes,
        driveArea,
        appProperties: {
          zyroFileId: fileRecord.id,
          zyroCategory: params.category,
          zyroSha256: fileRecord.sha256 || '',
        },
      });

      await this.prisma.driveFileRecord.update({
        where: { id: fileRecord.id },
        data: {
          uploadState: 'RESUMING',
          resumableSessionUriEnc: encryptSecretAtRest(init.sessionUri),
        },
      });

      return {
        fileRecordId: fileRecord.id,
        reservationId: reservation.id,
        driveArea,
        resumableSessionUri: init.sessionUri,
        expiresAt: reservationExpiry.toISOString(),
        forwardSecrecy: false,
      };
    } catch (err) {
      await this.prisma.$transaction([
        this.prisma.storageQuotaReservation.update({
          where: { id: reservation.id },
          data: { status: 'RELEASED' },
        }),
        this.prisma.driveFileRecord.update({
          where: { id: fileRecord.id },
          data: { uploadState: 'ABORTED', storageQuotaCounted: false },
        }),
      ]);
      this.handleDriveError(params.userId, err);
    }
  }

  async commitEncryptedUpload(params: {
    userId: string;
    fileRecordId: string;
    driveFileId: string;
  }) {
    const file = await this.prisma.driveFileRecord.findUnique({ where: { id: params.fileRecordId } });
    if (!file || file.ownerId !== params.userId || file.deletedAt) {
      throw new NotFoundException('Upload record not found.');
    }
    if (file.uploadState === 'COMMITTED') {
      return { ...file, resumableSessionUriEnc: undefined, idempotent: true };
    }
    if (file.uploadState !== 'PENDING' && file.uploadState !== 'RESUMING') {
      throw new BadRequestException(`Cannot commit upload in state ${file.uploadState}.`);
    }

    // Verify completion on Google Drive before counting quota or reporting success
    const { accessToken } = await this.getValidAccessToken(params.userId);
    let meta;
    try {
      meta = await this.provider.getFileMetadata(accessToken, params.driveFileId);
    } catch (err) {
      this.handleDriveError(params.userId, err);
    }

    if (meta.sizeBytes !== file.sizeBytes) {
      await this.prisma.securityMonitorEvent
        .create({
          data: {
            eventType: 'STORAGE_INTEGRITY_FAILED',
            severity: 'HIGH',
            userId: params.userId,
            metadata: { fileRecordId: file.id, reason: 'SIZE_MISMATCH', expected: file.sizeBytes, actual: meta.sizeBytes },
          },
        })
        .catch(() => {});
      throw new BadRequestException(
        `Drive upload verification failed: expected ${file.sizeBytes} bytes, Drive reports ${meta.sizeBytes} bytes.`,
      );
    }

    // V2.6 FIX: Verify Drive object identity (appProperties.zyroFileId & zyroSha256) so clients cannot attach unrelated Drive objects
    if (meta.appProperties) {
      if (meta.appProperties.zyroFileId && meta.appProperties.zyroFileId !== file.id) {
        await this.prisma.securityMonitorEvent
          .create({
            data: {
              eventType: 'STORAGE_INTEGRITY_FAILED',
              severity: 'CRITICAL',
              userId: params.userId,
              metadata: {
                fileRecordId: file.id,
                driveFileId: params.driveFileId,
                reportedZyroFileId: meta.appProperties.zyroFileId,
                reason: 'DRIVE_APP_PROPERTIES_FILE_ID_MISMATCH',
              },
            },
          })
          .catch(() => {});
        throw new BadRequestException(
          `Drive upload verification failed: Drive appProperties.zyroFileId (${meta.appProperties.zyroFileId}) does not match ${file.id}.`,
        );
      }
      if (file.sha256 && meta.appProperties.zyroSha256 && meta.appProperties.zyroSha256 !== file.sha256) {
        await this.prisma.securityMonitorEvent
          .create({
            data: {
              eventType: 'STORAGE_INTEGRITY_FAILED',
              severity: 'CRITICAL',
              userId: params.userId,
              metadata: { fileRecordId: file.id, reason: 'DRIVE_APP_PROPERTIES_SHA256_MISMATCH' },
            },
          })
          .catch(() => {});
        throw new BadRequestException('Drive upload verification failed: Drive appProperties.zyroSha256 mismatch.');
      }
    }

    const updated = await this.prisma.$transaction(async (tx) => {
      const committedFile = await tx.driveFileRecord.update({
        where: { id: file.id },
        data: {
          driveFileId: params.driveFileId,
          uploadedBytes: meta.sizeBytes,
          uploadState: 'COMMITTED',
          storageQuotaCounted: true,
          resumableSessionUriEnc: null,
          expiresAt: null,
        },
      });
      await tx.storageQuotaReservation.updateMany({
        where: { fileRecordId: file.id, status: 'RESERVED' },
        data: { status: 'COMMITTED' },
      });
      const existingManifest = await tx.driveManifestIntegrity.findUnique({ where: { fileRecordId: file.id } });
      if (existingManifest) {
        await tx.driveManifestIntegrity.update({
          where: { fileRecordId: file.id },
          data: {
            driveVerifiedSizeBytes: meta.sizeBytes,
            driveVerifiedAppProps: meta.appProperties ? (meta.appProperties as any) : undefined,
            verifiedDriveOwner: true,
            integrityStatus: existingManifest.integrityStatus === 'TAMPERED' ? 'TAMPERED' : 'VERIFIED',
            verifiedAt: new Date(),
          },
        });
      }
      return committedFile;
    });

    return {
      ...updated,
      resumableSessionUriEnc: undefined,
      driveVerified: true,
      forwardSecrecy: false,
    };
  }

  async abortUpload(userId: string, fileRecordId: string) {
    const file = await this.prisma.driveFileRecord.findUnique({ where: { id: fileRecordId } });
    if (!file || file.ownerId !== userId) throw new NotFoundException('Upload record not found.');
    if (file.uploadState === 'COMMITTED') {
      throw new BadRequestException('Cannot abort a committed upload; use delete endpoint.');
    }

    await this.prisma.$transaction([
      this.prisma.driveFileRecord.update({
        where: { id: file.id },
        data: { uploadState: 'ABORTED', resumableSessionUriEnc: null, storageQuotaCounted: false },
      }),
      this.prisma.storageQuotaReservation.updateMany({
        where: { fileRecordId: file.id, status: 'RESERVED' },
        data: { status: 'RELEASED' },
      }),
    ]);
    return { aborted: true, fileRecordId };
  }

  async shareAndDistributeFileKeys(params: {
    userId: string;
    deviceId: string;
    fileRecordId: string;
    senderPublicKeyJwk: string;
    senderPqcFingerprint?: string;
    algorithm?: string;
    envelopes: Array<{
      recipientUserId: string;
      recipientDeviceId: string;
      wrappedKey: string;
      wrapIv: string;
      kemCiphertextB64?: string;
      algorithm?: string;
      aadEncoding?: string;
    }>;
  }) {
    const file = await this.prisma.driveFileRecord.findUnique({ where: { id: params.fileRecordId } });
    if (!file || file.ownerId !== params.userId || file.uploadState !== 'COMMITTED' || file.deletedAt) {
      throw new NotFoundException('Committed Drive file not found.');
    }
    if (!params.envelopes?.length) {
      throw new BadRequestException('At least one key envelope is required.');
    }

    const isPqcWrap =
      params.algorithm === PQC_ALGORITHM_ID ||
      params.envelopes.some((e) => Boolean(e.kemCiphertextB64) || e.algorithm === PQC_ALGORITHM_ID);

    if (file.conversationId) {
      const policy = await this.prisma.conversationSecurityPolicy.findUnique({
        where: { conversationId: file.conversationId },
      });
      if ((policy?.minSecurityRank ?? 200) >= 300 && !isPqcWrap) {
        await this.prisma.securityMonitorEvent
          .create({
            data: {
              eventType: 'DOWNGRADE_REJECTED',
              severity: 'HIGH',
              userId: params.userId,
              deviceId: params.deviceId,
              metadata: {
                conversationId: file.conversationId,
                fileRecordId: file.id,
                reason: 'CLASSICAL_MEDIA_WRAP_IN_PQ_CONVERSATION',
              },
            },
          })
          .catch(() => {});
        throw new BadRequestException(
          `HYBRID_PQ_REQUIRED conversation forbids classical media key wrapping; use ${PQC_ALGORITHM_ID} with kemCiphertextB64.`,
        );
      }
    }

    // Strict sender device identity verification (zero placeholder/admin bypasses)
    const senderDevice = await this.prisma.device.findFirst({
      where: { id: params.deviceId, userId: params.userId, isRevoked: false },
      select: { id: true, identityKeyPub: true },
    });
    if (!senderDevice) throw new ForbiddenException('Sender device revoked or invalid.');

    let resolvedSenderFp: string | null = params.senderPqcFingerprint || null;
    if (isPqcWrap) {
      const senderPqc = await this.prisma.devicePqcIdentity.findFirst({
        where: { deviceId: params.deviceId, userId: params.userId, revokedAt: null },
      });
      if (!senderPqc) {
        throw new ForbiddenException('Sender device lacks an active non-revoked PQC identity.');
      }
      if (params.senderPqcFingerprint && params.senderPqcFingerprint !== senderPqc.hybridFingerprint) {
        throw new ForbiddenException('senderPqcFingerprint mismatch.');
      }
      resolvedSenderFp = senderPqc.hybridFingerprint;
    } else {
      try {
        parseStrictPublicP256Jwk(params.senderPublicKeyJwk);
        if (canonicalizeP256Jwk(senderDevice.identityKeyPub) !== canonicalizeP256Jwk(params.senderPublicKeyJwk)) {
          throw new ForbiddenException('senderPublicKeyJwk does not match authenticated device identity key.');
        }
      } catch (err: any) {
        if (err instanceof ForbiddenException) throw err;
        throw new BadRequestException(err?.message || 'Invalid senderPublicKeyJwk.');
      }
    }

    // Reject duplicate recipientDeviceId
    const seenDevices = new Set<string>();
    const recipientUserIds = new Set<string>();
    for (const env of params.envelopes) {
      if (seenDevices.has(env.recipientDeviceId)) {
        throw new BadRequestException(`Duplicate recipientDeviceId rejected: ${env.recipientDeviceId}`);
      }
      if (isPqcWrap && !env.kemCiphertextB64) {
        throw new BadRequestException(`Missing kemCiphertextB64 for PQC media key envelope to ${env.recipientDeviceId}`);
      }
      seenDevices.add(env.recipientDeviceId);
      recipientUserIds.add(env.recipientUserId);
    }

    // Validate current conversation membership
    if (file.conversationId) {
      const members = await this.prisma.conversationMember.findMany({
        where: { conversationId: file.conversationId },
        select: { userId: true },
      });
      const memberSet = new Set(members.map((m) => m.userId));
      for (const uid of recipientUserIds) {
        if (!memberSet.has(uid)) {
          throw new ForbiddenException(`Recipient user ${uid} is not a member of this conversation.`);
        }
      }
    }

    // Validate device ownership & non-revoked status
    const validDevices = await this.prisma.device.findMany({
      where: { id: { in: [...seenDevices] }, isRevoked: false },
      select: { id: true, userId: true, identityKeyPub: true },
    });
    const deviceMap = new Map(validDevices.map((d) => [d.id, d]));
    const pqcDeviceMap = new Map<string, string>();
    if (isPqcWrap) {
      const pqcDevs = await this.prisma.devicePqcIdentity.findMany({
        where: { deviceId: { in: [...seenDevices] }, revokedAt: null },
        select: { deviceId: true, userId: true },
      });
      for (const pd of pqcDevs) pqcDeviceMap.set(pd.deviceId, pd.userId);
    }

    for (const env of params.envelopes) {
      const d = deviceMap.get(env.recipientDeviceId);
      if (!d || d.userId !== env.recipientUserId) {
        throw new BadRequestException(`Recipient device ${env.recipientDeviceId} is revoked or invalid.`);
      }
      if (isPqcWrap) {
        if (pqcDeviceMap.get(env.recipientDeviceId) !== env.recipientUserId) {
          throw new BadRequestException(`Recipient device ${env.recipientDeviceId} lacks a non-revoked PQC identity.`);
        }
      } else {
        try {
          parseStrictPublicP256Jwk(d.identityKeyPub);
        } catch {
          throw new BadRequestException(`Recipient device ${env.recipientDeviceId} lacks a valid E2EE P-256 key.`);
        }
      }
    }

    const wrapAlg = isPqcWrap ? PQC_ALGORITHM_ID : 'ECDH-P256+HKDF-SHA256+AES-256-GCM';

    // Store key envelopes atomically
    await this.prisma.$transaction(
      params.envelopes.map((env) =>
        this.prisma.driveFileKeyEnvelope.upsert({
          where: { fileRecordId_recipientDeviceId: { fileRecordId: file.id, recipientDeviceId: env.recipientDeviceId } },
          update: {
            senderUserId: params.userId,
            senderDeviceId: params.deviceId,
            senderPublicKeyJwk: params.senderPublicKeyJwk,
            senderPqcFingerprint: resolvedSenderFp,
            wrappedKey: env.wrappedKey,
            wrapIv: env.wrapIv,
            kemCiphertextB64: env.kemCiphertextB64 || null,
            algorithm: wrapAlg,
            aadEncoding: env.aadEncoding || null,
          },
          create: {
            fileRecordId: file.id,
            senderUserId: params.userId,
            senderDeviceId: params.deviceId,
            senderPublicKeyJwk: params.senderPublicKeyJwk,
            senderPqcFingerprint: resolvedSenderFp,
            recipientUserId: env.recipientUserId,
            recipientDeviceId: env.recipientDeviceId,
            wrappedKey: env.wrappedKey,
            wrapIv: env.wrapIv,
            kemCiphertextB64: env.kemCiphertextB64 || null,
            algorithm: wrapAlg,
            aadEncoding: env.aadEncoding || null,
          },
        }),
      ),
    );

    // Grant Google Drive reader permission only to authorized non-owner linked Google accounts
    const permissionResults: Array<{ recipientUserId: string; status: string }> = [];
    if (file.driveArea === 'DRIVE_FILE') {
      const otherIds = [...recipientUserIds].filter((id) => id !== params.userId);
      if (otherIds.length > 0) {
        const { accessToken } = await this.getValidAccessToken(params.userId);
        const links = await this.prisma.googleAccountLink.findMany({
          where: { userId: { in: otherIds } },
          select: { userId: true, googleEmail: true },
        });
        const linkMap = new Map(links.map((l) => [l.userId, l.googleEmail]));
        for (const uid of otherIds) {
          const email = linkMap.get(uid);
          if (!email) {
            await this.prisma.driveFilePermission.upsert({
              where: { fileRecordId_recipientUserId: { fileRecordId: file.id, recipientUserId: uid } },
              update: { status: 'PENDING_RECONNECT', googleEmail: null },
              create: { fileRecordId: file.id, recipientUserId: uid, status: 'PENDING_RECONNECT' },
            });
            permissionResults.push({ recipientUserId: uid, status: 'PENDING_RECONNECT' });
            continue;
          }
          try {
            const permId = await this.provider.grantReaderPermission(accessToken, file.driveFileId, email);
            await this.prisma.driveFilePermission.upsert({
              where: { fileRecordId_recipientUserId: { fileRecordId: file.id, recipientUserId: uid } },
              update: { googleEmail: email, drivePermissionId: permId, status: 'GRANTED', revokedAt: null },
              create: { fileRecordId: file.id, recipientUserId: uid, googleEmail: email, drivePermissionId: permId, status: 'GRANTED' },
            });
            permissionResults.push({ recipientUserId: uid, status: 'GRANTED' });
          } catch {
            permissionResults.push({ recipientUserId: uid, status: 'PENDING_RECONNECT' });
          }
        }
      }
    }

    return {
      fileRecordId: file.id,
      storedEnvelopes: params.envelopes.length,
      algorithm: wrapAlg,
      permissions: permissionResults,
      forwardSecrecy: false,
    };
  }

  async getAuthorizedFileAccess(userId: string, deviceId: string, fileRecordId: string) {
    const file = await this.prisma.driveFileRecord.findUnique({ where: { id: fileRecordId } });
    if (!file || file.deletedAt || file.uploadState !== 'COMMITTED') {
      throw new NotFoundException('Drive file not found.');
    }

    if (file.ownerId !== userId) {
      if (!file.conversationId) {
        throw new ForbiddenException('Access denied to private Drive file.');
      }
      // Enforce CURRENT active membership (removed members lose future access immediately!)
      const member = await this.prisma.conversationMember.findUnique({
        where: { conversationId_userId: { conversationId: file.conversationId, userId } },
      });
      if (!member) {
        throw new ForbiddenException('Access denied: you are not a current member of this conversation.');
      }
      const perm = await this.prisma.driveFilePermission.findUnique({
        where: { fileRecordId_recipientUserId: { fileRecordId: file.id, recipientUserId: userId } },
      });
      if (perm && perm.status === 'REVOKED') {
        throw new ForbiddenException('Drive file access was revoked.');
      }
    }

    const [envelope, manifestIntegrity] = await Promise.all([
      this.prisma.driveFileKeyEnvelope.findUnique({
        where: { fileRecordId_recipientDeviceId: { fileRecordId: file.id, recipientDeviceId: deviceId } },
      }),
      this.prisma.driveManifestIntegrity.findUnique({
        where: { fileRecordId: file.id },
      }),
    ]);

    return {
      fileRecordId: file.id,
      driveFileId: file.driveFileId,
      driveArea: file.driveArea,
      conversationId: file.conversationId,
      fileName: file.fileName,
      mimeType: file.mimeType,
      sizeBytes: file.sizeBytes,
      iv: file.iv,
      sha256: file.sha256,
      algorithm: file.algorithm,
      aadEncoding: file.aadEncoding,
      envelope,
      manifestIntegrity,
      note: 'Server stores metadata and wrapped key envelopes only; ciphertext is downloaded directly from Google Drive.',
    };
  }

  async revokeRemovedMemberPermissions(userId: string, conversationId: string, removedUserId: string) {
    const actorMember = await this.prisma.conversationMember.findUnique({
      where: { conversationId_userId: { conversationId, userId } },
    });
    if (!actorMember || actorMember.role === 'MEMBER') {
      throw new ForbiddenException('Only conversation owner or admin may trigger Drive permission revocation.');
    }
    // Ensure target is actually no longer a member
    const stillMember = await this.prisma.conversationMember.findUnique({
      where: { conversationId_userId: { conversationId, userId: removedUserId } },
    });
    if (stillMember) {
      throw new BadRequestException('Target user is still an active member of this conversation.');
    }

    const perms = await this.prisma.driveFilePermission.findMany({
      where: {
        recipientUserId: removedUserId,
        status: 'GRANTED',
        fileRecord: { conversationId, deletedAt: null },
      },
      include: { fileRecord: true },
    });

    let revokedCount = 0;
    let queuedRetryCount = 0;
    for (const p of perms) {
      // Remove key envelopes for the removed user's devices immediately
      await this.prisma.driveFileKeyEnvelope.deleteMany({
        where: { fileRecordId: p.fileRecordId, recipientUserId: removedUserId },
      });
      try {
        const { accessToken } = await this.getValidAccessToken(p.fileRecord.ownerId);
        if (p.drivePermissionId) {
          await this.provider.revokePermission(accessToken, p.fileRecord.driveFileId, p.drivePermissionId);
        }
        await this.prisma.driveFilePermission.update({
          where: { id: p.id },
          data: { status: 'REVOKED', revokedAt: new Date() },
        });
        revokedCount++;
      } catch {
        // Persist retry job in DB-backed queue (zero mandatory Redis dependency!)
        await this.prisma.driveFilePermission.update({
          where: { id: p.id },
          data: { status: 'REVOKED', revokedAt: new Date() },
        });
        await this.prisma.persistentJobQueue.create({
          data: {
            jobType: 'DRIVE_PERMISSION_REVOKE',
            payloadJson: {
              ownerId: p.fileRecord.ownerId,
              driveFileId: p.fileRecord.driveFileId,
              drivePermissionId: p.drivePermissionId,
            },
          },
        });
        queuedRetryCount++;
      }
    }

    return {
      revokedCount,
      queuedRetryCount,
      disclosure: 'Revoking future access does not erase ciphertext or keys previously downloaded by the removed user.',
    };
  }

  async deleteDriveFile(userId: string, fileRecordId: string) {
    const file = await this.prisma.driveFileRecord.findUnique({ where: { id: fileRecordId } });
    if (!file || file.ownerId !== userId || file.deletedAt) throw new NotFoundException('Drive file not found.');

    try {
      const { accessToken } = await this.getValidAccessToken(userId);
      if (!file.driveFileId.startsWith('pending:')) {
        await this.provider.deleteFile(accessToken, file.driveFileId);
      }
    } catch {
      // Allow local metadata cleanup & quota release even if remote file was already deleted or Drive disconnected
    }

    await this.prisma.$transaction([
      this.prisma.driveFileKeyEnvelope.deleteMany({ where: { fileRecordId: file.id } }),
      this.prisma.driveFilePermission.deleteMany({ where: { fileRecordId: file.id } }),
      this.prisma.driveFileRecord.update({
        where: { id: file.id },
        data: { deletedAt: new Date(), uploadState: 'DELETED', storageQuotaCounted: false },
      }),
      this.prisma.storageQuotaReservation.updateMany({
        where: { fileRecordId: file.id, status: 'RESERVED' },
        data: { status: 'RELEASED' },
      }),
    ]);

    return { deleted: true, fileRecordId: file.id };
  }

  // --- 4. Encrypted Chat Backups (drive.appdata; server NEVER receives backup key) ---

  async registerBackupManifest(userId: string, body: Record<string, any>) {
    this.assertNoBackupKeyLeak(body);
    const {
      driveFileRecordId,
      contentSha256,
      idempotencyKey,
      conversationCount = 0,
      messageCount = 0,
      mediaRefCount = 0,
      algorithm = 'BACKUP-PBKDF2-SHA256+AES-256-GCM',
      isScheduled = false,
    } = body;

    if (!driveFileRecordId || !contentSha256 || !idempotencyKey) {
      throw new BadRequestException('driveFileRecordId, contentSha256, and idempotencyKey are required.');
    }

    const file = await this.prisma.driveFileRecord.findUnique({ where: { id: driveFileRecordId } });
    if (!file || file.ownerId !== userId || file.category !== 'ENCRYPTED_BACKUP' || file.uploadState !== 'COMMITTED') {
      throw new BadRequestException('Backup requires a committed ENCRYPTED_BACKUP Drive file record owned by you.');
    }
    if (file.driveArea !== 'APP_DATA') {
      throw new BadRequestException('Encrypted chat backups must be stored in Google Drive appDataFolder (drive.appdata).');
    }

    // Duplicate prevention by content hash or idempotency key
    const dup = await this.prisma.chatBackupManifest.findFirst({
      where: {
        userId,
        deletedAt: null,
        OR: [{ contentSha256: String(contentSha256).toLowerCase() }, { idempotencyKey: String(idempotencyKey) }],
      },
    });
    if (dup) return { ...dup, duplicatePrevented: true };

    const latest = await this.prisma.chatBackupManifest.findFirst({
      where: { userId },
      orderBy: { backupVersion: 'desc' },
      select: { backupVersion: true },
    });

    return this.prisma.chatBackupManifest.create({
      data: {
        userId,
        driveFileRecordId: file.id,
        backupVersion: (latest?.backupVersion || 0) + 1,
        contentSha256: String(contentSha256).toLowerCase(),
        idempotencyKey: String(idempotencyKey),
        sizeBytes: file.sizeBytes,
        conversationCount: Number(conversationCount),
        messageCount: Number(messageCount),
        mediaRefCount: Number(mediaRefCount),
        algorithm: String(algorithm),
        isScheduled: Boolean(isScheduled),
        status: 'COMPLETED',
      },
    });
  }

  async listBackupManifests(userId: string) {
    return this.prisma.chatBackupManifest.findMany({
      where: { userId, deletedAt: null },
      include: {
        driveFileRecord: {
          select: { id: true, driveFileId: true, driveArea: true, sha256: true, iv: true, sizeBytes: true },
        },
      },
      orderBy: { backupVersion: 'desc' },
    });
  }

  async verifyBackupManifest(userId: string, manifestId: string, reportedSha256?: string) {
    const manifest = await this.prisma.chatBackupManifest.findUnique({
      where: { id: manifestId },
      include: { driveFileRecord: true },
    });
    if (!manifest || manifest.userId !== userId || manifest.deletedAt) {
      throw new NotFoundException('Backup manifest not found.');
    }

    if (reportedSha256 && reportedSha256.toLowerCase() !== manifest.contentSha256) {
      await this.prisma.chatBackupManifest.update({
        where: { id: manifest.id },
        data: { status: 'CORRUPTED' },
      });
      throw new BadRequestException('Backup integrity verification FAILED: SHA-256 mismatch (marked CORRUPTED).');
    }

    if (manifest.driveFileRecord) {
      const { accessToken } = await this.getValidAccessToken(userId);
      try {
        const meta = await this.provider.getFileMetadata(accessToken, manifest.driveFileRecord.driveFileId);
        if (meta.sizeBytes !== manifest.sizeBytes) {
          await this.prisma.chatBackupManifest.update({
            where: { id: manifest.id },
            data: { status: 'CORRUPTED' },
          });
          throw new BadRequestException('Backup file size mismatch on Google Drive (marked CORRUPTED).');
        }
      } catch (err) {
        this.handleDriveError(userId, err);
      }
    }

    return this.prisma.chatBackupManifest.update({
      where: { id: manifest.id },
      data: { status: 'VERIFIED', verifiedAt: new Date() },
    });
  }

  async markBackupRestored(userId: string, manifestId: string) {
    const manifest = await this.prisma.chatBackupManifest.findUnique({ where: { id: manifestId } });
    if (!manifest || manifest.userId !== userId || manifest.deletedAt) {
      throw new NotFoundException('Backup manifest not found.');
    }
    if (manifest.status === 'CORRUPTED') {
      throw new BadRequestException('Cannot restore from a CORRUPTED backup manifest.');
    }
    return this.prisma.chatBackupManifest.update({
      where: { id: manifest.id },
      data: { restoredAt: new Date() },
    });
  }
}
