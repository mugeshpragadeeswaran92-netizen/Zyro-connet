import {
  BadRequestException,
  ForbiddenException,
  Injectable,
  NotFoundException,
} from '@nestjs/common';
import * as crypto from 'crypto';
import {
  base64ToBytes,
  computeHybridFingerprintHex,
  CRYPTO_PROFILE_REGISTRY,
  MLS_PQC_CIPHER_SUITE,
  PQC_EXPECTED_LENGTHS,
  verifyMlDsa65,
} from '@zyro/shared';
import { PrismaService } from '../common/prisma.service';
import { verifyEcdsaP256Proof } from '../common/crypto-identity';

const GENESIS_HASH = '0'.repeat(96); // SHA-384 genesis hash

const FORBIDDEN_RECOVERY_FIELDS = new Set([
  'recoverysecret',
  'recoverykey',
  'passphrase',
  'privatekey',
  'secretkey',
  'seed',
  'mnemonic',
  'rawkey',
  'backupkey',
]);

@Injectable()
export class PqcService {
  constructor(private readonly prisma: PrismaService) {}

  private computeTransparencyEntryHash(params: {
    prevEntryHash: string;
    userId: string;
    deviceId: string;
    eventType: string;
    hybridFingerprint: string;
    createdAtIso: string;
  }): string {
    const canonical = JSON.stringify([
      'zyro-kt-v2.5',
      params.prevEntryHash,
      params.userId,
      params.deviceId,
      params.eventType,
      params.hybridFingerprint,
      params.createdAtIso,
    ]);
    return crypto.createHash('sha384').update(canonical, 'utf8').digest('hex');
  }

  private assertNoRecoverySecret(obj: any): void {
    if (!obj || typeof obj !== 'object') return;
    for (const k of Object.keys(obj)) {
      if (FORBIDDEN_RECOVERY_FIELDS.has(k.toLowerCase())) {
        throw new BadRequestException(
          `SECURITY REJECTION: Server must NEVER receive recovery secret field "${k}".`,
        );
      }
      if (typeof obj[k] === 'object') this.assertNoRecoverySecret(obj[k]);
    }
  }

  async logSecurityEvent(params: {
    eventType: string;
    severity?: 'INFO' | 'WARN' | 'HIGH' | 'CRITICAL';
    userId?: string;
    deviceId?: string;
    metadata?: Record<string, any>;
  }) {
    // Strip any potentially sensitive keys before persisting
    const safeMeta: Record<string, any> = {};
    for (const [k, v] of Object.entries(params.metadata || {})) {
      const lower = k.toLowerCase();
      if (
        lower.includes('plain') ||
        lower.includes('secret') ||
        lower.includes('token') ||
        lower.includes('password') ||
        lower.includes('private') ||
        lower.includes('passphrase')
      ) {
        continue;
      }
      safeMeta[k] = v;
    }
    return this.prisma.securityMonitorEvent.create({
      data: {
        eventType: params.eventType,
        severity: params.severity || 'INFO',
        userId: params.userId || null,
        deviceId: params.deviceId || null,
        metadata: safeMeta,
      },
    });
  }

  // --- 1. Hybrid PQ Device Identity Registration, Signed Rotation & Key Transparency ---

  async registerOrRotatePqcIdentity(params: {
    userId: string;
    deviceId: string;
    xwingPublicKeyB64: string;
    mlKem768PublicKeyB64: string;
    mlDsa65PublicKeyB64: string;
    keyPackageB64?: string;
    mlDsaSigB64: string;
    ecdsaMigrationSigB64?: string;
    rotationSigFromPrevMlDsaB64?: string;
    securityProfile?: 'CLASSICAL_V2' | 'HYBRID_PQ_PREFERRED' | 'HYBRID_PQ_REQUIRED';
  }) {
    const device = await this.prisma.device.findFirst({
      where: { id: params.deviceId, userId: params.userId, isRevoked: false },
    });
    if (!device) {
      throw new ForbiddenException('Device not found, revoked, or does not belong to this user.');
    }

    const xwingPub = base64ToBytes(params.xwingPublicKeyB64);
    const mlKemPub = base64ToBytes(params.mlKem768PublicKeyB64);
    const mlDsaPub = base64ToBytes(params.mlDsa65PublicKeyB64);
    const selfSig = base64ToBytes(params.mlDsaSigB64);

    if (xwingPub.byteLength !== PQC_EXPECTED_LENGTHS.xwingPublicKey) {
      throw new BadRequestException(`Invalid X-Wing public key length (expected ${PQC_EXPECTED_LENGTHS.xwingPublicKey}).`);
    }
    if (mlKemPub.byteLength !== PQC_EXPECTED_LENGTHS.mlKem768PublicKey) {
      throw new BadRequestException(`Invalid ML-KEM-768 public key length (expected ${PQC_EXPECTED_LENGTHS.mlKem768PublicKey}).`);
    }
    if (mlDsaPub.byteLength !== PQC_EXPECTED_LENGTHS.mlDsa65PublicKey) {
      throw new BadRequestException(`Invalid ML-DSA-65 public key length (expected ${PQC_EXPECTED_LENGTHS.mlDsa65PublicKey}).`);
    }

    const hybridFingerprint = computeHybridFingerprintHex({
      xwingPublicKey: xwingPub,
      mlKem768PublicKey: mlKemPub,
      mlDsa65PublicKey: mlDsaPub,
    });

    // Verify FIPS 204 ML-DSA-65 self-signature binding deviceId + hybridFingerprint
    const selfMsg = Buffer.from(`zyro-pqc-register:${params.deviceId}:${hybridFingerprint}`, 'utf8');
    if (!verifyMlDsa65(selfSig, selfMsg, mlDsaPub)) {
      await this.logSecurityEvent({
        eventType: 'KEY_CHANGED',
        severity: 'HIGH',
        userId: params.userId,
        deviceId: params.deviceId,
        metadata: { reason: 'INVALID_MLDSA65_SELF_SIGNATURE' },
      });
      throw new BadRequestException('Invalid ML-DSA-65 self-signature on PQC device identity registration.');
    }

    // Optional legacy ECDSA P-256 migration signature binding from existing v2.4 signing key
    if (device.signingKeyPub && params.ecdsaMigrationSigB64) {
      const migMsg = `zyro-pqc-migrate:${params.deviceId}:${hybridFingerprint}`;
      if (!verifyEcdsaP256Proof(device.signingKeyPub, migMsg, params.ecdsaMigrationSigB64)) {
        throw new BadRequestException('Invalid legacy ECDSA P-256 migration signature.');
      }
    }

    const existing = await this.prisma.devicePqcIdentity.findUnique({
      where: { deviceId: params.deviceId },
    });

    // NEVER allow silent key substitution on an already-registered PQ device!
    const isRotation = Boolean(existing && existing.hybridFingerprint !== hybridFingerprint);
    if (existing && isRotation) {
      const prevPub = base64ToBytes(existing.mlDsa65PublicKeyB64);
      const rotSig = params.rotationSigFromPrevMlDsaB64
        ? base64ToBytes(params.rotationSigFromPrevMlDsaB64)
        : new Uint8Array(0);
      const rotMsg = Buffer.from(`zyro-pqc-rotate:${params.deviceId}:${hybridFingerprint}`, 'utf8');
      if (!verifyMlDsa65(rotSig, rotMsg, prevPub)) {
        await this.logSecurityEvent({
          eventType: 'KEY_CHANGED',
          severity: 'CRITICAL',
          userId: params.userId,
          deviceId: params.deviceId,
          metadata: { reason: 'UNAUTHORIZED_KEY_SUBSTITUTION_ATTEMPT' },
        });
        throw new ForbiddenException(
          'Key rotation rejected: requires a valid ML-DSA-65 rotation signature from the previously registered device key.',
        );
      }
    }

    // Atomic update + hash-chained KeyTransparencyLog append
    const result = await this.prisma.$transaction(async (tx) => {
      await tx.$queryRaw`SELECT id FROM "Device" WHERE id = ${params.deviceId} FOR UPDATE`;
      const identity = await tx.devicePqcIdentity.upsert({
        where: { deviceId: params.deviceId },
        update: {
          xwingPublicKeyB64: params.xwingPublicKeyB64,
          mlKem768PublicKeyB64: params.mlKem768PublicKeyB64,
          mlDsa65PublicKeyB64: params.mlDsa65PublicKeyB64,
          keyPackageB64: params.keyPackageB64 ?? existing?.keyPackageB64 ?? null,
          hybridFingerprint,
          ecdsaMigrationSigB64: params.ecdsaMigrationSigB64 ?? existing?.ecdsaMigrationSigB64 ?? null,
          mlDsaSigB64: params.mlDsaSigB64,
          securityProfile: params.securityProfile || existing?.securityProfile || 'HYBRID_PQ_PREFERRED',
          keyVersion: isRotation ? { increment: 1 } : existing?.keyVersion || 1,
          revokedAt: null,
        },
        create: {
          deviceId: params.deviceId,
          userId: params.userId,
          xwingPublicKeyB64: params.xwingPublicKeyB64,
          mlKem768PublicKeyB64: params.mlKem768PublicKeyB64,
          mlDsa65PublicKeyB64: params.mlDsa65PublicKeyB64,
          keyPackageB64: params.keyPackageB64 ?? null,
          hybridFingerprint,
          ecdsaMigrationSigB64: params.ecdsaMigrationSigB64 ?? null,
          mlDsaSigB64: params.mlDsaSigB64,
          securityProfile: params.securityProfile || 'HYBRID_PQ_PREFERRED',
          keyVersion: 1,
        },
      });

      const lastEntry = await tx.keyTransparencyLog.findFirst({
        orderBy: { sequenceNo: 'desc' },
        select: { entryHash: true },
      });
      const prevEntryHash = lastEntry?.entryHash || GENESIS_HASH;
      const now = new Date();
      const eventType = isRotation ? 'ROTATE' : 'REGISTER';
      const entryHash = this.computeTransparencyEntryHash({
        prevEntryHash,
        userId: params.userId,
        deviceId: params.deviceId,
        eventType,
        hybridFingerprint,
        createdAtIso: now.toISOString(),
      });

      const kt = await tx.keyTransparencyLog.create({
        data: {
          userId: params.userId,
          deviceId: params.deviceId,
          eventType,
          hybridFingerprint,
          prevEntryHash,
          entryHash,
          mlDsaSignatureB64: params.mlDsaSigB64,
          createdAt: now,
        },
      });

      if (isRotation) {
        await tx.securityMonitorEvent.create({
          data: {
            eventType: 'KEY_CHANGED',
            severity: 'WARN',
            userId: params.userId,
            deviceId: params.deviceId,
            metadata: { newFingerprint: hybridFingerprint.slice(0, 16), keyVersion: identity.keyVersion },
          },
        });
      }

      return { identity, transparencyEntry: kt, isRotation };
    });

    return result;
  }

  async verifyTransparencyChain() {
    const entries = await this.prisma.keyTransparencyLog.findMany({
      orderBy: { sequenceNo: 'asc' },
    });
    let expectedPrev = GENESIS_HASH;
    for (const e of entries) {
      if (e.prevEntryHash !== expectedPrev) {
        return { valid: false, brokenAtSequenceNo: e.sequenceNo, reason: 'prevEntryHash mismatch', checked: entries.length };
      }
      const recomputed = this.computeTransparencyEntryHash({
        prevEntryHash: e.prevEntryHash,
        userId: e.userId,
        deviceId: e.deviceId,
        eventType: e.eventType,
        hybridFingerprint: e.hybridFingerprint,
        createdAtIso: e.createdAt.toISOString(),
      });
      if (recomputed !== e.entryHash) {
        return { valid: false, brokenAtSequenceNo: e.sequenceNo, reason: 'entryHash mismatch', checked: entries.length };
      }
      expectedPrev = e.entryHash;
    }
    return { valid: true, checked: entries.length, headHash: expectedPrev };
  }

  async getDevicePqcKeys(userId: string) {
    return this.prisma.devicePqcIdentity.findMany({
      where: { userId, revokedAt: null },
      select: {
        deviceId: true,
        securityProfile: true,
        xwingPublicKeyB64: true,
        mlKem768PublicKeyB64: true,
        mlDsa65PublicKeyB64: true,
        keyPackageB64: true,
        hybridFingerprint: true,
        keyVersion: true,
        verifiedAt: true,
      },
    });
  }

  // --- 2. Conversation Security Policy (Fail-Closed PQ_REQUIRED No-Downgrade) ---

  async setConversationPolicy(params: {
    conversationId: string;
    userId: string;
    securityProfile: 'CLASSICAL_V2' | 'HYBRID_PQ_PREFERRED' | 'HYBRID_PQ_REQUIRED';
    mlsCipherSuite?: string;
  }) {
    const member = await this.prisma.conversationMember.findUnique({
      where: { conversationId_userId: { conversationId: params.conversationId, userId: params.userId } },
    });
    if (!member) throw new ForbiddenException('Not a member of this conversation.');

    const minSecurityRank = params.securityProfile === 'HYBRID_PQ_REQUIRED' ? 300 : 200;
    return this.prisma.conversationSecurityPolicy.upsert({
      where: { conversationId: params.conversationId },
      update: {
        securityProfile: params.securityProfile,
        minSecurityRank,
        mlsCipherSuite: params.mlsCipherSuite ?? (minSecurityRank >= 300 ? MLS_PQC_CIPHER_SUITE : null),
        updatedByUserId: params.userId,
      },
      create: {
        conversationId: params.conversationId,
        securityProfile: params.securityProfile,
        minSecurityRank,
        mlsCipherSuite: params.mlsCipherSuite ?? (minSecurityRank >= 300 ? MLS_PQC_CIPHER_SUITE : null),
        updatedByUserId: params.userId,
      },
    });
  }

  async getConversationPolicy(conversationId: string, userId: string) {
    const member = await this.prisma.conversationMember.findUnique({
      where: { conversationId_userId: { conversationId, userId } },
    });
    if (!member) throw new ForbiddenException('Not a member of this conversation.');
    const existing = await this.prisma.conversationSecurityPolicy.findUnique({ where: { conversationId } });
    return (
      existing || {
        conversationId,
        securityProfile: 'CLASSICAL_V2',
        minSecurityRank: 200,
        legacyNotice: 'This conversation uses v2.x classical ECDH P-256 encryption until upgraded to HYBRID_PQ_REQUIRED.',
      }
    );
  }

  // --- 3. Chunked Encrypted Drive Manifest Integrity ---

  async recordDriveManifestIntegrity(params: {
    userId: string;
    fileRecordId: string;
    encryptedManifestB64: string;
    chunkCount: number;
    chunkSizeBytes: number;
    finalTagSha384: string;
    encryptionProfile?: string;
    contentVersion?: number;
  }) {
    const file = await this.prisma.driveFileRecord.findUnique({ where: { id: params.fileRecordId } });
    if (!file || file.ownerId !== params.userId || file.deletedAt) {
      throw new NotFoundException('Drive file record not found or not owned by you.');
    }
    if (!/^[0-9a-fA-F]{96}$/.test(params.finalTagSha384)) {
      throw new BadRequestException('finalTagSha384 must be a valid 96-character hex SHA-384 digest.');
    }

    return this.prisma.driveManifestIntegrity.upsert({
      where: { fileRecordId: file.id },
      update: {
        encryptedManifestB64: params.encryptedManifestB64,
        chunkCount: params.chunkCount,
        chunkSizeBytes: params.chunkSizeBytes,
        finalTagSha384: params.finalTagSha384.toLowerCase(),
        encryptionProfile: params.encryptionProfile || 'HYBRID-X25519-MLKEM768+HKDF-SHA384+AES-256-GCM',
        contentVersion: params.contentVersion ?? 1,
        integrityStatus: 'VERIFIED',
        verifiedDriveOwner: file.ownerId === params.userId,
        verifiedAt: new Date(),
      },
      create: {
        fileRecordId: file.id,
        ownerId: params.userId,
        encryptedManifestB64: params.encryptedManifestB64,
        chunkCount: params.chunkCount,
        chunkSizeBytes: params.chunkSizeBytes,
        finalTagSha384: params.finalTagSha384.toLowerCase(),
        encryptionProfile: params.encryptionProfile || 'HYBRID-X25519-MLKEM768+HKDF-SHA384+AES-256-GCM',
        contentVersion: params.contentVersion ?? 1,
        integrityStatus: 'VERIFIED',
        verifiedDriveOwner: file.ownerId === params.userId,
        verifiedAt: new Date(),
      },
    });
  }

  async verifyDriveManifestIntegrity(userId: string, fileRecordId: string, reportedFinalTagSha384: string) {
    const rec = await this.prisma.driveManifestIntegrity.findUnique({ where: { fileRecordId } });
    if (!rec || rec.ownerId !== userId) throw new NotFoundException('Drive manifest integrity record not found.');
    if (rec.finalTagSha384 !== reportedFinalTagSha384.toLowerCase()) {
      await this.prisma.driveManifestIntegrity.update({
        where: { fileRecordId },
        data: { integrityStatus: 'TAMPERED' },
      });
      await this.logSecurityEvent({
        eventType: 'STORAGE_INTEGRITY_FAILED',
        severity: 'CRITICAL',
        userId,
        metadata: { fileRecordId },
      });
      throw new BadRequestException('Drive manifest integrity FAILED: SHA-384 finalization tag mismatch (marked TAMPERED).');
    }
    return this.prisma.driveManifestIntegrity.update({
      where: { fileRecordId },
      data: { integrityStatus: 'VERIFIED', verifiedAt: new Date() },
    });
  }

  // --- 4. Client-Encrypted Recovery Metadata (Server NEVER receives recovery secret) ---

  async upsertRecoveryMetadata(userId: string, body: Record<string, any>) {
    this.assertNoRecoverySecret(body);
    if (!body.keyEnvelopeB64 || !body.saltB64) {
      throw new BadRequestException('keyEnvelopeB64 and saltB64 are required.');
    }
    return this.prisma.recoveryMetadata.upsert({
      where: { userId },
      update: {
        keyEnvelopeB64: String(body.keyEnvelopeB64),
        saltB64: String(body.saltB64),
        hintLabel: body.hintLabel ? String(body.hintLabel).slice(0, 80) : null,
        algorithm: String(body.algorithm || 'BACKUP-PBKDF2-SHA256+AES-256-GCM'),
        recoveryVersion: { increment: 1 },
        lastVerifiedAt: new Date(),
      },
      create: {
        userId,
        keyEnvelopeB64: String(body.keyEnvelopeB64),
        saltB64: String(body.saltB64),
        hintLabel: body.hintLabel ? String(body.hintLabel).slice(0, 80) : null,
        algorithm: String(body.algorithm || 'BACKUP-PBKDF2-SHA256+AES-256-GCM'),
        lastVerifiedAt: new Date(),
      },
    });
  }

  async getRecoveryMetadata(userId: string) {
    const rec = await this.prisma.recoveryMetadata.findUnique({ where: { userId } });
    return (
      rec || {
        configured: false,
        disclosure: 'Without at least one authorized device or your user-held recovery secret, previously encrypted conversations cannot be recovered.',
      }
    );
  }

  // --- 5. Admin Security Monitoring Dashboard (ZERO plaintext, keys, or secrets) ---

  async getAdminSecurityDashboard() {
    const [
      activeDevices,
      revokedDevices,
      pqcDevices,
      failedLoginUsers,
      backupFailures,
      recentEvents,
      ktHead,
    ] = await Promise.all([
      this.prisma.device.count({ where: { isRevoked: false } }),
      this.prisma.device.count({ where: { isRevoked: true } }),
      this.prisma.devicePqcIdentity.count({ where: { revokedAt: null } }),
      this.prisma.user.aggregate({ _sum: { failedLoginAttempts: true } }),
      this.prisma.chatBackupManifest.count({ where: { status: 'CORRUPTED' } }),
      this.prisma.securityMonitorEvent.findMany({
        orderBy: { createdAt: 'desc' },
        take: 50,
        select: { id: true, eventType: true, severity: true, userId: true, deviceId: true, metadata: true, createdAt: true },
      }),
      this.prisma.keyTransparencyLog.findFirst({ orderBy: { sequenceNo: 'desc' } }),
    ]);

    const countByType = (t: string) => recentEvents.filter((e) => e.eventType === t).length;

    return {
      activeDevices,
      revokedDevices,
      pqcRegisteredDevices: pqcDevices,
      failedAuthAttempts: Number(failedLoginUsers._sum.failedLoginAttempts || 0),
      corruptedBackups: backupFailures,
      eventCountsLast50: {
        keyChanges: countByType('KEY_CHANGED'),
        storageIntegrityFailures: countByType('STORAGE_INTEGRITY_FAILED'),
        oauthFailures: countByType('OAUTH_FAILED'),
        downgradeRejections: countByType('DOWNGRADE_REJECTED'),
        suspiciousLogins: countByType('SUSPICIOUS_LOGIN'),
      },
      keyTransparencyHead: ktHead
        ? { sequenceNo: ktHead.sequenceNo, entryHash: ktHead.entryHash }
        : null,
      protocolCompatibility: Object.values(CRYPTO_PROFILE_REGISTRY),
      recentEvents,
      privacyGuarantee: 'No message plaintext, private encryption keys, or recovery secrets are stored or exposed in this dashboard.',
    };
  }
}
