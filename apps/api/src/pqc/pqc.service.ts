import {
  BadRequestException,
  ConflictException,
  ForbiddenException,
  Injectable,
  NotFoundException,
} from '@nestjs/common';
import { MemberRole } from '@prisma/client';
import * as crypto from 'crypto';
import {
  base64ToBytes,
  buildKtCheckpointPayload,
  bytesToBase64,
  computeHybridFingerprintHex,
  CRYPTO_PROFILE_REGISTRY,
  generateMlDsa65KeyPair,
  MLS_PQC_CIPHER_SUITE,
  PQC_EXPECTED_LENGTHS,
  signMlDsa65,
  verifyMlDsa65,
} from '@zyro/shared';
import { PrismaService } from '../common/prisma.service';
import { getKtCheckpointSeed } from '../common/config';
import { verifyEcdsaP256Proof } from '../common/crypto-identity';

const GENESIS_HASH = '0'.repeat(96); // SHA-384 genesis hash
const KT_LOCK_KEY = 928471029; // PostgreSQL transaction advisory lock key for serializing Key Transparency appends

const PROFILE_RANK: Record<string, number> = {
  CLASSICAL_V2: 1,
  HYBRID_PQ_PREFERRED: 2,
  HYBRID_PQ_REQUIRED: 3,
};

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
  private cachedKtSeedHash: string | null = null;
  private cachedKtKeyPair: ReturnType<typeof generateMlDsa65KeyPair> | null = null;

  constructor(private readonly prisma: PrismaService) {}

  /**
   * Derives the Key Transparency checkpoint ML-DSA-65 signing keypair from ZYRO_KT_CHECKPOINT_SEED
   * and caches it in memory keyed by a SHA-256 digest of the seed so KT_LOCK_KEY transactions avoid repeated keygen.
   */
  private getKtCheckpointKeyPair() {
    const seedMaterial = getKtCheckpointSeed();
    const seedHash = crypto.createHash('sha256').update(seedMaterial, 'utf8').digest('hex');
    if (this.cachedKtKeyPair && this.cachedKtSeedHash === seedHash) {
      return this.cachedKtKeyPair;
    }
    const seed = crypto.createHash('sha256').update(`zyro-kt-checkpoint-mldsa65:${seedMaterial}`, 'utf8').digest();
    const kp = generateMlDsa65KeyPair(new Uint8Array(seed));
    this.cachedKtKeyPair = kp;
    this.cachedKtSeedHash = seedHash;
    return kp;
  }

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
    if (params.securityProfile && !PROFILE_RANK[params.securityProfile]) {
      throw new BadRequestException(`Unsupported securityProfile: ${params.securityProfile}`);
    }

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

    const existing = await this.prisma.devicePqcIdentity.findUnique({
      where: { deviceId: params.deviceId },
    });

    // V2.7: Enforce MANDATORY legacy ECDSA P-256 migration signature whenever a signingKeyPub device enrolls in PQC for the first time
    if (device.signingKeyPub && (!existing || params.ecdsaMigrationSigB64)) {
      if (!params.ecdsaMigrationSigB64) {
        await this.logSecurityEvent({
          eventType: 'AUTH_FAILED',
          severity: 'HIGH',
          userId: params.userId,
          deviceId: params.deviceId,
          metadata: { reason: 'MISSING_MANDATORY_LEGACY_ECDSA_MIGRATION_PROOF' },
        });
        throw new BadRequestException(
          'Legacy device migration proof (ecdsaMigrationSigB64) is mandatory when registering PQC keys on a signing-key-bound device.',
        );
      }
      const migMsg = `zyro-pqc-migrate:${params.deviceId}:${hybridFingerprint}`;
      if (!verifyEcdsaP256Proof(device.signingKeyPub, migMsg, params.ecdsaMigrationSigB64)) {
        throw new BadRequestException('Invalid legacy ECDSA P-256 migration signature.');
      }
    }

    // V2.7: Prevent device-level securityProfile downgrade
    if (existing && params.securityProfile) {
      const prevRank = PROFILE_RANK[existing.securityProfile] ?? 2;
      const nextRank = PROFILE_RANK[params.securityProfile];
      if (nextRank < prevRank) {
        await this.logSecurityEvent({
          eventType: 'DOWNGRADE_REJECTED',
          severity: 'HIGH',
          userId: params.userId,
          deviceId: params.deviceId,
          metadata: { currentProfile: existing.securityProfile, attemptedProfile: params.securityProfile, reason: 'DEVICE_PROFILE_DOWNGRADE' },
        });
        throw new ForbiddenException(
          `Device security profile downgrade rejected: cannot lower from ${existing.securityProfile} to ${params.securityProfile}.`,
        );
      }
    }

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

    // Atomic update + globally serialized hash-chained KeyTransparencyLog append + signed checkpoint
    const result = await this.prisma.$transaction(async (tx) => {
      await tx.$queryRaw`SELECT id FROM "Device" WHERE id = ${params.deviceId} FOR UPDATE`;
      await tx.$executeRaw`SELECT pg_advisory_xact_lock(${KT_LOCK_KEY})`;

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

      const treeSize = await tx.keyTransparencyLog.count();
      const cpKp = this.getKtCheckpointKeyPair();
      const cpPayload = buildKtCheckpointPayload({
        sequenceNo: kt.sequenceNo,
        headEntryHash: kt.entryHash,
        treeSize,
        createdAtIso: now.toISOString(),
      });
      const cpSig = signMlDsa65(cpPayload, cpKp.secretKey);
      const signerFp = crypto.createHash('sha384').update(cpKp.publicKey).digest('hex');

      const checkpoint = await tx.keyTransparencyCheckpoint.create({
        data: {
          sequenceNo: kt.sequenceNo,
          headEntryHash: kt.entryHash,
          treeSize,
          signerFingerprint: signerFp,
          checkpointSigB64: bytesToBase64(cpSig),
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

      return { identity, transparencyEntry: kt, checkpoint, isRotation };
    });

    return result;
  }

  async getLatestCheckpoint() {
    const cp = await this.prisma.keyTransparencyCheckpoint.findFirst({
      orderBy: { sequenceNo: 'desc' },
    });
    const kp = this.getKtCheckpointKeyPair();
    return {
      checkpoint: cp,
      signerPublicKeyB64: bytesToBase64(kp.publicKey),
      algorithm: 'ML-DSA-65-DETACHED-SIGNATURE',
      threatModelNote:
        'Checkpoints detect database tampering or sequence divergence relative to the signer key, but a fully compromised server holding its own signing key can rewrite history unless clients pin/gossip checkpoints.',
    };
  }

  async verifyTransparencyChain() {
    const entries = await this.prisma.keyTransparencyLog.findMany({
      orderBy: { sequenceNo: 'asc' },
    });
    let expectedPrev = GENESIS_HASH;
    let lastSeq = 0;
    for (const e of entries) {
      if (e.sequenceNo <= lastSeq) {
        return { valid: false, brokenAtSequenceNo: e.sequenceNo, reason: 'non-monotonic sequenceNo', checked: entries.length };
      }
      lastSeq = e.sequenceNo;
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

    const latestCheckpoint = await this.prisma.keyTransparencyCheckpoint.findFirst({
      orderBy: { sequenceNo: 'desc' },
    });
    let checkpointValid: boolean | null = null;
    if (latestCheckpoint) {
      const kp = this.getKtCheckpointKeyPair();
      const payload = buildKtCheckpointPayload({
        sequenceNo: latestCheckpoint.sequenceNo,
        headEntryHash: latestCheckpoint.headEntryHash,
        treeSize: latestCheckpoint.treeSize,
        createdAtIso: latestCheckpoint.createdAt.toISOString(),
      });
      checkpointValid =
        latestCheckpoint.headEntryHash === expectedPrev &&
        latestCheckpoint.treeSize === entries.length &&
        verifyMlDsa65(base64ToBytes(latestCheckpoint.checkpointSigB64), payload, kp.publicKey);
      if (!checkpointValid) {
        return {
          valid: false,
          brokenAtSequenceNo: latestCheckpoint.sequenceNo,
          reason: 'Signed KeyTransparencyCheckpoint mismatch or invalid ML-DSA-65 checkpoint signature',
          checked: entries.length,
          checkpointValid: false,
        };
      }
    }

    return {
      valid: true,
      checked: entries.length,
      headHash: expectedPrev,
      checkpointValid,
      latestCheckpointSequenceNo: latestCheckpoint?.sequenceNo ?? null,
    };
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
    const PROFILE_RANK: Record<string, number> = {
      CLASSICAL_V2: 1,
      HYBRID_PQ_PREFERRED: 2,
      HYBRID_PQ_REQUIRED: 3,
    };

    if (!PROFILE_RANK[params.securityProfile]) {
      throw new BadRequestException(`Unsupported securityProfile: ${params.securityProfile}`);
    }
    if (params.mlsCipherSuite && params.mlsCipherSuite !== MLS_PQC_CIPHER_SUITE) {
      throw new BadRequestException(`Unsupported MLS cipher suite: ${params.mlsCipherSuite}`);
    }

    return this.prisma.$transaction(async (tx) => {
      const convRows = await tx.$queryRaw<Array<{ id: string; type: string }>>`
        SELECT id, type::text AS type FROM "Conversation" WHERE id = ${params.conversationId} FOR UPDATE
      `;
      if (!convRows.length) throw new NotFoundException('Conversation not found.');
      const conv = convRows[0];

      const member = await tx.conversationMember.findUnique({
        where: { conversationId_userId: { conversationId: params.conversationId, userId: params.userId } },
      });
      if (!member) {
        await tx.securityMonitorEvent.create({
          data: {
            eventType: 'DOWNGRADE_REJECTED',
            severity: 'HIGH',
            userId: params.userId,
            metadata: { conversationId: params.conversationId, reason: 'NON_MEMBER_POLICY_MUTATION' },
          },
        });
        throw new ForbiddenException('Not a member of this conversation.');
      }

      if (conv.type !== 'DIRECT' && member.role !== MemberRole.OWNER && member.role !== MemberRole.ADMIN) {
        await tx.securityMonitorEvent.create({
          data: {
            eventType: 'DOWNGRADE_REJECTED',
            severity: 'HIGH',
            userId: params.userId,
            metadata: {
              conversationId: params.conversationId,
              role: member.role,
              attemptedProfile: params.securityProfile,
              reason: 'ORDINARY_MEMBER_POLICY_MUTATION',
            },
          },
        });
        throw new ForbiddenException('Only conversation owners or administrators can modify group security policy.');
      }

      const existing = await tx.conversationSecurityPolicy.findUnique({
        where: { conversationId: params.conversationId },
      });

      const minSecurityRank = params.securityProfile === 'HYBRID_PQ_REQUIRED' ? 300 : 200;
      if (existing) {
        const currentOrder = PROFILE_RANK[existing.securityProfile] ?? 2;
        const nextOrder = PROFILE_RANK[params.securityProfile];
        if (
          existing.securityProfile === 'HYBRID_PQ_REQUIRED' &&
          params.securityProfile !== 'HYBRID_PQ_REQUIRED'
        ) {
          await tx.securityMonitorEvent.create({
            data: {
              eventType: 'DOWNGRADE_REJECTED',
              severity: 'CRITICAL',
              userId: params.userId,
              metadata: {
                conversationId: params.conversationId,
                currentProfile: existing.securityProfile,
                attemptedProfile: params.securityProfile,
                reason: 'IMMUTABLE_HYBRID_PQ_REQUIRED_DOWNGRADE_ATTEMPT',
              },
            },
          });
          throw new ForbiddenException(
            'Security policy downgrade rejected: HYBRID_PQ_REQUIRED is immutable once enabled.',
          );
        }
        if (nextOrder < currentOrder || minSecurityRank < existing.minSecurityRank) {
          await tx.securityMonitorEvent.create({
            data: {
              eventType: 'DOWNGRADE_REJECTED',
              severity: 'HIGH',
              userId: params.userId,
              metadata: {
                conversationId: params.conversationId,
                currentProfile: existing.securityProfile,
                attemptedProfile: params.securityProfile,
                reason: 'POLICY_DOWNGRADE_ATTEMPT',
              },
            },
          });
          throw new ForbiddenException(
            `Security policy downgrade rejected: cannot lower from ${existing.securityProfile} to ${params.securityProfile}.`,
          );
        }
      }

      // When enabling HYBRID_PQ_REQUIRED, verify EVERY active member has a valid non-revoked PQC identity
      if (params.securityProfile === 'HYBRID_PQ_REQUIRED') {
        const members = await tx.conversationMember.findMany({
          where: { conversationId: params.conversationId },
          select: { userId: true },
        });
        const memberUserIds = members.map((m) => m.userId);
        const pqDevices = await tx.devicePqcIdentity.findMany({
          where: { userId: { in: memberUserIds }, revokedAt: null },
          select: { userId: true, deviceId: true },
        });
        const activeDevices = await tx.device.findMany({
          where: { id: { in: pqDevices.map((d) => d.deviceId) }, isRevoked: false },
          select: { userId: true, id: true },
        });
        const pqReadyUsers = new Set(activeDevices.map((d) => d.userId));
        const missingUsers = memberUserIds.filter((uid) => !pqReadyUsers.has(uid));
        if (missingUsers.length > 0) {
          throw new ConflictException(
            `Cannot enforce HYBRID_PQ_REQUIRED: ${missingUsers.length} participant(s) lack an active PQC-capable device. Refusing silent classical fallback.`,
          );
        }
      }

      const nextVersion = (existing?.policyVersion ?? 0) + 1;
      const lockedAt =
        params.securityProfile === 'HYBRID_PQ_REQUIRED' ? existing?.lockedAt ?? new Date() : existing?.lockedAt ?? null;
      const suite =
        params.mlsCipherSuite ??
        existing?.mlsCipherSuite ??
        (minSecurityRank >= 300 ? MLS_PQC_CIPHER_SUITE : null);

      const saved = await tx.conversationSecurityPolicy.upsert({
        where: { conversationId: params.conversationId },
        update: {
          securityProfile: params.securityProfile,
          minSecurityRank,
          mlsCipherSuite: suite,
          policyVersion: nextVersion,
          lockedAt,
          updatedByUserId: params.userId,
        },
        create: {
          conversationId: params.conversationId,
          securityProfile: params.securityProfile,
          minSecurityRank,
          mlsCipherSuite: suite,
          policyVersion: 1,
          lockedAt,
          updatedByUserId: params.userId,
        },
      });

      await tx.securityMonitorEvent.create({
        data: {
          eventType: 'POLICY_UPGRADED',
          severity: 'INFO',
          userId: params.userId,
          metadata: {
            conversationId: params.conversationId,
            securityProfile: saved.securityProfile,
            minSecurityRank: saved.minSecurityRank,
            policyVersion: saved.policyVersion,
          },
        },
      });

      if (conv.type !== 'DIRECT') {
        await tx.groupAuditEvent.create({
          data: {
            conversationId: params.conversationId,
            actorId: params.userId,
            action: 'SECURITY_POLICY_UPDATED',
            metadata: {
              securityProfile: saved.securityProfile,
              minSecurityRank: saved.minSecurityRank,
              policyVersion: saved.policyVersion,
            },
          },
        });
      }

      return saved;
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

    const normalizedTag = params.finalTagSha384.toLowerCase();
    // T-07 (AUD-007): Never promote to VERIFIED from client self-reported finalTagSha384 alone.
    const initialStatus = 'CLIENT_REPORTED';

    return this.prisma.driveManifestIntegrity.upsert({
      where: { fileRecordId: file.id },
      update: {
        encryptedManifestB64: params.encryptedManifestB64,
        chunkCount: params.chunkCount,
        chunkSizeBytes: params.chunkSizeBytes,
        finalTagSha384: normalizedTag,
        clientReportedSha384: normalizedTag,
        driveVerifiedSizeBytes: null,
        encryptionProfile: params.encryptionProfile || 'HYBRID-X25519-MLKEM768+HKDF-SHA384+AES-256-GCM',
        contentVersion: params.contentVersion ?? 1,
        integrityStatus: initialStatus,
        verifiedDriveOwner: false,
        verifiedAt: null,
      },
      create: {
        fileRecordId: file.id,
        ownerId: params.userId,
        encryptedManifestB64: params.encryptedManifestB64,
        chunkCount: params.chunkCount,
        chunkSizeBytes: params.chunkSizeBytes,
        finalTagSha384: normalizedTag,
        clientReportedSha384: normalizedTag,
        driveVerifiedSizeBytes: null,
        encryptionProfile: params.encryptionProfile || 'HYBRID-X25519-MLKEM768+HKDF-SHA384+AES-256-GCM',
        contentVersion: params.contentVersion ?? 1,
        integrityStatus: initialStatus,
        verifiedDriveOwner: false,
        verifiedAt: null,
      },
    });
  }

  async verifyDriveManifestIntegrity(userId: string, fileRecordId: string, reportedFinalTagSha384: string) {
    const rec = await this.prisma.driveManifestIntegrity.findUnique({ where: { fileRecordId } });
    if (!rec) throw new NotFoundException('Drive manifest integrity record not found.');

    const file = await this.prisma.driveFileRecord.findUnique({ where: { id: fileRecordId } });
    if (!file || file.deletedAt) throw new NotFoundException('Drive file not found.');
    if (rec.ownerId !== userId) {
      if (!file.conversationId) throw new ForbiddenException('Not authorized to verify this Drive manifest.');
      const member = await this.prisma.conversationMember.findUnique({
        where: { conversationId_userId: { conversationId: file.conversationId, userId } },
      });
      if (!member) throw new ForbiddenException('Not authorized to verify this Drive manifest.');
    }

    const normalizedReported = reportedFinalTagSha384.toLowerCase();
    const isOwner = rec.ownerId === userId;

    if (rec.finalTagSha384 !== normalizedReported) {
      // V2.7 DoS Fix: record mismatch per reporter so a malicious group member cannot flip global integrityStatus for everyone!
      await this.prisma.driveManifestVerificationReport.upsert({
        where: { fileRecordId_reporterUserId: { fileRecordId, reporterUserId: userId } },
        update: { reportedFinalTagSha384: normalizedReported, status: 'MISMATCH' },
        create: {
          fileRecordId,
          reporterUserId: userId,
          reportedFinalTagSha384: normalizedReported,
          status: 'MISMATCH',
        },
      });
      if (isOwner) {
        await this.prisma.driveManifestIntegrity.update({
          where: { fileRecordId },
          data: { integrityStatus: 'TAMPERED' },
        });
      }
      await this.logSecurityEvent({
        eventType: 'STORAGE_INTEGRITY_FAILED',
        severity: isOwner ? 'CRITICAL' : 'HIGH',
        userId,
        metadata: { fileRecordId, isOwner, reason: 'CLIENT_REPORTED_TAG_MISMATCH' },
      });
      throw new BadRequestException(
        isOwner
          ? 'Drive manifest integrity FAILED: owner SHA-384 finalization tag mismatch (marked TAMPERED).'
          : 'Drive manifest integrity mismatch recorded for your client session (global status preserved for other participants).',
      );
    }

    await this.prisma.driveManifestVerificationReport.upsert({
      where: { fileRecordId_reporterUserId: { fileRecordId, reporterUserId: userId } },
      update: { reportedFinalTagSha384: normalizedReported, status: 'VERIFIED' },
      create: {
        fileRecordId,
        reporterUserId: userId,
        reportedFinalTagSha384: normalizedReported,
        status: 'VERIFIED',
      },
    });

    if (isOwner) {
      const serverDriveVerified =
        file.uploadState === 'COMMITTED' &&
        Boolean(file.driveFileId) &&
        file.uploadedBytes === file.sizeBytes &&
        Boolean(file.sha256);
      return this.prisma.driveManifestIntegrity.update({
        where: { fileRecordId },
        data: {
          integrityStatus: serverDriveVerified ? 'VERIFIED' : 'CLIENT_REPORTED',
          verifiedDriveOwner: serverDriveVerified,
          driveVerifiedSizeBytes: serverDriveVerified ? file.uploadedBytes : null,
          verifiedAt: serverDriveVerified ? new Date() : null,
        },
      });
    }
    return { ...rec, reporterStatus: 'VERIFIED' };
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
      latestCheckpoint,
      totalDriveUsage,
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
      this.prisma.keyTransparencyCheckpoint.findFirst({ orderBy: { sequenceNo: 'desc' } }),
      this.prisma.driveFileRecord.aggregate({
        where: { deletedAt: null, storageQuotaCounted: true },
        _sum: { sizeBytes: true },
      }),
    ]);

    const countByType = (t: string) => recentEvents.filter((e) => e.eventType === t).length;

    return {
      activeDevices,
      revokedDevices,
      pqcRegisteredDevices: pqcDevices,
      failedAuthAttempts: Number(failedLoginUsers._sum.failedLoginAttempts || 0),
      corruptedBackups: backupFailures,
      storageUsedBytes: Number(totalDriveUsage._sum.sizeBytes || 0),
      eventCountsLast50: {
        keyChanges: countByType('KEY_CHANGED'),
        storageIntegrityFailures: countByType('STORAGE_INTEGRITY_FAILED'),
        oauthFailures: countByType('OAUTH_FAILED'),
        downgradeRejections: countByType('DOWNGRADE_REJECTED'),
        suspiciousLogins: countByType('SUSPICIOUS_LOGIN'),
        policyUpgrades: countByType('POLICY_UPGRADED'),
        deviceLinkReplaysRejected: countByType('DEVICE_LINK_REPLAY_REJECTED'),
      },
      keyTransparencyHead: ktHead
        ? { sequenceNo: ktHead.sequenceNo, entryHash: ktHead.entryHash }
        : null,
      latestCheckpoint: latestCheckpoint
        ? {
            sequenceNo: latestCheckpoint.sequenceNo,
            treeSize: latestCheckpoint.treeSize,
            signerFingerprint: latestCheckpoint.signerFingerprint,
          }
        : null,
      protocolCompatibility: Object.values(CRYPTO_PROFILE_REGISTRY),
      recentEvents,
      privacyGuarantee: 'No message plaintext, private encryption keys, or recovery secrets are stored or exposed in this dashboard.',
    };
  }

  // --- 6. V2.6 RFC 9420 MLS Group Epoch State Persistence ---

  async commitMlsEpoch(params: {
    conversationId: string;
    userId: string;
    deviceId: string;
    epoch: number;
    cipherSuite?: string;
    commitB64?: string;
    welcomeB64?: string;
    groupInfoB64?: string;
    senderMlsSigB64?: string;
    actionType?: 'ADD' | 'REMOVE' | 'UPDATE';
  }) {
    if (!Number.isInteger(params.epoch) || params.epoch < 1) {
      throw new BadRequestException('MLS epoch must be a positive integer.');
    }
    const suite = params.cipherSuite || MLS_PQC_CIPHER_SUITE;
    if (suite !== MLS_PQC_CIPHER_SUITE) {
      throw new BadRequestException(`Unsupported MLS cipher suite: ${suite}`);
    }
    if (!params.commitB64 && !params.welcomeB64 && !params.groupInfoB64) {
      throw new BadRequestException('MLS epoch record must provide commitB64, welcomeB64, or groupInfoB64.');
    }
    if (!params.senderMlsSigB64) {
      await this.logSecurityEvent({
        eventType: 'AUTH_FAILED',
        severity: 'HIGH',
        userId: params.userId,
        deviceId: params.deviceId,
        metadata: { conversationId: params.conversationId, epoch: params.epoch, reason: 'MISSING_MLS_EPOCH_SIG' },
      });
      throw new ForbiddenException('MLS epoch commit requires a valid ML-DSA-65 senderMlsSigB64 signature.');
    }

    return this.prisma.$transaction(async (tx) => {
      const convRows = await tx.$queryRaw<Array<{ id: string; groupEpoch: number; type: string }>>`
        SELECT id, "groupEpoch", type::text AS type FROM "Conversation" WHERE id = ${params.conversationId} FOR UPDATE
      `;
      if (!convRows.length) throw new NotFoundException('Conversation not found.');
      const conv = convRows[0];

      const member = await tx.conversationMember.findUnique({
        where: { conversationId_userId: { conversationId: params.conversationId, userId: params.userId } },
      });
      if (!member) throw new ForbiddenException('You are not a member of this group.');

      if (conv.type === 'DIRECT' && params.actionType === 'REMOVE') {
        throw new BadRequestException('Cannot commit MLS member removal on a 1:1 DIRECT conversation.');
      }

      // Enforce OWNER/ADMIN authorization for membership-modifying MLS commits on multi-party groups
      const isMembershipCommit =
        Boolean(params.welcomeB64) || params.actionType === 'ADD' || params.actionType === 'REMOVE';
      if (conv.type !== 'DIRECT' && isMembershipCommit && member.role !== MemberRole.OWNER && member.role !== MemberRole.ADMIN) {
        await tx.securityMonitorEvent.create({
          data: {
            eventType: 'AUTH_FAILED',
            severity: 'HIGH',
            userId: params.userId,
            deviceId: params.deviceId,
            metadata: { conversationId: params.conversationId, role: member.role, reason: 'NON_ADMIN_MLS_MEMBERSHIP_COMMIT' },
          },
        });
        throw new ForbiddenException('Only conversation owners or administrators can commit MLS membership changes.');
      }

      const senderPqc = await tx.devicePqcIdentity.findFirst({
        where: { deviceId: params.deviceId, userId: params.userId, revokedAt: null },
      });
      if (!senderPqc) {
        throw new ForbiddenException('Sender device lacks an active non-revoked PQC identity for MLS epoch commit.');
      }

      // Verify ML-DSA-65 signature over canonical MLS epoch commit payload
      const payloadHash = crypto
        .createHash('sha384')
        .update(JSON.stringify([params.commitB64 || '', params.welcomeB64 || '', params.groupInfoB64 || '']), 'utf8')
        .digest('hex');
      const authBytes = Buffer.from(
        JSON.stringify(['zyro-mls-epoch-v2.7', params.conversationId, params.epoch, params.deviceId, suite, payloadHash]),
        'utf8',
      );
      if (!verifyMlDsa65(base64ToBytes(params.senderMlsSigB64!), authBytes, base64ToBytes(senderPqc.mlDsa65PublicKeyB64))) {
        await tx.securityMonitorEvent.create({
          data: {
            eventType: 'AUTH_FAILED',
            severity: 'CRITICAL',
            userId: params.userId,
            deviceId: params.deviceId,
            metadata: { conversationId: params.conversationId, epoch: params.epoch, reason: 'INVALID_MLS_EPOCH_SIG' },
          },
        });
        throw new ForbiddenException('Invalid ML-DSA-65 signature on MLS epoch commit.');
      }

      // Enforce strictly monotonic epoch progression (reject stale or conflicting overwrites)
      if (params.epoch < conv.groupEpoch) {
        throw new ConflictException(`Stale MLS epoch ${params.epoch} rejected (current groupEpoch=${conv.groupEpoch}).`);
      }
      const existingAtOrAbove = await tx.mlsGroupEpochState.findFirst({
        where: { conversationId: params.conversationId, epoch: { gte: params.epoch } },
        orderBy: { epoch: 'desc' },
      });
      if (existingAtOrAbove) {
        throw new ConflictException(
          `Conflicting MLS epoch ${params.epoch} rejected: epoch ${existingAtOrAbove.epoch} is already committed.`,
        );
      }

      const state = await tx.mlsGroupEpochState.create({
        data: {
          conversationId: params.conversationId,
          epoch: params.epoch,
          senderUserId: params.userId,
          senderDeviceId: params.deviceId,
          cipherSuite: suite,
          commitB64: params.commitB64 ?? null,
          welcomeB64: params.welcomeB64 ?? null,
          groupInfoB64: params.groupInfoB64 ?? null,
          senderMlsSigB64: params.senderMlsSigB64,
        },
      });

      if (params.epoch > conv.groupEpoch) {
        await tx.conversation.update({
          where: { id: params.conversationId },
          data: { groupEpoch: params.epoch },
        });
      }

      return { state, currentGroupEpoch: Math.max(conv.groupEpoch, params.epoch) };
    });
  }

  async getMlsEpochStates(conversationId: string, userId: string, sinceEpoch?: number) {
    const member = await this.prisma.conversationMember.findUnique({
      where: { conversationId_userId: { conversationId, userId } },
    });
    if (!member) throw new ForbiddenException('You are not a member of this group.');

    return this.prisma.mlsGroupEpochState.findMany({
      where: {
        conversationId,
        ...(sinceEpoch !== undefined ? { epoch: { gte: sinceEpoch } } : {}),
      },
      orderBy: [{ epoch: 'asc' }, { createdAt: 'asc' }],
    });
  }
}
