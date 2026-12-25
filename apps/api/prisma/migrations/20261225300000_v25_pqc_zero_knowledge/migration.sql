-- ZYRO Connect v2.5 — Additive Post-Quantum Security, Key Transparency & Zero-Knowledge Storage Migration
-- STRICTLY ADDITIVE: Zero tables dropped, zero columns dropped/renamed, zero existing v2.4 rows modified.

CREATE TABLE "DevicePqcIdentity" (
    "id" TEXT NOT NULL,
    "deviceId" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "securityProfile" TEXT NOT NULL DEFAULT 'HYBRID_PQ_PREFERRED',
    "xwingPublicKeyB64" TEXT NOT NULL,
    "mlKem768PublicKeyB64" TEXT NOT NULL,
    "mlDsa65PublicKeyB64" TEXT NOT NULL,
    "keyPackageB64" TEXT,
    "hybridFingerprint" TEXT NOT NULL,
    "ecdsaMigrationSigB64" TEXT,
    "mlDsaSigB64" TEXT NOT NULL,
    "keyVersion" INTEGER NOT NULL DEFAULT 1,
    "verifiedAt" TIMESTAMP(3),
    "revokedAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,
    CONSTRAINT "DevicePqcIdentity_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX "DevicePqcIdentity_deviceId_key" ON "DevicePqcIdentity"("deviceId");
CREATE INDEX "DevicePqcIdentity_userId_idx" ON "DevicePqcIdentity"("userId");
CREATE INDEX "DevicePqcIdentity_hybridFingerprint_idx" ON "DevicePqcIdentity"("hybridFingerprint");

CREATE TABLE "KeyTransparencyLog" (
    "id" TEXT NOT NULL,
    "sequenceNo" SERIAL NOT NULL,
    "userId" TEXT NOT NULL,
    "deviceId" TEXT NOT NULL,
    "eventType" TEXT NOT NULL,
    "hybridFingerprint" TEXT NOT NULL,
    "prevEntryHash" TEXT NOT NULL,
    "entryHash" TEXT NOT NULL,
    "mlDsaSignatureB64" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "KeyTransparencyLog_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX "KeyTransparencyLog_sequenceNo_key" ON "KeyTransparencyLog"("sequenceNo");
CREATE UNIQUE INDEX "KeyTransparencyLog_entryHash_key" ON "KeyTransparencyLog"("entryHash");
CREATE INDEX "KeyTransparencyLog_userId_deviceId_idx" ON "KeyTransparencyLog"("userId", "deviceId");
CREATE INDEX "KeyTransparencyLog_sequenceNo_idx" ON "KeyTransparencyLog"("sequenceNo");

CREATE TABLE "ConversationSecurityPolicy" (
    "id" TEXT NOT NULL,
    "conversationId" TEXT NOT NULL,
    "securityProfile" TEXT NOT NULL DEFAULT 'HYBRID_PQ_PREFERRED',
    "minSecurityRank" INTEGER NOT NULL DEFAULT 200,
    "mlsCipherSuite" TEXT,
    "legacyWarningAckAt" TIMESTAMP(3),
    "updatedByUserId" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,
    CONSTRAINT "ConversationSecurityPolicy_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX "ConversationSecurityPolicy_conversationId_key" ON "ConversationSecurityPolicy"("conversationId");

CREATE TABLE "DriveManifestIntegrity" (
    "id" TEXT NOT NULL,
    "fileRecordId" TEXT NOT NULL,
    "ownerId" TEXT NOT NULL,
    "encryptedManifestB64" TEXT NOT NULL,
    "chunkCount" INTEGER NOT NULL DEFAULT 1,
    "chunkSizeBytes" INTEGER NOT NULL DEFAULT 1048576,
    "finalTagSha384" TEXT NOT NULL,
    "encryptionProfile" TEXT NOT NULL DEFAULT 'HYBRID-X25519-MLKEM768+HKDF-SHA384+AES-256-GCM',
    "contentVersion" INTEGER NOT NULL DEFAULT 1,
    "integrityStatus" TEXT NOT NULL DEFAULT 'PENDING',
    "verifiedDriveOwner" BOOLEAN NOT NULL DEFAULT false,
    "verifiedAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,
    CONSTRAINT "DriveManifestIntegrity_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX "DriveManifestIntegrity_fileRecordId_key" ON "DriveManifestIntegrity"("fileRecordId");
CREATE INDEX "DriveManifestIntegrity_ownerId_integrityStatus_idx" ON "DriveManifestIntegrity"("ownerId", "integrityStatus");

CREATE TABLE "RecoveryMetadata" (
    "id" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "keyEnvelopeB64" TEXT NOT NULL,
    "saltB64" TEXT NOT NULL,
    "algorithm" TEXT NOT NULL DEFAULT 'BACKUP-PBKDF2-SHA256+AES-256-GCM',
    "recoveryVersion" INTEGER NOT NULL DEFAULT 1,
    "hintLabel" TEXT,
    "lastVerifiedAt" TIMESTAMP(3),
    "lastRecoveredAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,
    CONSTRAINT "RecoveryMetadata_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX "RecoveryMetadata_userId_key" ON "RecoveryMetadata"("userId");

CREATE TABLE "SecurityMonitorEvent" (
    "id" TEXT NOT NULL,
    "eventType" TEXT NOT NULL,
    "severity" TEXT NOT NULL DEFAULT 'INFO',
    "userId" TEXT,
    "deviceId" TEXT,
    "metadata" JSONB NOT NULL DEFAULT '{}',
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "SecurityMonitorEvent_pkey" PRIMARY KEY ("id")
);
CREATE INDEX "SecurityMonitorEvent_eventType_createdAt_idx" ON "SecurityMonitorEvent"("eventType", "createdAt");
CREATE INDEX "SecurityMonitorEvent_severity_createdAt_idx" ON "SecurityMonitorEvent"("severity", "createdAt");
