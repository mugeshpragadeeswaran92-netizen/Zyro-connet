-- ZYRO Connect V2.4 — Additive Hybrid Storage, Google OAuth, 1 GB Quota & Encrypted Backups Migration
-- STRICTLY ADDITIVE: Zero tables dropped, zero columns dropped/renamed, zero existing rows modified.

CREATE TABLE "GoogleAccountLink" (
    "id" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "googleSub" TEXT,
    "googleEmail" TEXT,
    "signInLinkedAt" TIMESTAMP(3),
    "driveAuthorized" BOOLEAN NOT NULL DEFAULT false,
    "driveScopes" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "driveStatus" TEXT NOT NULL DEFAULT 'DISCONNECTED',
    "encryptedRefreshToken" TEXT,
    "accessTokenExpiresAt" TIMESTAMP(3),
    "consentAcceptedAt" TIMESTAMP(3),
    "consentVersion" TEXT,
    "lastVerifiedAt" TIMESTAMP(3),
    "lastError" TEXT,
    "disconnectedAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,
    CONSTRAINT "GoogleAccountLink_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX "GoogleAccountLink_userId_key" ON "GoogleAccountLink"("userId");
CREATE UNIQUE INDEX "GoogleAccountLink_googleSub_key" ON "GoogleAccountLink"("googleSub");
CREATE INDEX "GoogleAccountLink_driveStatus_idx" ON "GoogleAccountLink"("driveStatus");
ALTER TABLE "GoogleAccountLink" ADD CONSTRAINT "GoogleAccountLink_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;

CREATE TABLE "DriveOAuthState" (
    "id" TEXT NOT NULL,
    "userId" TEXT,
    "purpose" TEXT NOT NULL,
    "stateHash" TEXT NOT NULL,
    "nonceHash" TEXT NOT NULL,
    "codeVerifierEnc" TEXT NOT NULL,
    "redirectUri" TEXT NOT NULL,
    "scopes" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "expiresAt" TIMESTAMP(3) NOT NULL,
    "consumedAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "DriveOAuthState_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX "DriveOAuthState_stateHash_key" ON "DriveOAuthState"("stateHash");
CREATE INDEX "DriveOAuthState_userId_purpose_idx" ON "DriveOAuthState"("userId", "purpose");
CREATE INDEX "DriveOAuthState_expiresAt_idx" ON "DriveOAuthState"("expiresAt");

CREATE TABLE "DriveFileRecord" (
    "id" TEXT NOT NULL,
    "ownerId" TEXT NOT NULL,
    "conversationId" TEXT,
    "category" TEXT NOT NULL,
    "providerMode" TEXT NOT NULL DEFAULT 'GOOGLE_DRIVE',
    "driveArea" TEXT NOT NULL DEFAULT 'DRIVE_FILE',
    "driveFileId" TEXT NOT NULL,
    "fileName" TEXT NOT NULL,
    "mimeType" TEXT NOT NULL,
    "sizeBytes" INTEGER NOT NULL,
    "uploadedBytes" INTEGER NOT NULL DEFAULT 0,
    "isEncrypted" BOOLEAN NOT NULL DEFAULT true,
    "envelopeVersion" INTEGER NOT NULL DEFAULT 2,
    "algorithm" TEXT NOT NULL DEFAULT 'MEDIA-AES-256-GCM+ECDH-P256-WRAP',
    "aadEncoding" TEXT,
    "iv" TEXT,
    "sha256" TEXT,
    "uploadState" TEXT NOT NULL DEFAULT 'PENDING',
    "resumableSessionUriEnc" TEXT,
    "storageQuotaCounted" BOOLEAN NOT NULL DEFAULT false,
    "clientFileId" TEXT,
    "expiresAt" TIMESTAMP(3),
    "deletedAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,
    CONSTRAINT "DriveFileRecord_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX "DriveFileRecord_driveFileId_key" ON "DriveFileRecord"("driveFileId");
CREATE INDEX "DriveFileRecord_ownerId_uploadState_category_idx" ON "DriveFileRecord"("ownerId", "uploadState", "category");
CREATE INDEX "DriveFileRecord_conversationId_idx" ON "DriveFileRecord"("conversationId");
CREATE INDEX "DriveFileRecord_expiresAt_idx" ON "DriveFileRecord"("expiresAt");
ALTER TABLE "DriveFileRecord" ADD CONSTRAINT "DriveFileRecord_ownerId_fkey" FOREIGN KEY ("ownerId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;

CREATE TABLE "DriveFileKeyEnvelope" (
    "id" TEXT NOT NULL,
    "fileRecordId" TEXT NOT NULL,
    "senderUserId" TEXT NOT NULL,
    "senderDeviceId" TEXT NOT NULL,
    "senderPublicKeyJwk" TEXT NOT NULL,
    "recipientUserId" TEXT NOT NULL,
    "recipientDeviceId" TEXT NOT NULL,
    "wrappedKey" TEXT NOT NULL,
    "wrapIv" TEXT NOT NULL,
    "algorithm" TEXT NOT NULL DEFAULT 'ECDH-P256+HKDF-SHA256+AES-256-GCM',
    "aadEncoding" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "DriveFileKeyEnvelope_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX "DriveFileKeyEnvelope_fileRecordId_recipientDeviceId_key" ON "DriveFileKeyEnvelope"("fileRecordId", "recipientDeviceId");
CREATE INDEX "DriveFileKeyEnvelope_recipientUserId_recipientDeviceId_idx" ON "DriveFileKeyEnvelope"("recipientUserId", "recipientDeviceId");
ALTER TABLE "DriveFileKeyEnvelope" ADD CONSTRAINT "DriveFileKeyEnvelope_fileRecordId_fkey" FOREIGN KEY ("fileRecordId") REFERENCES "DriveFileRecord"("id") ON DELETE CASCADE ON UPDATE CASCADE;

CREATE TABLE "DriveFilePermission" (
    "id" TEXT NOT NULL,
    "fileRecordId" TEXT NOT NULL,
    "recipientUserId" TEXT NOT NULL,
    "googleEmail" TEXT,
    "drivePermissionId" TEXT,
    "status" TEXT NOT NULL DEFAULT 'GRANTED',
    "grantedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "revokedAt" TIMESTAMP(3),
    CONSTRAINT "DriveFilePermission_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX "DriveFilePermission_fileRecordId_recipientUserId_key" ON "DriveFilePermission"("fileRecordId", "recipientUserId");
CREATE INDEX "DriveFilePermission_recipientUserId_status_idx" ON "DriveFilePermission"("recipientUserId", "status");
ALTER TABLE "DriveFilePermission" ADD CONSTRAINT "DriveFilePermission_fileRecordId_fkey" FOREIGN KEY ("fileRecordId") REFERENCES "DriveFileRecord"("id") ON DELETE CASCADE ON UPDATE CASCADE;

CREATE TABLE "StorageQuotaReservation" (
    "id" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "fileRecordId" TEXT,
    "category" TEXT NOT NULL,
    "bytesReserved" INTEGER NOT NULL,
    "status" TEXT NOT NULL DEFAULT 'RESERVED',
    "expiresAt" TIMESTAMP(3) NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,
    CONSTRAINT "StorageQuotaReservation_pkey" PRIMARY KEY ("id")
);
CREATE INDEX "StorageQuotaReservation_userId_status_expiresAt_idx" ON "StorageQuotaReservation"("userId", "status", "expiresAt");
ALTER TABLE "StorageQuotaReservation" ADD CONSTRAINT "StorageQuotaReservation_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "StorageQuotaReservation" ADD CONSTRAINT "StorageQuotaReservation_fileRecordId_fkey" FOREIGN KEY ("fileRecordId") REFERENCES "DriveFileRecord"("id") ON DELETE SET NULL ON UPDATE CASCADE;

CREATE TABLE "ChatBackupManifest" (
    "id" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "driveFileRecordId" TEXT,
    "backupVersion" INTEGER NOT NULL,
    "schemaVersion" TEXT NOT NULL DEFAULT 'v2.4',
    "contentSha256" TEXT NOT NULL,
    "idempotencyKey" TEXT NOT NULL,
    "sizeBytes" INTEGER NOT NULL,
    "conversationCount" INTEGER NOT NULL DEFAULT 0,
    "messageCount" INTEGER NOT NULL DEFAULT 0,
    "mediaRefCount" INTEGER NOT NULL DEFAULT 0,
    "algorithm" TEXT NOT NULL DEFAULT 'BACKUP-PBKDF2-SHA256+AES-256-GCM',
    "isScheduled" BOOLEAN NOT NULL DEFAULT false,
    "status" TEXT NOT NULL DEFAULT 'COMPLETED',
    "verifiedAt" TIMESTAMP(3),
    "restoredAt" TIMESTAMP(3),
    "deletedAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "ChatBackupManifest_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX "ChatBackupManifest_driveFileRecordId_key" ON "ChatBackupManifest"("driveFileRecordId");
CREATE UNIQUE INDEX "ChatBackupManifest_userId_contentSha256_key" ON "ChatBackupManifest"("userId", "contentSha256");
CREATE UNIQUE INDEX "ChatBackupManifest_userId_idempotencyKey_key" ON "ChatBackupManifest"("userId", "idempotencyKey");
CREATE INDEX "ChatBackupManifest_userId_createdAt_idx" ON "ChatBackupManifest"("userId", "createdAt");
ALTER TABLE "ChatBackupManifest" ADD CONSTRAINT "ChatBackupManifest_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "ChatBackupManifest" ADD CONSTRAINT "ChatBackupManifest_driveFileRecordId_fkey" FOREIGN KEY ("driveFileRecordId") REFERENCES "DriveFileRecord"("id") ON DELETE SET NULL ON UPDATE CASCADE;

CREATE TABLE "QuotaAlertEvent" (
    "id" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "level" TEXT NOT NULL,
    "usedBytes" INTEGER NOT NULL,
    "limitBytes" INTEGER NOT NULL,
    "message" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "QuotaAlertEvent_pkey" PRIMARY KEY ("id")
);
CREATE INDEX "QuotaAlertEvent_userId_createdAt_idx" ON "QuotaAlertEvent"("userId", "createdAt");
ALTER TABLE "QuotaAlertEvent" ADD CONSTRAINT "QuotaAlertEvent_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;

CREATE TABLE "PersistentJobQueue" (
    "id" TEXT NOT NULL,
    "jobType" TEXT NOT NULL,
    "payloadJson" JSONB NOT NULL DEFAULT '{}',
    "status" TEXT NOT NULL DEFAULT 'PENDING',
    "attempts" INTEGER NOT NULL DEFAULT 0,
    "maxAttempts" INTEGER NOT NULL DEFAULT 5,
    "nextRunAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "lastError" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,
    CONSTRAINT "PersistentJobQueue_pkey" PRIMARY KEY ("id")
);
CREATE INDEX "PersistentJobQueue_status_nextRunAt_idx" ON "PersistentJobQueue"("status", "nextRunAt");
