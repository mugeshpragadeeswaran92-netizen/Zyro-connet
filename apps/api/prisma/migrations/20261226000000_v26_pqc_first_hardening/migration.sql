-- ZYRO Connect v2.6 Additive Migration (PQC-First Security Remediation & Zero-Knowledge Storage)
-- Strictly additive & non-destructive: preserves all v2.5 tables, columns, and records.

ALTER TABLE "Session"
  ADD COLUMN IF NOT EXISTS "csrfTokenHash" TEXT;

ALTER TABLE "DeviceLinkRequest"
  ADD COLUMN IF NOT EXISTS "newDeviceType" TEXT NOT NULL DEFAULT 'WEB',
  ADD COLUMN IF NOT EXISTS "newDevicePqcPubJson" TEXT,
  ADD COLUMN IF NOT EXISTS "approvedAt" TIMESTAMP(3),
  ADD COLUMN IF NOT EXISTS "consumedAt" TIMESTAMP(3);

ALTER TABLE "Message"
  ADD COLUMN IF NOT EXISTS "senderAuthSigB64" TEXT,
  ADD COLUMN IF NOT EXISTS "senderPqcFingerprint" TEXT,
  ADD COLUMN IF NOT EXISTS "policyVersion" INTEGER NOT NULL DEFAULT 1;

ALTER TABLE "DriveFileKeyEnvelope"
  ADD COLUMN IF NOT EXISTS "kemCiphertextB64" TEXT,
  ADD COLUMN IF NOT EXISTS "senderPqcFingerprint" TEXT;

ALTER TABLE "ConversationSecurityPolicy"
  ADD COLUMN IF NOT EXISTS "policyVersion" INTEGER NOT NULL DEFAULT 1,
  ADD COLUMN IF NOT EXISTS "lockedAt" TIMESTAMP(3);

ALTER TABLE "DriveManifestIntegrity"
  ADD COLUMN IF NOT EXISTS "clientReportedSha384" TEXT,
  ADD COLUMN IF NOT EXISTS "driveVerifiedSizeBytes" INTEGER,
  ADD COLUMN IF NOT EXISTS "driveVerifiedAppProps" JSONB;

CREATE TABLE IF NOT EXISTS "KeyTransparencyCheckpoint" (
  "id" TEXT NOT NULL,
  "sequenceNo" INTEGER NOT NULL,
  "headEntryHash" TEXT NOT NULL,
  "treeSize" INTEGER NOT NULL,
  "signerFingerprint" TEXT NOT NULL,
  "checkpointSigB64" TEXT NOT NULL,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "KeyTransparencyCheckpoint_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX IF NOT EXISTS "KeyTransparencyCheckpoint_sequenceNo_key"
  ON "KeyTransparencyCheckpoint"("sequenceNo");
CREATE INDEX IF NOT EXISTS "KeyTransparencyCheckpoint_sequenceNo_idx"
  ON "KeyTransparencyCheckpoint"("sequenceNo");

CREATE TABLE IF NOT EXISTS "MlsGroupEpochState" (
  "id" TEXT NOT NULL,
  "conversationId" TEXT NOT NULL,
  "epoch" INTEGER NOT NULL,
  "senderUserId" TEXT NOT NULL,
  "senderDeviceId" TEXT NOT NULL,
  "cipherSuite" TEXT NOT NULL DEFAULT 'MLS_256_XWING_AES256GCM_SHA256_MLDSA65',
  "commitB64" TEXT,
  "welcomeB64" TEXT,
  "groupInfoB64" TEXT,
  "senderMlsSigB64" TEXT,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "MlsGroupEpochState_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX IF NOT EXISTS "MlsGroupEpochState_conversationId_epoch_senderDeviceId_key"
  ON "MlsGroupEpochState"("conversationId", "epoch", "senderDeviceId");
CREATE INDEX IF NOT EXISTS "MlsGroupEpochState_conversationId_epoch_idx"
  ON "MlsGroupEpochState"("conversationId", "epoch");
