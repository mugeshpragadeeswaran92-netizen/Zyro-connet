-- V2.7 Additive Migration: Per-reporter Drive manifest verification table (prevents global TAMPERED DoS)

CREATE TABLE IF NOT EXISTS "DriveManifestVerificationReport" (
  "id" TEXT NOT NULL,
  "fileRecordId" TEXT NOT NULL,
  "reporterUserId" TEXT NOT NULL,
  "reportedFinalTagSha384" TEXT NOT NULL,
  "status" TEXT NOT NULL,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL,

  CONSTRAINT "DriveManifestVerificationReport_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX IF NOT EXISTS "DriveManifestVerificationReport_fileRecordId_reporterUserId_key"
  ON "DriveManifestVerificationReport"("fileRecordId", "reporterUserId");

CREATE INDEX IF NOT EXISTS "DriveManifestVerificationReport_fileRecordId_status_idx"
  ON "DriveManifestVerificationReport"("fileRecordId", "status");
