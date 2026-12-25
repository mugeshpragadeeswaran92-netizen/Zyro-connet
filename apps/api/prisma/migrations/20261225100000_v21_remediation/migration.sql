-- AlterTable
ALTER TABLE "Device" ADD COLUMN     "identityKeyFingerprint" TEXT,
ADD COLUMN     "identityKeyUpdatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
ADD COLUMN     "identityKeyVersion" INTEGER NOT NULL DEFAULT 1,
ADD COLUMN     "keyVerifiedAt" TIMESTAMP(3),
ADD COLUMN     "preKeyBundleJson" TEXT,
ADD COLUMN     "registrationProof" TEXT;

-- AlterTable
ALTER TABLE "Session" ADD COLUMN     "familyId" TEXT,
ADD COLUMN     "previousRefreshTokenHash" TEXT;

-- CreateTable
CREATE TABLE "DeviceKeyHistory" (
    "id" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "deviceId" TEXT NOT NULL,
    "previousKeyPub" TEXT NOT NULL,
    "previousFingerprint" TEXT,
    "newKeyPub" TEXT NOT NULL,
    "newFingerprint" TEXT NOT NULL,
    "reason" TEXT NOT NULL DEFAULT 'KEY_ROTATED',
    "verifiedByUser" BOOLEAN NOT NULL DEFAULT false,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "DeviceKeyHistory_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "DeviceKeyHistory_userId_createdAt_idx" ON "DeviceKeyHistory"("userId", "createdAt");

-- CreateIndex
CREATE INDEX "DeviceKeyHistory_deviceId_createdAt_idx" ON "DeviceKeyHistory"("deviceId", "createdAt");

-- CreateIndex
CREATE UNIQUE INDEX "Session_previousRefreshTokenHash_key" ON "Session"("previousRefreshTokenHash");

-- CreateIndex
CREATE INDEX "Session_familyId_idx" ON "Session"("familyId");

-- AddForeignKey
ALTER TABLE "DeviceKeyHistory" ADD CONSTRAINT "DeviceKeyHistory_deviceId_fkey" FOREIGN KEY ("deviceId") REFERENCES "Device"("id") ON DELETE CASCADE ON UPDATE CASCADE;

