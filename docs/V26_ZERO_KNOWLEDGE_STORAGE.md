# ZYRO Connect v2.6 — Zero-Knowledge Hybrid Storage Architecture

**Organization:** Zyro Prints Private Limited  
**Version:** v2.6  
**Cost Policy:** ₹0 monthly infrastructure expenditure (user-owned Google Drive + PostgreSQL metadata)

---

## 1. Security Model & Trust Boundaries

ZYRO Connect separates encrypted file storage (user-owned Google Drive) from access control and metadata (ZYRO PostgreSQL database).

### Server Knowledge Boundary
- **Google Drive stores:** encrypted chunked blobs (`*.zyro.enc`) and private encrypted chat backups (`appDataFolder`).
- **ZYRO PostgreSQL stores:** `DriveFileRecord` metadata (size, SHA-256 of ciphertext, Drive object ID), `DriveManifestIntegrity` (`finalTagSha384`, `chunkCount`, `chunkSizeBytes`, verification state), `DriveFileKeyEnvelope` (X-Wing KEM ciphertext + AES-256-GCM wrapped DEK), `StorageQuotaReservation`, and `ChatBackupManifest`.
- **ZYRO servers NEVER receive:** plaintext file bytes, plaintext 256-bit DEKs, user backup decryption secrets, OAuth tokens in API responses/logs, or plaintext file names inside Drive `appProperties`.

---

## 2. Client-Side Chunked Encryption Pipeline

Implemented in `packages/shared/src/pqc.ts` (`encryptChunkedFile`, `decryptChunkedFile`) and wired into web uploads in `apps/web/src/lib/pqc-client.ts`:

1. **Per-File Random 256-bit DEK:** Generated locally via CSPRNG (`crypto.getRandomValues` / `@noble/hashes` `randomBytes(32)`).
2. **Unique Per-Chunk Nonces (Zero Reuse):** Random 8-byte `baseNonce` + 4-byte big-endian monotonic `chunkIndex` counter (`0, 1, ..., N-1`).
3. **Contextual AEAD Binding (AAD):** Each chunk is encrypted with AES-256-GCM bound to:
   ```json
   ["zyro-chunk-aad-v2.5", fileId, conversationId, senderDeviceId, encryptionProfile, contentVersion, chunkIndex, isFinal]
   ```
   Reordered, duplicated, truncated, or cross-conversation chunks fail GCM tag authentication or finalization checks.
4. **SHA-384 Authenticated Finalization Tag:**
   `finalTagSha384 = SHA-384(SHA-384(ct_0) || ... || SHA-384(ct_{N-1}) || uint32be(N))`.

---

## 3. Recipient DEK Wrapping (X-Wing PQC vs Legacy)

- **v2.6 PQC-Protected Conversations (`minSecurityRank >= 300`):**
  - Each authorized non-revoked recipient device receives an independent `DriveFileKeyEnvelope` wrapped via **X-Wing (`X25519 + ML-KEM-768`) + HKDF-SHA-384 + AES-256-GCM** (`wrapMediaDekWithXWing` / `unwrapMediaDekWithXWing`).
  - `DriveService.shareAndDistributeFileKeys` rejects classical P-256 key wraps with `400 Bad Request` (`DOWNGRADE_REJECTED`) when `HYBRID_PQ_REQUIRED` is active.
- **Unavoidable Limitation:** Removing a member revokes future Google Drive sharing permissions and blocks access to future file key envelopes, but **cannot erase** ciphertext or keys the former member previously downloaded while authorized.

---

## 4. Drive Object Identity & Integrity Separation

In v2.6 (`apps/api/src/drive/drive.service.ts` & `apps/api/src/pqc/pqc.service.ts`):
- `commitEncryptedUpload` verifies Drive `getFileMetadata` size **and** `appProperties.zyroFileId` / `appProperties.zyroSha256`, logging `STORAGE_INTEGRITY_FAILED` and rejecting swapped/unrelated Drive objects.
- `DriveManifestIntegrity` separates `CLIENT_REPORTED` (pre-commit client claim) from `VERIFIED` (post-commit Drive size/`appProperties` match and SHA-384 tag verification) and `TAMPERED` (on mismatch).

---

## 5. OAuth Scopes, Quota & Rate Limits

- Narrowest scopes only: `drive.file` and `drive.appdata` (separate from Sign-In `openid email profile`).
- PKCE `S256`, random `state` + `nonce`, refresh tokens encrypted at rest via AES-256-GCM.
- Strict 1 GB per-user app quota (`1,073,741,824` bytes) enforced via `User FOR UPDATE` locks and expiring `StorageQuotaReservation` rows; abandoned fragments cleaned automatically.
- **Free-Tier Limitations:** Google Drive uses the user's own Drive storage (commonly 15 GB shared across Gmail/Photos); ZYRO does not grant extra Google storage. Drive API rate limits or user Drive exhaustion return explicit `503`/`507` errors without ever blocking real-time text messaging.
