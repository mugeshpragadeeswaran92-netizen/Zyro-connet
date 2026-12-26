/**
 * ZYRO Connect v2.5 — Post-Quantum Hybrid Cryptography Engine
 *
 * Uses vetted, MIT-licensed implementations from `@noble/post-quantum`, `@noble/hashes`, and `@noble/ciphers`:
 *  - NIST FIPS 203: ML-KEM-768 (`ml_kem768`)
 *  - NIST FIPS 204: ML-DSA-65 (`ml_dsa65`)
 *  - Hybrid KEM: Standardized X-Wing (`X25519 + ML-KEM-768`, `ml_kem768_x25519`)
 *  - KDF: HKDF-SHA-384 (`@noble/hashes/hkdf.js` + `sha384`)
 *  - AEAD: AES-256-GCM (`@noble/ciphers/aes.js`)
 *
 * HONEST STATUS:
 *  - Implemented and unit/integration tested in @zyro/shared, @zyro/api, and web/Node runtimes.
 *  - NOT yet independently third-party audited. Do NOT describe as "quantum-proof" or "unbreakable".
 *  - Zero homemade KEM combiners, zero homemade Double Ratchets.
 */

import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha384 } from '@noble/hashes/sha2.js';
import { gcm } from '@noble/ciphers/aes.js';
import { bytesToHex, randomBytes } from '@noble/hashes/utils.js';

export const PQC_PROTOCOL_ID = 'zyro-hybrid-xwing-hkdf384-aes256gcm-v2.5';
export const PQC_ALGORITHM_ID = 'HYBRID-X25519-MLKEM768+HKDF-SHA384+AES-256-GCM';
export const PQC_SIGNATURE_ALGORITHM_ID = 'ML-DSA-65-DETACHED-SIGNATURE';
export const MLS_PQC_CIPHER_SUITE = 'MLS_256_XWING_AES256GCM_SHA256_MLDSA65';

export const PQC_EXPECTED_LENGTHS = {
  mlKem768PublicKey: ml_kem768.lengths.publicKey, // 1184
  mlKem768SecretKey: ml_kem768.lengths.secretKey, // 2400
  mlKem768Ciphertext: ml_kem768.lengths.cipherText, // 1088
  mlDsa65PublicKey: ml_dsa65.lengths.publicKey, // 1952
  mlDsa65SecretKey: ml_dsa65.lengths.secretKey, // 4032
  mlDsa65Signature: ml_dsa65.lengths.signature, // 3309
  xwingPublicKey: ml_kem768_x25519.lengths.publicKey, // 1216
  xwingSecretKey: ml_kem768_x25519.lengths.secretKey, // 32 (seed) or expanded per noble
  xwingCiphertext: ml_kem768_x25519.lengths.cipherText, // 1120
} as const;

const utf8 = (s: string): Uint8Array => new TextEncoder().encode(s);
const fromUtf8 = (b: Uint8Array): string => new TextDecoder().decode(b);

export function bytesToBase64(bytes: Uint8Array): string {
  if (typeof Buffer !== 'undefined') return Buffer.from(bytes).toString('base64');
  const CHUNK_SIZE = 32 * 1024;
  const parts: string[] = [];
  for (let i = 0; i < bytes.byteLength; i += CHUNK_SIZE) {
    const slice = bytes.subarray(i, Math.min(bytes.byteLength, i + CHUNK_SIZE));
    parts.push(String.fromCharCode(...slice));
  }
  return btoa(parts.join(''));
}

export function constantTimeEqualBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false;
  let diff = 0;
  for (let i = 0; i < a.byteLength; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

export function constantTimeEqualStrings(a: string, b: string): boolean {
  return constantTimeEqualBytes(utf8(a), utf8(b));
}

export function base64ToBytes(b64: string): Uint8Array {
  if (typeof Buffer !== 'undefined') return new Uint8Array(Buffer.from(b64, 'base64'));
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

// --- 1. NIST FIPS 203 (ML-KEM-768) ---

export function generateMlKem768KeyPair(seed?: Uint8Array) {
  return ml_kem768.keygen(seed);
}

export function encapsulateMlKem768(publicKey: Uint8Array) {
  if (publicKey.byteLength !== PQC_EXPECTED_LENGTHS.mlKem768PublicKey) {
    throw new Error(`Invalid ML-KEM-768 public key length: expected ${PQC_EXPECTED_LENGTHS.mlKem768PublicKey}, got ${publicKey.byteLength}`);
  }
  return ml_kem768.encapsulate(publicKey);
}

export function decapsulateMlKem768(cipherText: Uint8Array, secretKey: Uint8Array): Uint8Array {
  if (cipherText.byteLength !== PQC_EXPECTED_LENGTHS.mlKem768Ciphertext) {
    throw new Error(`Invalid ML-KEM-768 ciphertext length: expected ${PQC_EXPECTED_LENGTHS.mlKem768Ciphertext}, got ${cipherText.byteLength}`);
  }
  if (secretKey.byteLength !== PQC_EXPECTED_LENGTHS.mlKem768SecretKey) {
    throw new Error(`Invalid ML-KEM-768 secret key length: expected ${PQC_EXPECTED_LENGTHS.mlKem768SecretKey}, got ${secretKey.byteLength}`);
  }
  return ml_kem768.decapsulate(cipherText, secretKey);
}

// --- 2. NIST FIPS 204 (ML-DSA-65) ---

export function generateMlDsa65KeyPair(seed?: Uint8Array) {
  return ml_dsa65.keygen(seed);
}

export function signMlDsa65(message: Uint8Array, secretKey: Uint8Array): Uint8Array {
  if (secretKey.byteLength !== PQC_EXPECTED_LENGTHS.mlDsa65SecretKey) {
    throw new Error(`Invalid ML-DSA-65 secret key length: expected ${PQC_EXPECTED_LENGTHS.mlDsa65SecretKey}, got ${secretKey.byteLength}`);
  }
  return ml_dsa65.sign(message, secretKey);
}

export function verifyMlDsa65(signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array): boolean {
  if (
    signature.byteLength !== PQC_EXPECTED_LENGTHS.mlDsa65Signature ||
    publicKey.byteLength !== PQC_EXPECTED_LENGTHS.mlDsa65PublicKey
  ) {
    return false;
  }
  try {
    return ml_dsa65.verify(signature, message, publicKey);
  } catch {
    return false;
  }
}

// --- 3. Standardized X-Wing Hybrid KEM (X25519 + ML-KEM-768) ---

export function generateXWingKeyPair(seed?: Uint8Array) {
  return ml_kem768_x25519.keygen(seed);
}

export function encapsulateXWing(publicKey: Uint8Array) {
  if (publicKey.byteLength !== PQC_EXPECTED_LENGTHS.xwingPublicKey) {
    throw new Error(`Invalid X-Wing public key length: expected ${PQC_EXPECTED_LENGTHS.xwingPublicKey}, got ${publicKey.byteLength}`);
  }
  return ml_kem768_x25519.encapsulate(publicKey);
}

export function decapsulateXWing(cipherText: Uint8Array, secretKey: Uint8Array): Uint8Array {
  if (cipherText.byteLength !== PQC_EXPECTED_LENGTHS.xwingCiphertext) {
    throw new Error(`Invalid X-Wing ciphertext length: expected ${PQC_EXPECTED_LENGTHS.xwingCiphertext}, got ${cipherText.byteLength}`);
  }
  if (secretKey.byteLength !== PQC_EXPECTED_LENGTHS.xwingSecretKey) {
    throw new Error(`Invalid X-Wing secret key length: expected ${PQC_EXPECTED_LENGTHS.xwingSecretKey}, got ${secretKey.byteLength}`);
  }
  return ml_kem768_x25519.decapsulate(cipherText, secretKey);
}

// --- 4. Canonical SHA-384 Hybrid Device Fingerprint ---

export function computeHybridFingerprintHex(params: {
  xwingPublicKey: Uint8Array;
  mlKem768PublicKey: Uint8Array;
  mlDsa65PublicKey: Uint8Array;
}): string {
  const canonical = JSON.stringify([
    'zyro-pqc-device-fp-v2.5',
    bytesToBase64(params.xwingPublicKey),
    bytesToBase64(params.mlKem768PublicKey),
    bytesToBase64(params.mlDsa65PublicKey),
  ]);
  return bytesToHex(sha384(utf8(canonical)));
}

// --- 5. HKDF-SHA-384 + AES-256-GCM Transcript-Bound Hybrid Envelope ---

export interface HybridTranscriptContext {
  conversationId: string;
  senderDeviceId: string;
  recipientDeviceId: string;
  profileId: string;
  envelopeVersion: number;
  clientMessageId?: string;
}

export interface HybridEncryptedEnvelope {
  envelopeVersion: number;
  protocol: string;
  algorithm: string;
  kemCiphertextB64: string;
  ivB64: string;
  ciphertextB64: string;
  aad: string;
}

function buildHybridAad(ctx: HybridTranscriptContext): string {
  return JSON.stringify([
    'zyro-hybrid-aad-v2.5',
    ctx.conversationId,
    ctx.senderDeviceId,
    ctx.recipientDeviceId,
    ctx.profileId,
    ctx.envelopeVersion,
    ctx.clientMessageId || '',
  ]);
}

export function deriveHybridAes256Key(sharedSecret: Uint8Array, ctx: HybridTranscriptContext): Uint8Array {
  const salt = utf8(`zyro-hkdf384:${ctx.conversationId}:${ctx.senderDeviceId}:${ctx.recipientDeviceId}`);
  const info = utf8(buildHybridAad(ctx));
  return hkdf(sha384, sharedSecret, salt, info, 32);
}

export function encryptHybridEnvelope(
  plaintext: string,
  recipientXWingPublicKey: Uint8Array,
  ctx: HybridTranscriptContext,
): HybridEncryptedEnvelope {
  const { cipherText: kemCt, sharedSecret } = encapsulateXWing(recipientXWingPublicKey);
  const symKey = deriveHybridAes256Key(sharedSecret, ctx);
  const iv = randomBytes(12);
  const aad = buildHybridAad(ctx);
  try {
    const ct = gcm(symKey, iv, utf8(aad)).encrypt(utf8(plaintext));
    return {
      envelopeVersion: ctx.envelopeVersion,
      protocol: PQC_PROTOCOL_ID,
      algorithm: PQC_ALGORITHM_ID,
      kemCiphertextB64: bytesToBase64(kemCt),
      ivB64: bytesToBase64(iv),
      ciphertextB64: bytesToBase64(ct),
      aad,
    };
  } finally {
    symKey.fill(0);
    sharedSecret.fill(0);
  }
}

export function decryptHybridEnvelope(
  envelope: HybridEncryptedEnvelope,
  recipientXWingSecretKey: Uint8Array,
  expectedCtx: HybridTranscriptContext,
): string {
  if (envelope.protocol !== PQC_PROTOCOL_ID || envelope.algorithm !== PQC_ALGORITHM_ID) {
    throw new Error(`Downgrade/protocol mismatch rejected: expected ${PQC_PROTOCOL_ID}, got ${envelope.protocol}`);
  }
  if (envelope.envelopeVersion !== expectedCtx.envelopeVersion) {
    throw new Error(
      `Envelope version mismatch rejected: expected v${expectedCtx.envelopeVersion}, got v${envelope.envelopeVersion}`,
    );
  }
  const expectedAad = buildHybridAad(expectedCtx);
  if (envelope.aad !== expectedAad) {
    throw new Error('Transcript AAD mismatch rejected.');
  }
  const sharedSecret = decapsulateXWing(base64ToBytes(envelope.kemCiphertextB64), recipientXWingSecretKey);
  const symKey = deriveHybridAes256Key(sharedSecret, expectedCtx);
  try {
    const pt = gcm(symKey, base64ToBytes(envelope.ivB64), utf8(expectedAad)).decrypt(
      base64ToBytes(envelope.ciphertextB64),
    );
    return fromUtf8(pt);
  } finally {
    symKey.fill(0);
    sharedSecret.fill(0);
  }
}

// --- 6. Chunked Authenticated Large-File Encryption (Unique Nonce Per Chunk + Finalization Tag) ---

export interface ChunkedFileContext {
  fileId: string;
  conversationId: string;
  senderDeviceId: string;
  encryptionProfile: string;
  contentVersion: number;
}

export interface EncryptedChunkRecord {
  index: number;
  isFinal: boolean;
  nonceB64: string;
  ciphertextB64: string;
}

export interface EncryptedChunkedFile {
  rawDek: Uint8Array; // Caller wraps per recipient via X-Wing and zeroes immediately!
  baseNonceB64: string;
  chunkSizeBytes: number;
  chunkCount: number;
  totalPlaintextBytes: number;
  finalTagSha384: string;
  chunks: EncryptedChunkRecord[];
}

function deriveChunkNonce(baseNonce8: Uint8Array, chunkIndex: number): Uint8Array {
  const nonce = new Uint8Array(12);
  nonce.set(baseNonce8, 0);
  const view = new DataView(nonce.buffer);
  view.setUint32(8, chunkIndex, false); // Strictly monotonic big-endian counter — ZERO nonce reuse
  return nonce;
}

function buildChunkAad(ctx: ChunkedFileContext, index: number, isFinal: boolean): Uint8Array {
  return utf8(
    JSON.stringify([
      'zyro-chunk-aad-v2.5',
      ctx.fileId,
      ctx.conversationId,
      ctx.senderDeviceId,
      ctx.encryptionProfile,
      ctx.contentVersion,
      index,
      isFinal,
    ]),
  );
}

export function encryptChunkedFile(
  plainBytes: Uint8Array,
  ctx: ChunkedFileContext,
  chunkSizeBytes = 1024 * 1024,
): EncryptedChunkedFile {
  if (chunkSizeBytes < 16 || chunkSizeBytes > 16 * 1024 * 1024) {
    throw new Error('chunkSizeBytes must be between 16 bytes and 16 MiB.');
  }
  const rawDek = randomBytes(32);
  const baseNonce8 = randomBytes(8);
  const chunks: EncryptedChunkRecord[] = [];
  const hashChunks: Uint8Array[] = [];

  const totalChunks = Math.max(1, Math.ceil(plainBytes.byteLength / chunkSizeBytes));
  for (let i = 0; i < totalChunks; i++) {
    const start = i * chunkSizeBytes;
    const end = Math.min(plainBytes.byteLength, start + chunkSizeBytes);
    const slice = plainBytes.subarray(start, end);
    const isFinal = i === totalChunks - 1;
    const nonce = deriveChunkNonce(baseNonce8, i);
    const aad = buildChunkAad(ctx, i, isFinal);
    const ct = gcm(rawDek, nonce, aad).encrypt(slice);
    chunks.push({
      index: i,
      isFinal,
      nonceB64: bytesToBase64(nonce),
      ciphertextB64: bytesToBase64(ct),
    });
    hashChunks.push(sha384(ct));
  }

  const finalTagConcat = new Uint8Array(hashChunks.length * 48 + 4);
  hashChunks.forEach((h, idx) => finalTagConcat.set(h, idx * 48));
  new DataView(finalTagConcat.buffer).setUint32(hashChunks.length * 48, totalChunks, false);
  const finalTagSha384 = bytesToHex(sha384(finalTagConcat));

  return {
    rawDek,
    baseNonceB64: bytesToBase64(baseNonce8),
    chunkSizeBytes,
    chunkCount: totalChunks,
    totalPlaintextBytes: plainBytes.byteLength,
    finalTagSha384,
    chunks,
  };
}

export function decryptChunkedFile(
  chunks: EncryptedChunkRecord[],
  rawDek: Uint8Array,
  expectedBaseNonceB64: string,
  expectedFinalTagSha384: string,
  ctx: ChunkedFileContext,
): Uint8Array {
  if (!chunks.length) throw new Error('Encrypted chunk list is empty.');
  const baseNonce8 = base64ToBytes(expectedBaseNonceB64);
  const plainParts: Uint8Array[] = [];
  const hashChunks: Uint8Array[] = [];
  let totalLen = 0;

  for (let i = 0; i < chunks.length; i++) {
    const c = chunks[i];
    const expectedFinal = i === chunks.length - 1;
    if (c.index !== i || c.isFinal !== expectedFinal) {
      throw new Error(`Chunk ordering/finalization violation at position ${i}.`);
    }
    const expectedNonce = deriveChunkNonce(baseNonce8, i);
    const nonce = base64ToBytes(c.nonceB64);
    if (bytesToBase64(nonce) !== bytesToBase64(expectedNonce)) {
      throw new Error(`Chunk nonce mismatch at index ${i}.`);
    }
    const ct = base64ToBytes(c.ciphertextB64);
    const pt = gcm(rawDek, nonce, buildChunkAad(ctx, i, expectedFinal)).decrypt(ct);
    plainParts.push(pt);
    hashChunks.push(sha384(ct));
    totalLen += pt.byteLength;
  }

  const finalTagConcat = new Uint8Array(hashChunks.length * 48 + 4);
  hashChunks.forEach((h, idx) => finalTagConcat.set(h, idx * 48));
  new DataView(finalTagConcat.buffer).setUint32(hashChunks.length * 48, chunks.length, false);
  const actualFinalTag = bytesToHex(sha384(finalTagConcat));
  if (!constantTimeEqualStrings(actualFinalTag, expectedFinalTagSha384.toLowerCase())) {
    throw new Error('Chunked file finalization tag SHA-384 mismatch (truncated or modified file).');
  }

  const out = new Uint8Array(totalLen);
  let off = 0;
  for (const p of plainParts) {
    out.set(p, off);
    off += p.byteLength;
  }
  return out;
}

// --- 7. V2.6 Canonical Sender Authentication & Verified Envelope Signing (ML-DSA-65) ---

export interface CanonicalMessageAuthContext {
  envelopeVersion: number;
  protocol: string;
  algorithm: string;
  conversationId: string;
  senderDeviceId: string;
  recipientContext: string; // e.g. recipient deviceId (DM) or "group:<epoch>"
  clientMessageId: string;
  kemOrMlsContext: string; // kemCiphertextB64 or "mls-epoch:<epoch>"
  ivB64: string;
  ciphertextB64: string;
  policyVersion: number;
}

export function buildCanonicalMessageAuthBytes(ctx: CanonicalMessageAuthContext): Uint8Array {
  return utf8(
    JSON.stringify([
      'zyro-msg-auth-v2.6',
      ctx.envelopeVersion,
      ctx.protocol,
      ctx.algorithm,
      ctx.conversationId,
      ctx.senderDeviceId,
      ctx.recipientContext,
      ctx.clientMessageId,
      ctx.kemOrMlsContext,
      ctx.ivB64,
      ctx.ciphertextB64,
      ctx.policyVersion,
    ]),
  );
}

export function signCanonicalMessageAuth(
  ctx: CanonicalMessageAuthContext,
  senderMlDsa65SecretKey: Uint8Array,
): string {
  const sig = signMlDsa65(buildCanonicalMessageAuthBytes(ctx), senderMlDsa65SecretKey);
  return bytesToBase64(sig);
}

export function verifyCanonicalMessageAuth(
  ctx: CanonicalMessageAuthContext,
  signatureB64: string,
  senderMlDsa65PublicKey: Uint8Array,
): boolean {
  if (!signatureB64) return false;
  try {
    return verifyMlDsa65(
      base64ToBytes(signatureB64),
      buildCanonicalMessageAuthBytes(ctx),
      senderMlDsa65PublicKey,
    );
  } catch {
    return false;
  }
}

// --- 8. V2.6 X-Wing Hybrid Media DEK Wrapping / Unwrapping ---

export interface WrappedMediaDekEnvelope {
  kemCiphertextB64: string;
  wrappedKeyB64: string;
  wrapIvB64: string;
  algorithm: typeof PQC_ALGORITHM_ID;
  aad: string;
}

export function wrapMediaDekWithXWing(params: {
  rawDek: Uint8Array;
  recipientXWingPublicKey: Uint8Array;
  fileId: string;
  conversationId: string;
  senderDeviceId: string;
  recipientDeviceId: string;
}): WrappedMediaDekEnvelope {
  const ctx: HybridTranscriptContext = {
    conversationId: params.conversationId,
    senderDeviceId: params.senderDeviceId,
    recipientDeviceId: params.recipientDeviceId,
    profileId: PQC_ALGORITHM_ID,
    envelopeVersion: 3,
    clientMessageId: params.fileId,
  };
  const { cipherText: kemCt, sharedSecret } = encapsulateXWing(params.recipientXWingPublicKey);
  const kek = deriveHybridAes256Key(sharedSecret, ctx);
  const iv = randomBytes(12);
  const aad = JSON.stringify([
    'zyro-media-dek-wrap-v2.6',
    params.fileId,
    params.conversationId,
    params.senderDeviceId,
    params.recipientDeviceId,
  ]);
  try {
    const wrapped = gcm(kek, iv, utf8(aad)).encrypt(params.rawDek);
    return {
      kemCiphertextB64: bytesToBase64(kemCt),
      wrappedKeyB64: bytesToBase64(wrapped),
      wrapIvB64: bytesToBase64(iv),
      algorithm: PQC_ALGORITHM_ID,
      aad,
    };
  } finally {
    kek.fill(0);
    sharedSecret.fill(0);
  }
}

export function unwrapMediaDekWithXWing(params: {
  envelope: WrappedMediaDekEnvelope | { kemCiphertextB64: string; wrappedKeyB64: string; wrapIvB64: string; algorithm?: string; aad?: string };
  recipientXWingSecretKey: Uint8Array;
  fileId: string;
  conversationId: string;
  senderDeviceId: string;
  recipientDeviceId: string;
}): Uint8Array {
  if (params.envelope.algorithm !== PQC_ALGORITHM_ID) {
    throw new Error(
      `Media DEK envelope algorithm mismatch rejected: expected ${PQC_ALGORITHM_ID}, got ${params.envelope.algorithm || 'missing'}`,
    );
  }
  const expectedAad = JSON.stringify([
    'zyro-media-dek-wrap-v2.6',
    params.fileId,
    params.conversationId,
    params.senderDeviceId,
    params.recipientDeviceId,
  ]);
  if (!params.envelope.aad || !constantTimeEqualStrings(params.envelope.aad, expectedAad)) {
    throw new Error('Media DEK envelope AAD missing or mismatch rejected.');
  }
  const ctx: HybridTranscriptContext = {
    conversationId: params.conversationId,
    senderDeviceId: params.senderDeviceId,
    recipientDeviceId: params.recipientDeviceId,
    profileId: PQC_ALGORITHM_ID,
    envelopeVersion: 3,
    clientMessageId: params.fileId,
  };
  const sharedSecret = decapsulateXWing(base64ToBytes(params.envelope.kemCiphertextB64), params.recipientXWingSecretKey);
  const kek = deriveHybridAes256Key(sharedSecret, ctx);
  try {
    return gcm(kek, base64ToBytes(params.envelope.wrapIvB64), utf8(expectedAad)).decrypt(
      base64ToBytes(params.envelope.wrappedKeyB64),
    );
  } finally {
    kek.fill(0);
    sharedSecret.fill(0);
  }
}

// --- 9. Key Transparency Signed Checkpoint Canonical Payload ---

export function buildKtCheckpointPayload(params: {
  sequenceNo: number;
  headEntryHash: string;
  treeSize: number;
  createdAtIso: string;
}): Uint8Array {
  return utf8(
    JSON.stringify([
      'zyro-kt-checkpoint-v2.6',
      params.sequenceNo,
      params.headEntryHash,
      params.treeSize,
      params.createdAtIso,
    ]),
  );
}

// --- 10. V2.7 Compact Binary Streaming Chunk Framing (`ZYROBIN1`) ---
// Binary layout:
//   8B magic "ZYROBIN1" | 4B uint32 manifestLen | manifestJsonBytes |
//   N * [4B uint32 index | 1B isFinal | 12B nonce | 4B uint32 ctLen | ctBytes]

export const ZYRO_BINARY_CHUNK_MAGIC = 'ZYROBIN1';

export interface BinaryChunkedManifestMeta {
  version: number;
  fileName: string;
  mimeType: string;
  chunkSizeBytes: number;
  totalPlaintextBytes: number;
}

export interface BinaryChunkedManifest extends BinaryChunkedManifestMeta {
  chunkCount: number;
  baseNonceB64: string;
  finalTagSha384: string;
}

export function computeBinaryManifestMetaHashSha384(meta: BinaryChunkedManifestMeta): Uint8Array {
  return sha384(
    utf8(
      JSON.stringify([
        'zyro-bin-manifest-meta-v1',
        meta.version,
        meta.fileName,
        meta.mimeType,
        meta.chunkSizeBytes,
        meta.totalPlaintextBytes,
      ]),
    ),
  );
}

export function encryptBinaryChunkFrame(params: {
  rawDek: Uint8Array;
  baseNonce8: Uint8Array;
  ctx: ChunkedFileContext;
  index: number;
  isFinal: boolean;
  plainSlice: Uint8Array;
}): { frameBytes: Uint8Array; ctHashSha384: Uint8Array } {
  const nonce = deriveChunkNonce(params.baseNonce8, params.index);
  const aad = buildChunkAad(params.ctx, params.index, params.isFinal);
  const ct = gcm(params.rawDek, nonce, aad).encrypt(params.plainSlice);
  const frame = new Uint8Array(4 + 1 + 12 + 4 + ct.byteLength);
  const view = new DataView(frame.buffer);
  view.setUint32(0, params.index, false);
  frame[4] = params.isFinal ? 1 : 0;
  frame.set(nonce, 5);
  view.setUint32(17, ct.byteLength, false);
  frame.set(ct, 21);
  return { frameBytes: frame, ctHashSha384: sha384(ct) };
}

export function computeFinalTagSha384Hex(
  hashChunks: Uint8Array[],
  totalChunks: number,
  manifestMeta?: BinaryChunkedManifestMeta,
): string {
  const metaHash = manifestMeta ? computeBinaryManifestMetaHashSha384(manifestMeta) : null;
  const finalTagConcat = new Uint8Array(hashChunks.length * 48 + 4 + (metaHash ? 48 : 0));
  hashChunks.forEach((h, idx) => finalTagConcat.set(h, idx * 48));
  new DataView(finalTagConcat.buffer).setUint32(hashChunks.length * 48, totalChunks, false);
  if (metaHash) {
    finalTagConcat.set(metaHash, hashChunks.length * 48 + 4);
  }
  return bytesToHex(sha384(finalTagConcat));
}

export function buildBinaryChunkedHeader(manifest: BinaryChunkedManifest): Uint8Array {
  const manifestBytes = utf8(JSON.stringify(manifest));
  const hdr = new Uint8Array(8 + 4 + manifestBytes.byteLength);
  hdr.set(utf8(ZYRO_BINARY_CHUNK_MAGIC), 0);
  new DataView(hdr.buffer).setUint32(8, manifestBytes.byteLength, false);
  hdr.set(manifestBytes, 12);
  return hdr;
}

export function decryptBinaryChunkedFile(
  binaryPayload: Uint8Array,
  rawDek: Uint8Array,
  ctx: ChunkedFileContext,
): { manifest: BinaryChunkedManifest; plaintext: Uint8Array } {
  if (binaryPayload.byteLength < 12 || fromUtf8(binaryPayload.subarray(0, 8)) !== ZYRO_BINARY_CHUNK_MAGIC) {
    throw new Error('Invalid binary chunked file magic header.');
  }
  const view = new DataView(binaryPayload.buffer, binaryPayload.byteOffset, binaryPayload.byteLength);
  const manifestLen = view.getUint32(8, false);
  if (manifestLen === 0 || 12 + manifestLen > binaryPayload.byteLength) {
    throw new Error('Corrupt binary chunked manifest length.');
  }
  const manifest = JSON.parse(fromUtf8(binaryPayload.subarray(12, 12 + manifestLen))) as BinaryChunkedManifest;
  if (
    !Number.isInteger(manifest.chunkCount) ||
    manifest.chunkCount < 1 ||
    !Number.isInteger(manifest.totalPlaintextBytes) ||
    manifest.totalPlaintextBytes < 0
  ) {
    throw new Error('Corrupt binary chunked manifest counts.');
  }
  const baseNonce8 = base64ToBytes(manifest.baseNonceB64);
  const plainParts: Uint8Array[] = [];
  const hashChunks: Uint8Array[] = [];
  let offset = 12 + manifestLen;
  let totalPlainLen = 0;

  for (let i = 0; i < manifest.chunkCount; i++) {
    if (offset + 21 > binaryPayload.byteLength) {
      throw new Error(`Truncated binary chunk frame header at chunk ${i}.`);
    }
    const idx = view.getUint32(offset, false);
    const isFinal = binaryPayload[offset + 4] === 1;
    const expectedFinal = i === manifest.chunkCount - 1;
    if (idx !== i || isFinal !== expectedFinal) {
      throw new Error(`Binary chunk ordering/finalization violation at index ${i}.`);
    }
    const nonce = binaryPayload.subarray(offset + 5, offset + 17);
    const expectedNonce = deriveChunkNonce(baseNonce8, i);
    if (!constantTimeEqualBytes(nonce, expectedNonce)) {
      throw new Error(`Binary chunk nonce mismatch at index ${i}.`);
    }
    const ctLen = view.getUint32(offset + 17, false);
    offset += 21;
    if (offset + ctLen > binaryPayload.byteLength) {
      throw new Error(`Truncated binary chunk ciphertext at index ${i}.`);
    }
    const ct = binaryPayload.subarray(offset, offset + ctLen);
    offset += ctLen;

    const pt = gcm(rawDek, nonce, buildChunkAad({ ...ctx, contentVersion: manifest.version || ctx.contentVersion }, i, expectedFinal)).decrypt(ct);
    plainParts.push(pt);
    hashChunks.push(sha384(ct));
    totalPlainLen += pt.byteLength;
  }

  if (offset !== binaryPayload.byteLength) {
    throw new Error('Trailing unexpected bytes after final binary chunk.');
  }
  if (totalPlainLen !== manifest.totalPlaintextBytes) {
    throw new Error(
      `Binary chunked plaintext length mismatch: manifest declares ${manifest.totalPlaintextBytes}, decrypted ${totalPlainLen}.`,
    );
  }
  const actualFinalTag = computeFinalTagSha384Hex(hashChunks, manifest.chunkCount, {
    version: manifest.version,
    fileName: manifest.fileName,
    mimeType: manifest.mimeType,
    chunkSizeBytes: manifest.chunkSizeBytes,
    totalPlaintextBytes: manifest.totalPlaintextBytes,
  });
  if (!constantTimeEqualStrings(actualFinalTag, manifest.finalTagSha384.toLowerCase())) {
    throw new Error('Binary chunked file finalization tag SHA-384 mismatch.');
  }

  const out = new Uint8Array(totalPlainLen);
  let pos = 0;
  for (const part of plainParts) {
    out.set(part, pos);
    pos += part.byteLength;
  }
  return { manifest, plaintext: out };
}


