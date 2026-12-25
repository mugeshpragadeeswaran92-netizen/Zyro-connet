/**
 * ZYRO Connect V2.4 — Client-Side Encrypted Chat Backup Helper (Web Crypto API)
 *
 * Security invariants:
 * - Derives a 256-bit AES-GCM backup encryption key purely on the client via PBKDF2-SHA-256 (310,000 iterations).
 * - The server NEVER receives the user's passphrase or backup decryption key.
 * - Includes canonical AAD binding backupVersion, schemaVersion, and userId.
 * - Computes SHA-256 digest of plaintext payload + ciphertext for corruption detection & duplicate prevention.
 */

export interface BackupPayload {
  schemaVersion: 'v2.4';
  userId: string;
  exportedAt: string;
  conversations: any[];
  messages: any[];
  mediaRefs: any[];
}

export interface EncryptedBackupBlob {
  ciphertext: Uint8Array;
  ivBase64: string;
  saltBase64: string;
  iterations: number;
  aad: string;
  contentSha256: string;
  ciphertextSha256: string;
  algorithm: 'BACKUP-PBKDF2-SHA256+AES-256-GCM';
}

const DEFAULT_PBKDF2_ITERATIONS = 310_000;

function toBase64(bytes: Uint8Array): string {
  let s = '';
  for (let i = 0; i < bytes.byteLength; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s);
}

function fromBase64(b64: string): Uint8Array {
  const s = atob(b64);
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}

async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const d = await crypto.subtle.digest('SHA-256', bytes as BufferSource);
  return Array.from(new Uint8Array(d))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

async function deriveBackupKey(passphrase: string, salt: Uint8Array, iterations: number): Promise<CryptoKey> {
  if (!passphrase || passphrase.length < 12) {
    throw new Error('Backup passphrase must be at least 12 characters.');
  }
  const baseKey = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(passphrase),
    'PBKDF2',
    false,
    ['deriveKey'],
  );
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt: salt as BufferSource, iterations, hash: 'SHA-256' },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

export async function encryptChatBackup(
  payload: BackupPayload,
  passphrase: string,
  backupVersion = 1,
): Promise<EncryptedBackupBlob> {
  const enc = new TextEncoder();
  const plainBytes = enc.encode(JSON.stringify(payload));
  const contentSha256 = await sha256Hex(plainBytes);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const aad = JSON.stringify(['zyro-backup-aad-v1', payload.userId, payload.schemaVersion, backupVersion]);

  const key = await deriveBackupKey(passphrase, salt, DEFAULT_PBKDF2_ITERATIONS);
  const cipherBuf = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: enc.encode(aad) },
    key,
    plainBytes,
  );
  const ciphertext = new Uint8Array(cipherBuf);
  const ciphertextSha256 = await sha256Hex(ciphertext);

  return {
    ciphertext,
    ivBase64: toBase64(iv),
    saltBase64: toBase64(salt),
    iterations: DEFAULT_PBKDF2_ITERATIONS,
    aad,
    contentSha256,
    ciphertextSha256,
    algorithm: 'BACKUP-PBKDF2-SHA256+AES-256-GCM',
  };
}

export async function decryptChatBackup(
  blob: Omit<EncryptedBackupBlob, 'algorithm'>,
  passphrase: string,
): Promise<BackupPayload> {
  const actualCtHash = await sha256Hex(blob.ciphertext);
  if (actualCtHash !== blob.ciphertextSha256.toLowerCase()) {
    throw new Error('Backup ciphertext SHA-256 mismatch (corrupted or tampered file).');
  }
  const key = await deriveBackupKey(passphrase, fromBase64(blob.saltBase64), blob.iterations);
  const plainBuf = await crypto.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv: fromBase64(blob.ivBase64) as BufferSource,
      additionalData: new TextEncoder().encode(blob.aad),
    },
    key,
    blob.ciphertext as BufferSource,
  );
  const plainBytes = new Uint8Array(plainBuf);
  const actualContentHash = await sha256Hex(plainBytes);
  if (actualContentHash !== blob.contentSha256.toLowerCase()) {
    throw new Error('Backup content SHA-256 mismatch after decryption.');
  }
  return JSON.parse(new TextDecoder().decode(plainBytes)) as BackupPayload;
}
