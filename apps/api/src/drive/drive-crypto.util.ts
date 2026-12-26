import * as crypto from 'crypto';

/**
 * V2.4 Drive & OAuth Secret Handling Utilities.
 * - Uses AES-256-GCM to encrypt OAuth refresh tokens, PKCE verifiers, and resumable URIs at rest.
 * - Provides PKCE S256 generation, constant-time hashing, and strict log redaction.
 * - NEVER logs access tokens, refresh tokens, or authorization codes.
 */

let warnedDeprecatedDriveSecret = false;

function deriveOAuthEncryptionKey(): Buffer {
  let rawKey = process.env.OAUTH_TOKEN_ENCRYPTION_KEY?.trim() || '';
  if (!rawKey) {
    const deprecated = process.env.ZYRO_DRIVE_TOKEN_SECRET?.trim() || '';
    if (deprecated) {
      if (!warnedDeprecatedDriveSecret) {
        warnedDeprecatedDriveSecret = true;
        console.warn('DEPRECATION: ZYRO_DRIVE_TOKEN_SECRET is deprecated; set OAUTH_TOKEN_ENCRYPTION_KEY instead.');
      }
      rawKey = deprecated;
    }
  }
  if (rawKey.length >= 32) {
    if (/^[0-9a-fA-F]{64}$/.test(rawKey)) return Buffer.from(rawKey, 'hex');
    return crypto.createHash('sha256').update(rawKey).digest();
  }
  throw new Error(
    process.env.NODE_ENV === 'production'
      ? 'FATAL: OAUTH_TOKEN_ENCRYPTION_KEY (>= 32 chars) is required in production (fallback to MFA_ENCRYPTION_KEY is disabled).'
      : 'OAUTH_TOKEN_ENCRYPTION_KEY (>= 32 chars) must be configured to encrypt OAuth tokens (fallback to MFA_ENCRYPTION_KEY is disabled).',
  );
}

export function encryptSecretAtRest(plaintext: string): string {
  const key = deriveOAuthEncryptionKey();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ct = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  key.fill(0);
  return `${iv.toString('base64')}.${tag.toString('base64')}.${ct.toString('base64')}`;
}

export function decryptSecretAtRest(encoded: string): string {
  const parts = encoded.split('.');
  if (parts.length !== 3) throw new Error('Corrupted encrypted secret envelope.');
  const [ivB64, tagB64, ctB64] = parts;
  const key = deriveOAuthEncryptionKey();
  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(ivB64, 'base64'));
    decipher.setAuthTag(Buffer.from(tagB64, 'base64'));
    const plain = Buffer.concat([decipher.update(Buffer.from(ctB64, 'base64')), decipher.final()]);
    return plain.toString('utf8');
  } finally {
    key.fill(0);
  }
}

export function sha256Hex(value: string): string {
  return crypto.createHash('sha256').update(value, 'utf8').digest('hex');
}

export function generatePkcePair(): { verifier: string; challenge: string } {
  const verifier = crypto.randomBytes(32).toString('base64url');
  const challenge = crypto.createHash('sha256').update(verifier, 'ascii').digest('base64url');
  return { verifier, challenge };
}

export function generateRandomToken(bytes = 32): string {
  return crypto.randomBytes(bytes).toString('base64url');
}

/**
 * Redacts OAuth tokens, authorization codes, and bearer headers from log/error strings.
 */
export function redactOAuthSecrets(input: string): string {
  return String(input || '')
    .replace(/ya29\.[A-Za-z0-9\-_]+/g, '[REDACTED_GOOGLE_ACCESS_TOKEN]')
    .replace(/1\/\/[A-Za-z0-9\-_]+/g, '[REDACTED_GOOGLE_REFRESH_TOKEN]')
    .replace(/(access_token|refresh_token|id_token|code|client_secret)["']?\s*[:=]\s*["']?[^"'\s&,}]+/gi, '$1=[REDACTED]')
    .replace(/Bearer\s+[A-Za-z0-9\-_.~+/=]+/gi, 'Bearer [REDACTED]');
}
