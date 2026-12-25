import * as crypto from 'crypto';

/**
 * V2.4 Drive & OAuth Secret Handling Utilities.
 * - Uses AES-256-GCM to encrypt OAuth refresh tokens, PKCE verifiers, and resumable URIs at rest.
 * - Provides PKCE S256 generation, constant-time hashing, and strict log redaction.
 * - NEVER logs access tokens, refresh tokens, or authorization codes.
 */

function deriveOAuthEncryptionKey(): Buffer {
  const dedicated = process.env.OAUTH_TOKEN_ENCRYPTION_KEY?.trim();
  if (dedicated) {
    if (/^[0-9a-fA-F]{64}$/.test(dedicated)) return Buffer.from(dedicated, 'hex');
    return crypto.createHash('sha256').update(dedicated).digest();
  }
  const mfaKey = process.env.MFA_ENCRYPTION_KEY?.trim();
  if (mfaKey) {
    // Domain-separated HKDF-SHA-256 subkey when sharing deployment secret
    return Buffer.from(
      crypto.hkdfSync('sha256', Buffer.from(mfaKey, 'utf8'), Buffer.from('zyro-v24-oauth-salt'), Buffer.from('oauth-token-aes256gcm'), 32),
    );
  }
  if (process.env.NODE_ENV === 'production') {
    throw new Error('FATAL: OAUTH_TOKEN_ENCRYPTION_KEY (or MFA_ENCRYPTION_KEY) is required in production.');
  }
  throw new Error('OAUTH_TOKEN_ENCRYPTION_KEY or MFA_ENCRYPTION_KEY must be configured to encrypt OAuth tokens.');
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
