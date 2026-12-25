import * as crypto from 'crypto';
import { getMfaEncryptionKeyBytes } from './config';

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function base32Encode(buf: Buffer): string {
  let bits = 0;
  let value = 0;
  let output = '';
  for (let i = 0; i < buf.length; i++) {
    value = (value << 8) | buf[i];
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return output;
}

export function base32Decode(input: string): Buffer {
  const cleaned = input.toUpperCase().replace(/=+$/, '').replace(/\s+/g, '');
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (let i = 0; i < cleaned.length; i++) {
    const idx = BASE32_ALPHABET.indexOf(cleaned[i]);
    if (idx === -1) {
      throw new Error('Invalid base32 character in TOTP secret.');
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

export function generateTotpSecret(): string {
  return base32Encode(crypto.randomBytes(20)); // 160-bit RFC 6238 secret
}

/**
 * Generates an RFC 6238 6-digit TOTP code (HMAC-SHA1, 30s period).
 */
export function generateTotp(secretBase32: string, timestampMs = Date.now(), periodSec = 30, digits = 6): string {
  const counter = Math.floor(timestampMs / 1000 / periodSec);
  const counterBuf = Buffer.alloc(8);
  counterBuf.writeBigUInt64BE(BigInt(counter));

  const key = base32Decode(secretBase32);
  const hmac = crypto.createHmac('sha1', key).update(counterBuf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const codeInt =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);

  return String(codeInt % 10 ** digits).padStart(digits, '0');
}

/**
 * Verifies a 6-digit TOTP code using constant-time comparison across ±windowSteps.
 * Returns the matched time-step integer for replay protection, or null if invalid.
 */
export function verifyTotp(
  secretBase32: string,
  code: string,
  timestampMs = Date.now(),
  windowSteps = 1,
  periodSec = 30,
): number | null {
  const normalized = (code || '').trim().replace(/\s+/g, '');
  if (!/^\d{6}$/.test(normalized)) return null;

  const currentStep = Math.floor(timestampMs / 1000 / periodSec);
  for (let delta = -windowSteps; delta <= windowSteps; delta++) {
    const step = currentStep + delta;
    const expected = generateTotp(secretBase32, step * periodSec * 1000, periodSec, 6);
    if (
      expected.length === normalized.length &&
      crypto.timingSafeEqual(Buffer.from(expected, 'utf8'), Buffer.from(normalized, 'utf8'))
    ) {
      return step;
    }
  }
  return null;
}

export function buildOtpAuthUri(secretBase32: string, accountLabel: string, issuer = 'ZYRO Connect Admin'): string {
  const encIssuer = encodeURIComponent(issuer);
  const encLabel = encodeURIComponent(accountLabel);
  return `otpauth://totp/${encIssuer}:${encLabel}?secret=${secretBase32}&issuer=${encIssuer}&algorithm=SHA1&digits=6&period=30`;
}

export function generateBackupCodes(count = 8): string[] {
  const codes: string[] = [];
  for (let i = 0; i < count; i++) {
    const raw = crypto.randomBytes(5).toString('hex').toUpperCase();
    codes.push(`${raw.slice(0, 5)}-${raw.slice(5, 10)}`);
  }
  return codes;
}

export function encryptMfaSecret(secretBase32: string): string {
  const key = getMfaEncryptionKeyBytes();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ciphertext = Buffer.concat([cipher.update(secretBase32, 'utf8'), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return `${iv.toString('base64')}.${authTag.toString('base64')}.${ciphertext.toString('base64')}`;
}

export function decryptMfaSecret(encoded: string): string {
  const parts = encoded.split('.');
  if (parts.length !== 3) {
    throw new Error('Malformed encrypted MFA secret.');
  }
  const [ivB64, tagB64, ctB64] = parts;
  const key = getMfaEncryptionKeyBytes();
  const iv = Buffer.from(ivB64, 'base64');
  const authTag = Buffer.from(tagB64, 'base64');
  const ciphertext = Buffer.from(ctB64, 'base64');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(authTag);
  const plain = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  return plain.toString('utf8');
}
