import * as crypto from 'crypto';
import { Logger } from '@nestjs/common';

const logger = new Logger('SecurityConfig');

// Ephemeral CSPRNG secrets for non-production local development ONLY when env vars are unset.
// No static/hardcoded fallback JWT secrets exist anywhere in the codebase.
let ephemeralAccessSecret: string | null = null;
let ephemeralRefreshSecret: string | null = null;
let ephemeralMfaKey: string | null = null;

const PLACEHOLDER_PATTERNS = [
  'change_me',
  'changeme',
  'dev_access_secret',
  'dev_refresh_secret',
  'zyro_connect_change_me',
  'placeholder',
  'example',
  'default_secret',
  'secret123',
  'zyroadmin!dev',
];

export const DIRECT_E2EE_PROTOCOL = 'e2ee-ecdh-p256-aes256gcm-v1';
export const GROUP_E2EE_PROTOCOL = 'e2ee-sender-key-v1';
export const FORBIDDEN_LEGACY_PROTOCOLS = ['zyro-group-envelope-v1', 'plaintext', 'none'];

export function isProduction(env: NodeJS.ProcessEnv = process.env): boolean {
  return env.NODE_ENV === 'production';
}

function isWeakOrPlaceholder(value: string): boolean {
  const lower = value.toLowerCase();
  return PLACEHOLDER_PATTERNS.some((p) => lower.includes(p));
}

export function getCorsOrigins(env: NodeJS.ProcessEnv = process.env): string[] {
  const raw = env.CORS_ORIGINS;
  if (!raw || !raw.trim()) {
    if (isProduction(env)) {
      return [];
    }
    return ['http://localhost:3000', 'http://localhost:3001'];
  }
  return raw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

export function isOriginAllowed(origin: string | undefined, env: NodeJS.ProcessEnv = process.env): boolean {
  const allowlist = getCorsOrigins(env);
  if (!origin) {
    // Allow same-origin / non-browser clients (CLI, mobile native apps, server-to-server)
    // when CORS Origin header is absent. Browser cross-origin requests always include Origin.
    return true;
  }
  return allowlist.includes(origin);
}

export function validateSecurityConfig(env: NodeJS.ProcessEnv = process.env): {
  valid: boolean;
  errors: string[];
} {
  const errors: string[] = [];
  const prod = isProduction(env);

  if (prod) {
    const accessSecret = env.JWT_ACCESS_SECRET || '';
    if (!accessSecret) {
      errors.push('JWT_ACCESS_SECRET is required in production.');
    } else if (accessSecret.length < 32) {
      errors.push('JWT_ACCESS_SECRET must be at least 32 characters in production.');
    } else if (isWeakOrPlaceholder(accessSecret)) {
      errors.push('JWT_ACCESS_SECRET must not use a placeholder or development value.');
    }

    const refreshSecret = env.JWT_REFRESH_SECRET || '';
    if (!refreshSecret) {
      errors.push('JWT_REFRESH_SECRET is required in production.');
    } else if (refreshSecret.length < 32) {
      errors.push('JWT_REFRESH_SECRET must be at least 32 characters in production.');
    } else if (isWeakOrPlaceholder(refreshSecret)) {
      errors.push('JWT_REFRESH_SECRET must not use a placeholder or development value.');
    }

    if (accessSecret && refreshSecret && accessSecret === refreshSecret) {
      errors.push('JWT_ACCESS_SECRET and JWT_REFRESH_SECRET must be distinct in production.');
    }

    const mfaKey = env.MFA_ENCRYPTION_KEY || '';
    if (!mfaKey) {
      errors.push('MFA_ENCRYPTION_KEY is required in production.');
    } else if (mfaKey.length < 32) {
      errors.push('MFA_ENCRYPTION_KEY must be at least 32 characters (e.g. 64 hex chars) in production.');
    } else if (isWeakOrPlaceholder(mfaKey)) {
      errors.push('MFA_ENCRYPTION_KEY must not use a placeholder or development value.');
    }

    const ktSeed = env.ZYRO_KT_CHECKPOINT_SEED || '';
    if (!ktSeed) {
      errors.push('ZYRO_KT_CHECKPOINT_SEED is required in production.');
    } else if (ktSeed.length < 32) {
      errors.push('ZYRO_KT_CHECKPOINT_SEED must be at least 32 characters in production.');
    } else if (isWeakOrPlaceholder(ktSeed)) {
      errors.push('ZYRO_KT_CHECKPOINT_SEED must not use a placeholder or development value.');
    }

    if (env.GOOGLE_CLIENT_ID?.trim()) {
      const oauthEncKey = (env.OAUTH_TOKEN_ENCRYPTION_KEY || env.ZYRO_DRIVE_TOKEN_SECRET || '').trim();
      if (!oauthEncKey) {
        errors.push('OAUTH_TOKEN_ENCRYPTION_KEY is required in production when GOOGLE_CLIENT_ID is enabled.');
      } else if (oauthEncKey.length < 32) {
        errors.push('OAUTH_TOKEN_ENCRYPTION_KEY must be at least 32 characters in production.');
      } else if (isWeakOrPlaceholder(oauthEncKey)) {
        errors.push('OAUTH_TOKEN_ENCRYPTION_KEY must not use a placeholder or development value.');
      }
    }

    const origins = getCorsOrigins(env);
    if (origins.length === 0) {
      errors.push('CORS_ORIGINS must specify an explicit origin allowlist in production.');
    }
    if (origins.some((o) => o === '*' || o.includes('*'))) {
      errors.push('CORS_ORIGINS must not contain wildcard origins in production.');
    }

    if (!env.DATABASE_URL) {
      errors.push('DATABASE_URL is required in production.');
    }

    if (!env.REDIS_URL) {
      errors.push('REDIS_URL is required in production.');
    }

    if (env.DEV_ALLOW_TEST_OTP === 'true') {
      errors.push('DEV_ALLOW_TEST_OTP must not be true in production.');
    }
  }

  return { valid: errors.length === 0, errors };
}

let ephemeralKtCheckpointSeed: string | null = null;

export function getKtCheckpointSeed(env: NodeJS.ProcessEnv = process.env): string {
  const val = env.ZYRO_KT_CHECKPOINT_SEED || '';
  if (val.length >= 32 && !isWeakOrPlaceholder(val)) {
    return val;
  }
  if (isProduction(env)) {
    throw new Error('ZYRO_KT_CHECKPOINT_SEED is mandatory in production (>=32 chars, distinct from JWT secrets).');
  }
  if (!ephemeralKtCheckpointSeed) {
    ephemeralKtCheckpointSeed = crypto.randomBytes(32).toString('hex');
    logger.warn(
      'ZYRO_KT_CHECKPOINT_SEED is unset; generated an ephemeral CSPRNG KT checkpoint seed for this non-production process.',
    );
  }
  return ephemeralKtCheckpointSeed;
}

export function assertSecurityConfig(env: NodeJS.ProcessEnv = process.env): void {
  const result = validateSecurityConfig(env);
  if (!result.valid) {
    throw new Error(
      `Security configuration validation failed:\n${result.errors.map((e) => `  - ${e}`).join('\n')}`,
    );
  }
}

export function getJwtAccessSecret(env: NodeJS.ProcessEnv = process.env): string {
  const val = env.JWT_ACCESS_SECRET;
  if (val && val.length >= 16) return val;
  if (isProduction(env)) {
    throw new Error('JWT_ACCESS_SECRET is mandatory in production and missing or too short.');
  }
  if (!ephemeralAccessSecret) {
    ephemeralAccessSecret = crypto.randomBytes(48).toString('hex');
    logger.warn(
      'JWT_ACCESS_SECRET is unset; generated an ephemeral CSPRNG secret for this non-production process. Tokens will invalidate on restart.',
    );
  }
  return ephemeralAccessSecret;
}

export function getJwtRefreshSecret(env: NodeJS.ProcessEnv = process.env): string {
  const val = env.JWT_REFRESH_SECRET;
  if (val && val.length >= 16) return val;
  if (isProduction(env)) {
    throw new Error('JWT_REFRESH_SECRET is mandatory in production and missing or too short.');
  }
  if (!ephemeralRefreshSecret) {
    ephemeralRefreshSecret = crypto.randomBytes(48).toString('hex');
    logger.warn(
      'JWT_REFRESH_SECRET is unset; generated an ephemeral CSPRNG secret for this non-production process.',
    );
  }
  return ephemeralRefreshSecret;
}

export function getMfaEncryptionKeyBytes(env: NodeJS.ProcessEnv = process.env): Buffer {
  const val = env.MFA_ENCRYPTION_KEY;
  if (val && val.length >= 32) {
    return crypto.createHash('sha256').update(val).digest();
  }
  if (isProduction(env)) {
    throw new Error('MFA_ENCRYPTION_KEY is mandatory in production and missing or too short.');
  }
  if (!ephemeralMfaKey) {
    ephemeralMfaKey = crypto.randomBytes(32).toString('hex');
    logger.warn(
      'MFA_ENCRYPTION_KEY is unset; generated an ephemeral CSPRNG key for this non-production process.',
    );
  }
  return crypto.createHash('sha256').update(ephemeralMfaKey).digest();
}

export function isStrongAdminPassword(password: string): boolean {
  if (!password || password.length < 14) return false;
  if (isWeakOrPlaceholder(password)) return false;
  const hasUpper = /[A-Z]/.test(password);
  const hasLower = /[a-z]/.test(password);
  const hasDigit = /\d/.test(password);
  const hasSpecial = /[^A-Za-z0-9]/.test(password);
  return hasUpper && hasLower && hasDigit && hasSpecial;
}
