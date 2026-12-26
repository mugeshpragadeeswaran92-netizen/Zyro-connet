import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import * as crypto from 'crypto';
import {
  FORBIDDEN_LEGACY_PROTOCOLS,
  getCorsOrigins,
  isOriginAllowed,
  isStrongAdminPassword,
  validateSecurityConfig,
} from './config';
import {
  buildOtpAuthUri,
  decryptMfaSecret,
  encryptMfaSecret,
  generateBackupCodes,
  generateTotp,
  generateTotpSecret,
  verifyTotp,
} from './totp';

describe('Phase 1 Security Config Validation', () => {
  it('rejects production startup when required secrets and CORS are missing', () => {
    const res = validateSecurityConfig({ NODE_ENV: 'production' });
    assert.equal(res.valid, false);
    assert.ok(res.errors.some((e) => e.includes('JWT_ACCESS_SECRET')));
    assert.ok(res.errors.some((e) => e.includes('JWT_REFRESH_SECRET')));
    assert.ok(res.errors.some((e) => e.includes('MFA_ENCRYPTION_KEY')));
    assert.ok(res.errors.some((e) => e.includes('CORS_ORIGINS')));
    assert.ok(res.errors.some((e) => e.includes('DATABASE_URL')));
    assert.ok(res.errors.some((e) => e.includes('REDIS_URL')));
  });

  it('rejects placeholder secrets, identical JWT secrets, wildcard CORS, and DEV_ALLOW_TEST_OTP in production', () => {
    const res = validateSecurityConfig({
      NODE_ENV: 'production',
      JWT_ACCESS_SECRET: 'dev_access_secret_zyro_connect_change_me',
      JWT_REFRESH_SECRET: 'dev_access_secret_zyro_connect_change_me',
      MFA_ENCRYPTION_KEY: 'change_me_to_something_long_enough_123456789',
      CORS_ORIGINS: '*',
      DATABASE_URL: 'postgresql://user:pass@localhost:5432/db',
      REDIS_URL: 'redis://localhost:6379',
      DEV_ALLOW_TEST_OTP: 'true',
    });
    assert.equal(res.valid, false);
    assert.ok(res.errors.some((e) => e.includes('placeholder')));
    assert.ok(res.errors.some((e) => e.includes('distinct')));
    assert.ok(res.errors.some((e) => e.includes('wildcard')));
    assert.ok(res.errors.some((e) => e.includes('DEV_ALLOW_TEST_OTP')));
    assert.ok(res.errors.some((e) => e.includes('ZYRO_KT_CHECKPOINT_SEED')));
  });

  it('accepts strong production configuration', () => {
    const res = validateSecurityConfig({
      NODE_ENV: 'production',
      JWT_ACCESS_SECRET: crypto.randomBytes(32).toString('hex'),
      JWT_REFRESH_SECRET: crypto.randomBytes(32).toString('hex'),
      MFA_ENCRYPTION_KEY: crypto.randomBytes(32).toString('hex'),
      ZYRO_KT_CHECKPOINT_SEED: crypto.randomBytes(32).toString('hex'),
      CORS_ORIGINS: 'https://app.zyroconnect.in,https://admin.zyroconnect.in',
      DATABASE_URL: 'postgresql://zyro:strongpass@db.internal:5432/zyro',
      REDIS_URL: 'redis://redis.internal:6379',
      DEV_ALLOW_TEST_OTP: 'false',
    });
    assert.equal(res.valid, true, JSON.stringify(res.errors));
  });

  it('T-05: rejects missing or weak OAUTH_TOKEN_ENCRYPTION_KEY in production when GOOGLE_CLIENT_ID is set', () => {
    const baseEnv = {
      NODE_ENV: 'production',
      JWT_ACCESS_SECRET: crypto.randomBytes(32).toString('hex'),
      JWT_REFRESH_SECRET: crypto.randomBytes(32).toString('hex'),
      MFA_ENCRYPTION_KEY: crypto.randomBytes(32).toString('hex'),
      ZYRO_KT_CHECKPOINT_SEED: crypto.randomBytes(32).toString('hex'),
      CORS_ORIGINS: 'https://app.zyroconnect.in',
      DATABASE_URL: 'postgresql://zyro:strongpass@db.internal:5432/zyro',
      REDIS_URL: 'redis://redis.internal:6379',
      DEV_ALLOW_TEST_OTP: 'false',
      GOOGLE_CLIENT_ID: '123456-prod.apps.googleusercontent.com',
    };
    const missing = validateSecurityConfig(baseEnv);
    assert.equal(missing.valid, false);
    assert.ok(missing.errors.some((e) => e.includes('OAUTH_TOKEN_ENCRYPTION_KEY')));

    const short = validateSecurityConfig({ ...baseEnv, OAUTH_TOKEN_ENCRYPTION_KEY: 'too-short' });
    assert.equal(short.valid, false);
    assert.ok(short.errors.some((e) => e.includes('at least 32 characters')));

    const ok = validateSecurityConfig({
      ...baseEnv,
      OAUTH_TOKEN_ENCRYPTION_KEY: crypto.randomBytes(32).toString('hex'),
    });
    assert.equal(ok.valid, true, JSON.stringify(ok.errors));
  });

  it('enforces explicit CORS allowlist', () => {
    const env = { NODE_ENV: 'production', CORS_ORIGINS: 'https://app.zyro.test, https://admin.zyro.test' };
    assert.deepEqual(getCorsOrigins(env), ['https://app.zyro.test', 'https://admin.zyro.test']);
    assert.equal(isOriginAllowed('https://app.zyro.test', env), true);
    assert.equal(isOriginAllowed('https://evil.attacker.test', env), false);
    assert.equal(isOriginAllowed(undefined, env), true);
  });

  it('rejects weak/default admin passwords', () => {
    assert.equal(isStrongAdminPassword('ZyroAdmin!Dev2026ChangeMe'), false);
    assert.equal(isStrongAdminPassword('short1!A'), false);
    assert.equal(isStrongAdminPassword('OnlyLowerCaseLetters123!'), true);
    assert.equal(isStrongAdminPassword('Zyro#9fK2mP7qR4tV8'), true);
  });

  it('blocks legacy deterministic group encryption protocol identifier', () => {
    assert.ok(FORBIDDEN_LEGACY_PROTOCOLS.includes('zyro-group-envelope-v1'));
  });
});

describe('Phase 1 Admin MFA (RFC 6238 TOTP & Secret Encryption)', () => {
  it('generates and verifies TOTP codes with skew window and rejects wrong codes', () => {
    const secret = generateTotpSecret();
    assert.ok(secret.length >= 26);
    const now = 1735135200000;
    const code = generateTotp(secret, now);
    assert.match(code, /^\d{6}$/);
    const step = verifyTotp(secret, code, now);
    assert.equal(step, Math.floor(now / 1000 / 30));
    assert.equal(verifyTotp(secret, code, now + 29_000) !== null, true);
    assert.equal(verifyTotp(secret, '000000', now), code === '000000' ? Math.floor(now / 1000 / 30) : null);
    assert.equal(verifyTotp(secret, code, now + 300_000), null);
  });

  it('encrypts and decrypts MFA secrets at rest using AES-256-GCM', () => {
    process.env.MFA_ENCRYPTION_KEY = crypto.randomBytes(32).toString('hex');
    const secret = generateTotpSecret();
    const enc = encryptMfaSecret(secret);
    assert.ok(!enc.includes(secret));
    assert.equal(enc.split('.').length, 3);
    assert.equal(decryptMfaSecret(enc), secret);
  });

  it('generates valid otpauth URI and unique backup codes', () => {
    const secret = generateTotpSecret();
    const uri = buildOtpAuthUri(secret, 'security@zyroconnect.test');
    assert.ok(uri.startsWith('otpauth://totp/'));
    assert.ok(uri.includes(`secret=${secret}`));
    const codes = generateBackupCodes(8);
    assert.equal(codes.length, 8);
    assert.equal(new Set(codes).size, 8);
    assert.match(codes[0], /^[A-F0-9]{5}-[A-F0-9]{5}$/);
  });
});
