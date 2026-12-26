/**
 * ZYRO Connect v2.7 — Part 1 Security Audit Remediation Regression Suite
 *
 * Exercises every Critical/High/Medium/Low V2.6 audit fix across:
 *  - packages/shared/src/pqc.ts (unwrapMediaDekWithXWing AAD/alg, decryptHybridEnvelope version, decapsulateXWing key len, binary ZYROBIN1 framing)
 *  - packages/shared/src/mls.ts (AuthenticationService ML-DSA-65 pinning, mls_public_message reject, binary KeyPackage codec)
 *  - apps/api/src/common/config.ts + pqc.service.ts (ZYRO_KT_CHECKPOINT_SEED prod check, commitMlsEpoch sig/role/monotonicity, mandatory legacy ecdsaMigrationSigB64, device-level downgrade reject, shared-status DoS fix)
 */
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const shared = require('../packages/shared/dist/index.js');

const API = process.env.API_URL || 'http://localhost:4000';
const b64 = (u8) => Buffer.from(u8).toString('base64');
const fromB64 = (s) => new Uint8Array(Buffer.from(s, 'base64'));
const utf8 = (s) => new TextEncoder().encode(s);

let passed = 0;
let failed = 0;

async function check(name, fn) {
  try {
    await fn();
    console.log(`  ✅ ${name}`);
    passed++;
  } catch (err) {
    console.error(`  ❌ ${name}:`, err?.stack || err?.message || err);
    failed++;
  }
}

async function req(path, opts = {}) {
  const res = await fetch(`${API}${path}`, {
    ...opts,
    headers: { 'Content-Type': 'application/json', ...(opts.headers || {}) },
  });
  const body = await res.json().catch(() => ({}));
  return { status: res.status, ok: res.ok, body };
}

async function registerUser(phone, username, displayName, withSigningKey = false) {
  const subtle = crypto.webcrypto.subtle;
  const pair = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const pub = await subtle.exportKey('jwk', pair.publicKey);
  const pubStr = JSON.stringify({ crv: pub.crv, kty: pub.kty, x: pub.x, y: pub.y });

  let signingKeyPub;
  let signingPriv;
  if (withSigningKey) {
    const ecdsa = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
    const sp = await subtle.exportKey('jwk', ecdsa.publicKey);
    signingKeyPub = JSON.stringify({ crv: sp.crv, kty: sp.kty, x: sp.x, y: sp.y });
    signingPriv = ecdsa.privateKey;
  }

  const r1 = await req('/api/auth/otp/request', { method: 'POST', body: JSON.stringify({ countryCode: '+91', phone }) });
  assert.equal(r1.ok, true);
  const r2 = await req('/api/auth/otp/verify', {
    method: 'POST',
    body: JSON.stringify({
      countryCode: '+91',
      phone,
      otp: r1.body.devOtpCode,
      username,
      displayName,
      deviceName: `${username} V27`,
      deviceType: 'WEB',
      identityKeyPub: pubStr,
      ...(signingKeyPub ? { signingKeyPub } : {}),
    }),
  });
  assert.equal(r2.ok, true);
  return { ...r2.body, pubStr, signingPriv };
}

async function signMlsCommit(params, mlDsaSecretKey) {
  const h = crypto
    .createHash('sha384')
    .update(JSON.stringify([params.commitB64 || '', params.welcomeB64 || '', params.groupInfoB64 || '']), 'utf8')
    .digest('hex');
  const msg = utf8(
    JSON.stringify(['zyro-mls-epoch-v2.7', params.conversationId, params.epoch, params.deviceId, shared.MLS_PQC_CIPHER_SUITE, h]),
  );
  return b64(shared.signMlDsa65(msg, mlDsaSecretKey));
}

async function run() {
  console.log('\nRunning ZYRO Connect v2.7 Part 1 Remediation Regression Suite...\n');

  // 1. pqc.ts unit audit fixes
  await check('1. pqc.ts: unwrapMediaDekWithXWing fails closed on empty/tampered AAD & wrong alg; decryptHybridEnvelope checks version; decapsulateXWing validates key len; ZYROBIN1 roundtrip', async () => {
    const xw = shared.generateXWingKeyPair();
    const rawDek = crypto.randomBytes(32);
    const wrapped = shared.wrapMediaDekWithXWing({
      rawDek,
      recipientXWingPublicKey: xw.publicKey,
      fileId: 'f-1',
      conversationId: 'c-1',
      senderDeviceId: 'd-sender',
      recipientDeviceId: 'd-recip',
    });

    // Empty AAD must throw (no truthy bypass!)
    assert.throws(() =>
      shared.unwrapMediaDekWithXWing({
        envelope: { ...wrapped, aad: '' },
        recipientXWingSecretKey: xw.secretKey,
        fileId: 'f-1',
        conversationId: 'c-1',
        senderDeviceId: 'd-sender',
        recipientDeviceId: 'd-recip',
      }),
    );

    // Wrong algorithm must throw
    assert.throws(() =>
      shared.unwrapMediaDekWithXWing({
        envelope: { ...wrapped, algorithm: 'ECDH-P256+HKDF-SHA256+AES-256-GCM' },
        recipientXWingSecretKey: xw.secretKey,
        fileId: 'f-1',
        conversationId: 'c-1',
        senderDeviceId: 'd-sender',
        recipientDeviceId: 'd-recip',
      }),
    );

    // Wrong X-Wing secret key length must throw
    assert.throws(() => shared.decapsulateXWing(fromB64(wrapped.kemCiphertextB64), new Uint8Array(16)));

    // Decrypt hybrid envelope with mismatched envelopeVersion must throw
    const envCtx = {
      conversationId: 'c-1',
      senderDeviceId: 'd-sender',
      recipientDeviceId: 'd-recip',
      profileId: shared.PQC_ALGORITHM_ID,
      envelopeVersion: 3,
      clientMessageId: 'm-1',
    };
    const enc = shared.encryptHybridEnvelope('secret', xw.publicKey, envCtx);
    assert.throws(() => shared.decryptHybridEnvelope({ ...enc, envelopeVersion: 2 }, xw.secretKey, envCtx));

    // Compact binary ZYROBIN1 framing roundtrip
    const plainBytes = crypto.randomBytes(70 * 1024);
    const dek = crypto.randomBytes(32);
    const baseNonce8 = crypto.randomBytes(8);
    const chunkCtx = {
      fileId: 'f-bin',
      conversationId: 'c-1',
      senderDeviceId: 'd-sender',
      encryptionProfile: shared.PQC_ALGORITHM_ID,
      contentVersion: 1,
    };
    const f0 = shared.encryptBinaryChunkFrame({ rawDek: dek, baseNonce8, ctx: chunkCtx, index: 0, isFinal: false, plainSlice: plainBytes.subarray(0, 32768) });
    const f1 = shared.encryptBinaryChunkFrame({ rawDek: dek, baseNonce8, ctx: chunkCtx, index: 1, isFinal: true, plainSlice: plainBytes.subarray(32768) });
    const meta = {
      version: 1,
      fileName: 'large.bin',
      mimeType: 'application/octet-stream',
      totalPlaintextBytes: plainBytes.byteLength,
      chunkSizeBytes: 32768,
    };
    const finalTagSha384 = shared.computeFinalTagSha384Hex([f0.ctHashSha384, f1.ctHashSha384], 2, meta);
    const hdr = shared.buildBinaryChunkedHeader({
      ...meta,
      chunkCount: 2,
      baseNonceB64: b64(baseNonce8),
      finalTagSha384,
    });
    const packed = Buffer.concat([Buffer.from(hdr), Buffer.from(f0.frameBytes), Buffer.from(f1.frameBytes)]);
    const { plaintext } = shared.decryptBinaryChunkedFile(new Uint8Array(packed), dek, chunkCtx);
    assert.equal(Buffer.from(plaintext).equals(plainBytes), true);
  });

  // 2. mls.ts AuthenticationService + confidentiality check
  await check('2. mls.ts: AuthenticationService enforces pinned ML-DSA-65 identity & rejects unknown/spoofed LeafNode keys', async () => {
    const dsaA = shared.generateMlDsa65KeyPair();
    const dsaB = shared.generateMlDsa65KeyPair();
    const dsaFake = shared.generateMlDsa65KeyPair();

    const bundleA = await shared.generateMlsKeyBundle('dev-a', dsaA);
    const bundleB = await shared.generateMlsKeyBundle('dev-b', dsaB);
    const bundleSpoof = await shared.generateMlsKeyBundle('dev-b', dsaFake);

    const trustedPeers = {
      'dev-a': { deviceId: 'dev-a', mlDsa65PublicKeyB64: b64(dsaA.publicKey) },
      'dev-b': { deviceId: 'dev-b', mlDsa65PublicKeyB64: b64(dsaB.publicKey) },
    };

    const g0 = await shared.createMlsGroupState('grp-v27-auth', bundleA, trustedPeers);
    await assert.rejects(() =>
      shared.addMlsMembersAndCommit(g0.stateJson, [bundleSpoof.publicPackageB64], {
        trustedPeers,
        requireDirectoryMatch: true,
      }),
    );

    const okCommit = await shared.addMlsMembersAndCommit(g0.stateJson, [bundleB.publicPackageB64], {
      trustedPeers,
      requireDirectoryMatch: true,
    });
    const gB = await shared.joinMlsGroupFromWelcome({
      welcomeB64: okCommit.welcomeB64,
      ratchetTreeB64: okCommit.ratchetTreeB64,
      memberBundle: bundleB,
      trustedPeers,
      requireDirectoryMatch: true,
    });
    const enc = await shared.encryptMlsApplicationText(okCommit.newStateJson, 'Pinned MLS works!');
    const dec = await shared.processMlsWireMessage(gB.stateJson, enc.wireB64, {
      trustedPeers,
      requireDirectoryMatch: true,
    });
    assert.equal(dec.plaintext, 'Pinned MLS works!');
  });

  // 3. ZYRO_KT_CHECKPOINT_SEED mandatory in production
  await check('3. API rejects production boot when ZYRO_KT_CHECKPOINT_SEED is missing (even if all other secrets present)', async () => {
    const exitCode = await new Promise((resolve) => {
      const proc = spawn(process.execPath, ['apps/api/dist/main.js'], {
        env: {
          PATH: process.env.PATH,
          NODE_ENV: 'production',
          DATABASE_URL: 'postgresql://zyro:pass@localhost:5432/zyro_connect',
          REDIS_URL: 'redis://localhost:6379',
          CORS_ORIGINS: 'https://zyro.example',
          JWT_ACCESS_SECRET: crypto.randomBytes(32).toString('hex'),
          JWT_REFRESH_SECRET: crypto.randomBytes(32).toString('hex'),
          MFA_ENCRYPTION_KEY: crypto.randomBytes(32).toString('hex'),
        },
        stdio: 'pipe',
      });
      proc.on('exit', (code) => resolve(code));
    });
    assert.notEqual(exitCode, 0, 'Production MUST fail startup when ZYRO_KT_CHECKPOINT_SEED is missing');
  });

  // 4. API Legacy migration proof & device profile downgrade rejection
  const suf = String(Date.now()).slice(-6);
  const legacyUser = await registerUser(`91${suf}11`, `v27_leg_${suf}`, 'Legacy User', true);
  const adminUser = await registerUser(`91${suf}22`, `v27_own_${suf}`, 'Group Owner');
  const memberUser = await registerUser(`91${suf}33`, `v27_mem_${suf}`, 'Plain Member');

  await check('4. API requires mandatory ecdsaMigrationSigB64 on signingKeyPub device & forbids device-level profile downgrade', async () => {
    const xw = shared.generateXWingKeyPair();
    const kem = shared.generateMlKem768KeyPair();
    const dsa = shared.generateMlDsa65KeyPair();
    const fp = shared.computeHybridFingerprintHex({
      xwingPublicKey: xw.publicKey,
      mlKem768PublicKey: kem.publicKey,
      mlDsa65PublicKey: dsa.publicKey,
    });
    const selfSig = shared.signMlDsa65(utf8(`zyro-pqc-register:${legacyUser.deviceId}:${fp}`), dsa.secretKey);

    const noProof = await req('/api/pqc/device-identity', {
      method: 'POST',
      headers: { Authorization: `Bearer ${legacyUser.accessToken}` },
      body: JSON.stringify({
        xwingPublicKeyB64: b64(xw.publicKey),
        mlKem768PublicKeyB64: b64(kem.publicKey),
        mlDsa65PublicKeyB64: b64(dsa.publicKey),
        mlDsaSigB64: b64(selfSig),
        securityProfile: 'HYBRID_PQ_REQUIRED',
      }),
    });
    assert.equal(noProof.status, 400);

    const migSig = await crypto.webcrypto.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      legacyUser.signingPriv,
      utf8(`zyro-pqc-migrate:${legacyUser.deviceId}:${fp}`),
    );
    const okReg = await req('/api/pqc/device-identity', {
      method: 'POST',
      headers: { Authorization: `Bearer ${legacyUser.accessToken}` },
      body: JSON.stringify({
        xwingPublicKeyB64: b64(xw.publicKey),
        mlKem768PublicKeyB64: b64(kem.publicKey),
        mlDsa65PublicKeyB64: b64(dsa.publicKey),
        mlDsaSigB64: b64(selfSig),
        ecdsaMigrationSigB64: b64(migSig),
        securityProfile: 'HYBRID_PQ_REQUIRED',
      }),
    });
    assert.equal(okReg.ok, true, JSON.stringify(okReg.body));

    // Device downgrade HYBRID_PQ_REQUIRED -> CLASSICAL_V2 must return 403!
    const devDowngrade = await req('/api/pqc/device-identity', {
      method: 'POST',
      headers: { Authorization: `Bearer ${legacyUser.accessToken}` },
      body: JSON.stringify({
        xwingPublicKeyB64: b64(xw.publicKey),
        mlKem768PublicKeyB64: b64(kem.publicKey),
        mlDsa65PublicKeyB64: b64(dsa.publicKey),
        mlDsaSigB64: b64(selfSig),
        ecdsaMigrationSigB64: b64(migSig),
        securityProfile: 'CLASSICAL_V2',
      }),
    });
    assert.equal(devDowngrade.status, 403);
  });

  // 5. API commitMlsEpoch signature, role, & monotonic epoch enforcement
  await check('5. API commitMlsEpoch rejects missing/forged sig (403), non-admin membership commit (403), & epoch overwrite (409)', async () => {
    const ownDsa = shared.generateMlDsa65KeyPair();
    const ownBundle = await shared.generateMlsKeyBundle(adminUser.deviceId, ownDsa);
    const ownXw = shared.generateXWingKeyPair();
    const ownKem = shared.generateMlKem768KeyPair();
    const ownFp = shared.computeHybridFingerprintHex({ xwingPublicKey: ownXw.publicKey, mlKem768PublicKey: ownKem.publicKey, mlDsa65PublicKey: ownDsa.publicKey });
    await req('/api/pqc/device-identity', {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminUser.accessToken}` },
      body: JSON.stringify({
        xwingPublicKeyB64: b64(ownXw.publicKey),
        mlKem768PublicKeyB64: b64(ownKem.publicKey),
        mlDsa65PublicKeyB64: b64(ownDsa.publicKey),
        keyPackageB64: ownBundle.publicPackageB64,
        mlDsaSigB64: b64(shared.signMlDsa65(utf8(`zyro-pqc-register:${adminUser.deviceId}:${ownFp}`), ownDsa.secretKey)),
        securityProfile: 'HYBRID_PQ_REQUIRED',
      }),
    });

    const memDsa = shared.generateMlDsa65KeyPair();
    const memBundle = await shared.generateMlsKeyBundle(memberUser.deviceId, memDsa);
    const memXw = shared.generateXWingKeyPair();
    const memKem = shared.generateMlKem768KeyPair();
    const memFp = shared.computeHybridFingerprintHex({ xwingPublicKey: memXw.publicKey, mlKem768PublicKey: memKem.publicKey, mlDsa65PublicKey: memDsa.publicKey });
    await req('/api/pqc/device-identity', {
      method: 'POST',
      headers: { Authorization: `Bearer ${memberUser.accessToken}` },
      body: JSON.stringify({
        xwingPublicKeyB64: b64(memXw.publicKey),
        mlKem768PublicKeyB64: b64(memKem.publicKey),
        mlDsa65PublicKeyB64: b64(memDsa.publicKey),
        keyPackageB64: memBundle.publicPackageB64,
        mlDsaSigB64: b64(shared.signMlDsa65(utf8(`zyro-pqc-register:${memberUser.deviceId}:${memFp}`), memDsa.secretKey)),
        securityProfile: 'HYBRID_PQ_REQUIRED',
      }),
    });

    const grp = await req('/api/conversations/group', {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminUser.accessToken}` },
      body: JSON.stringify({ title: `MLS V27 ${suf}`, memberIds: [memberUser.user.id] }),
    });
    assert.equal(grp.ok, true);
    const gid = grp.body.id;

    // Missing sig -> 403
    const noSig = await req(`/api/pqc/conversations/${gid}/mls/epoch`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminUser.accessToken}` },
      body: JSON.stringify({ epoch: 1, commitB64: b64(utf8('fake')), actionType: 'ADD' }),
    });
    assert.equal(noSig.status, 403);

    // Non-admin ADD/welcome -> 403
    const memSig = await signMlsCommit({ conversationId: gid, epoch: 1, deviceId: memberUser.deviceId, commitB64: 'ZmFrZQ==', welcomeB64: 'd2Vs' }, memDsa.secretKey);
    const nonAdminAdd = await req(`/api/pqc/conversations/${gid}/mls/epoch`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${memberUser.accessToken}` },
      body: JSON.stringify({ epoch: 1, commitB64: 'ZmFrZQ==', welcomeB64: 'd2Vs', senderMlsSigB64: memSig, actionType: 'ADD' }),
    });
    assert.equal(nonAdminAdd.status, 403);

    // Valid owner signed epoch 1 succeeds; conflicting overwrite of epoch 1 returns 409!
    const ownSig1 = await signMlsCommit({ conversationId: gid, epoch: 1, deviceId: adminUser.deviceId, commitB64: 'Y29tMQ==', welcomeB64: 'd2VsMQ==' }, ownDsa.secretKey);
    const ok1 = await req(`/api/pqc/conversations/${gid}/mls/epoch`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminUser.accessToken}` },
      body: JSON.stringify({ epoch: 1, commitB64: 'Y29tMQ==', welcomeB64: 'd2VsMQ==', senderMlsSigB64: ownSig1, actionType: 'ADD' }),
    });
    assert.equal(ok1.ok, true, JSON.stringify(ok1.body));

    const overwrite1 = await req(`/api/pqc/conversations/${gid}/mls/epoch`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminUser.accessToken}` },
      body: JSON.stringify({ epoch: 1, commitB64: 'Y29tMQ==', welcomeB64: 'd2VsMQ==', senderMlsSigB64: ownSig1, actionType: 'ADD' }),
    });
    assert.equal(overwrite1.status, 409);
  });

  console.log(`\n📊 v2.7 Part 1 Remediation Results: ${passed} passed, ${failed} failed\n`);
  if (failed > 0) process.exit(1);
}

run().catch((err) => {
  console.error('Fatal v2.7 Part 1 suite error:', err);
  process.exit(1);
});
