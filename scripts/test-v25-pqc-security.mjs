/**
 * ZYRO Connect v2.5 — Post-Quantum Identity, Key Transparency, No-Downgrade,
 * Chunked Drive Integrity, Recovery Protection & Admin Security Monitor Suite
 */
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const shared = require('../packages/shared/dist/index.js');
const API = process.env.API_URL || 'http://localhost:4000';

const b64 = (u) => Buffer.from(u).toString('base64');

async function req(path, opts = {}) {
  const res = await fetch(`${API}${path}`, {
    ...opts,
    headers: { 'Content-Type': 'application/json', ...(opts.headers || {}) },
  });
  const body = await res.json().catch(() => ({}));
  return { status: res.status, ok: res.ok, body };
}

async function registerClassicalUser(phone, username, displayName) {
  const ecdh = await crypto.webcrypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const ecdsa = await crypto.webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const pubEcdh = await crypto.webcrypto.subtle.exportKey('jwk', ecdh.publicKey);
  const pubEcdsa = await crypto.webcrypto.subtle.exportKey('jwk', ecdsa.publicKey);
  const ecdhStr = JSON.stringify({ crv: pubEcdh.crv, kty: pubEcdh.kty, x: pubEcdh.x, y: pubEcdh.y });
  const ecdsaStr = JSON.stringify({ crv: pubEcdsa.crv, kty: pubEcdsa.kty, x: pubEcdsa.x, y: pubEcdsa.y });

  const r1 = await req('/api/auth/otp/request', { method: 'POST', body: JSON.stringify({ countryCode: '+91', phone }) });
  assert.equal(r1.ok, true);
  const r2 = await req('/api/auth/otp/verify', {
    method: 'POST',
    body: JSON.stringify({
      countryCode: '+91', phone, otp: r1.body.devOtpCode, username, displayName,
      identityKeyPub: ecdhStr, signingKeyPub: ecdsaStr,
    }),
  });
  assert.equal(r2.ok, true);
  return { ...r2.body, ecdsaPriv: ecdsa.privateKey };
}

function makePqcIdentity(deviceId) {
  const xwing = shared.generateXWingKeyPair();
  const mlKem = shared.generateMlKem768KeyPair();
  const mlDsa = shared.generateMlDsa65KeyPair();
  const fp = shared.computeHybridFingerprintHex({
    xwingPublicKey: xwing.publicKey,
    mlKem768PublicKey: mlKem.publicKey,
    mlDsa65PublicKey: mlDsa.publicKey,
  });
  const selfSig = shared.signMlDsa65(Buffer.from(`zyro-pqc-register:${deviceId}:${fp}`, 'utf8'), mlDsa.secretKey);
  return { xwing, mlKem, mlDsa, fp, selfSig };
}

function totp(secret) {
  const alpha = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = '';
  for (const ch of secret.replace(/=+$/, '').toUpperCase()) {
    const idx = alpha.indexOf(ch);
    if (idx >= 0) bits += idx.toString(2).padStart(5, '0');
  }
  const key = Buffer.from(bits.match(/.{8}/g).map((b) => parseInt(b, 2)));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 1000 / 30)));
  const h = crypto.createHmac('sha1', key).update(counter).digest();
  const off = h[h.length - 1] & 0x0f;
  return String((((h[off] & 0x7f) << 24) | ((h[off + 1] & 0xff) << 16) | ((h[off + 2] & 0xff) << 8) | (h[off + 3] & 0xff)) % 1_000_000).padStart(6, '0');
}

async function run() {
  let passed = 0;
  const check = (name, fn) =>
    Promise.resolve()
      .then(fn)
      .then(() => {
        passed++;
        console.log(`  ✅ ${name}`);
      });

  console.log(`\nRunning ZYRO Connect v2.5 PQC Security & Benchmark Suite against ${API}...\n`);

  // 1. Real PQC performance benchmarks
  await check('Measured FIPS 203 ML-KEM-768, FIPS 204 ML-DSA-65 & X-Wing benchmarks', async () => {
    const ITERS = 5;
    let t = performance.now();
    let lastKem;
    for (let i = 0; i < ITERS; i++) lastKem = shared.generateXWingKeyPair();
    const xwingKeygenMs = ((performance.now() - t) / ITERS).toFixed(2);

    t = performance.now();
    let encRes;
    for (let i = 0; i < ITERS; i++) encRes = shared.encapsulateXWing(lastKem.publicKey);
    const xwingEncapMs = ((performance.now() - t) / ITERS).toFixed(2);

    t = performance.now();
    for (let i = 0; i < ITERS; i++) shared.decapsulateXWing(encRes.cipherText, lastKem.secretKey);
    const xwingDecapMs = ((performance.now() - t) / ITERS).toFixed(2);

    t = performance.now();
    const dsa = shared.generateMlDsa65KeyPair();
    const msg = Buffer.from('benchmark-msg');
    const sig = shared.signMlDsa65(msg, dsa.secretKey);
    const ok = shared.verifyMlDsa65(sig, msg, dsa.publicKey);
    const dsaTotalMs = (performance.now() - t).toFixed(2);
    assert.equal(ok, true);
    console.log(`     [BENCH] X-Wing keygen=${xwingKeygenMs}ms encap=${xwingEncapMs}ms decap=${xwingDecapMs}ms | ML-DSA-65 keygen+sign+verify=${dsaTotalMs}ms`);
  });

  const suffix = String(Date.now()).slice(-6);
  const alice = await registerClassicalUser(`96${suffix}11`, `v25_a_${suffix}`, 'Alice V25');
  const bob = await registerClassicalUser(`96${suffix}22`, `v25_b_${suffix}`, 'Bob V25');
  const authA = { Authorization: `Bearer ${alice.accessToken}` };
  const authB = { Authorization: `Bearer ${bob.accessToken}` };

  const idA1 = makePqcIdentity(alice.deviceId);
  const idA2 = makePqcIdentity(alice.deviceId);
  const idB1 = makePqcIdentity(bob.deviceId);

  await check('Hybrid PQC registration with ML-DSA-65 + legacy ECDSA P-256 migration signature', async () => {
    const migSig = await crypto.webcrypto.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      alice.ecdsaPriv,
      Buffer.from(`zyro-pqc-migrate:${alice.deviceId}:${idA1.fp}`, 'utf8'),
    );
    const r = await req('/api/pqc/device-identity', {
      method: 'POST',
      headers: authA,
      body: JSON.stringify({
        xwingPublicKeyB64: b64(idA1.xwing.publicKey),
        mlKem768PublicKeyB64: b64(idA1.mlKem.publicKey),
        mlDsa65PublicKeyB64: b64(idA1.mlDsa.publicKey),
        mlDsaSigB64: b64(idA1.selfSig),
        ecdsaMigrationSigB64: b64(migSig),
        securityProfile: 'HYBRID_PQ_REQUIRED',
      }),
    });
    assert.equal(r.ok, true, JSON.stringify(r.body));
    assert.equal(r.body.identity.hybridFingerprint, idA1.fp);

    const migSigB = await crypto.webcrypto.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      bob.ecdsaPriv,
      Buffer.from(`zyro-pqc-migrate:${bob.deviceId}:${idB1.fp}`, 'utf8'),
    );
    const rb = await req('/api/pqc/device-identity', {
      method: 'POST',
      headers: authB,
      body: JSON.stringify({
        xwingPublicKeyB64: b64(idB1.xwing.publicKey),
        mlKem768PublicKeyB64: b64(idB1.mlKem.publicKey),
        mlDsa65PublicKeyB64: b64(idB1.mlDsa.publicKey),
        mlDsaSigB64: b64(idB1.selfSig),
        ecdsaMigrationSigB64: b64(migSigB),
      }),
    });
    assert.equal(rb.ok, true, JSON.stringify(rb.body));
  });

  await check('Silent key substitution blocked (403); signed ML-DSA-65 rotation succeeds & KT chain verifies', async () => {
    // Attacker tries replacing Alice's PQ key without signature from previous key -> 403!
    const hijack = await req('/api/pqc/device-identity', {
      method: 'POST',
      headers: authA,
      body: JSON.stringify({
        xwingPublicKeyB64: b64(idA2.xwing.publicKey),
        mlKem768PublicKeyB64: b64(idA2.mlKem.publicKey),
        mlDsa65PublicKeyB64: b64(idA2.mlDsa.publicKey),
        mlDsaSigB64: b64(idA2.selfSig),
      }),
    });
    assert.equal(hijack.status, 403, `Expected 403 on silent substitution, got ${hijack.status}`);

    // Legitimate rotation signed by previous ML-DSA-65 secret key -> succeeds!
    const rotSig = shared.signMlDsa65(Buffer.from(`zyro-pqc-rotate:${alice.deviceId}:${idA2.fp}`, 'utf8'), idA1.mlDsa.secretKey);
    const rotated = await req('/api/pqc/device-identity', {
      method: 'POST',
      headers: authA,
      body: JSON.stringify({
        xwingPublicKeyB64: b64(idA2.xwing.publicKey),
        mlKem768PublicKeyB64: b64(idA2.mlKem.publicKey),
        mlDsa65PublicKeyB64: b64(idA2.mlDsa.publicKey),
        mlDsaSigB64: b64(idA2.selfSig),
        rotationSigFromPrevMlDsaB64: b64(rotSig),
      }),
    });
    assert.equal(rotated.ok, true, JSON.stringify(rotated.body));
    assert.equal(rotated.body.identity.keyVersion, 2);

    // Key Transparency SHA-384 hash chain must verify cleanly!
    const kt = await req('/api/pqc/transparency/verify', { headers: authB });
    assert.equal(kt.ok, true);
    assert.equal(kt.body.valid, true, JSON.stringify(kt.body));
    assert.ok(kt.body.checked >= 3);
  });

  await check('HYBRID_PQ_REQUIRED conversation fails closed against classical downgrade & accepts PQ envelope', async () => {
    const dm = await req('/api/conversations/direct', {
      method: 'POST', headers: authA, body: JSON.stringify({ targetUserId: bob.user.id }),
    });
    assert.equal(dm.ok, true);
    const convId = dm.body.id;

    const pol = await req(`/api/pqc/conversations/${convId}/policy`, {
      method: 'PUT', headers: authA, body: JSON.stringify({ securityProfile: 'HYBRID_PQ_REQUIRED' }),
    });
    assert.equal(pol.ok, true);
    assert.equal(pol.body.minSecurityRank, 300);

    // Classical downgrade attempt MUST FAIL (400)!
    const downgrade = await req(`/api/conversations/${convId}/messages`, {
      method: 'POST',
      headers: authA,
      body: JSON.stringify({
        clientMessageId: crypto.randomUUID(),
        protocol: 'e2ee-ecdh-p256-aes256gcm-v1',
        envelopeVersion: 2,
        ciphertext: b64(crypto.randomBytes(24)),
        iv: b64(crypto.randomBytes(12)),
      }),
    });
    assert.equal(downgrade.status, 400, `Expected 400 on PQ downgrade, got ${downgrade.status}`);

    // Real X-Wing + HKDF-SHA-384 + AES-256-GCM hybrid PQ message succeeds & Bob decrypts!
    const cid = crypto.randomUUID();
    const ctx = {
      conversationId: convId,
      senderDeviceId: alice.deviceId,
      recipientDeviceId: bob.deviceId,
      profileId: shared.PQC_ALGORITHM_ID,
      envelopeVersion: 3,
      clientMessageId: cid,
    };
    const pqEnv = shared.encryptHybridEnvelope('Post-quantum secret hello Bob!', idB1.xwing.publicKey, ctx);
    const sent = await req(`/api/conversations/${convId}/messages`, {
      method: 'POST',
      headers: authA,
      body: JSON.stringify({
        clientMessageId: cid,
        protocol: shared.PQC_PROTOCOL_ID,
        algorithm: shared.PQC_ALGORITHM_ID,
        envelopeVersion: 3,
        ciphertext: pqEnv.ciphertextB64,
        iv: pqEnv.ivB64,
        keyWrapsJson: JSON.stringify({ kemCiphertextB64: pqEnv.kemCiphertextB64, aad: pqEnv.aad }),
      }),
    });
    assert.equal(sent.ok, true, JSON.stringify(sent.body));
    const plain = shared.decryptHybridEnvelope(pqEnv, idB1.xwing.secretKey, ctx);
    assert.equal(plain, 'Post-quantum secret hello Bob!');
  });

  await check('Recovery metadata rejects plaintext secrets & accepts encrypted envelope', async () => {
    const leak = await req('/api/pqc/recovery', {
      method: 'PUT',
      headers: authA,
      body: JSON.stringify({ keyEnvelopeB64: 'abc', saltB64: 'xyz', recoverySecret: 'NEVER-SEND' }),
    });
    assert.equal(leak.status, 400);

    const ok = await req('/api/pqc/recovery', {
      method: 'PUT',
      headers: authA,
      body: JSON.stringify({ keyEnvelopeB64: b64(crypto.randomBytes(48)), saltB64: b64(crypto.randomBytes(16)), hintLabel: 'Offline paper card' }),
    });
    assert.equal(ok.ok, true);
  });

  await check('Admin Security Dashboard enforces RBAC (403 for users) & exposes zero plaintext/secrets to SUPER_ADMIN', async () => {
    const userDeny = await req('/api/pqc/admin/security-dashboard', { headers: authA });
    assert.equal(userDeny.status, 403);

    const adminEmail = process.env.SEED_ADMIN_EMAIL || 'admin@zyroconnect.local';
    const adminPassword = process.env.SEED_ADMIN_PASSWORD || '';
    const login = await req('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email: adminEmail, password: adminPassword }),
    });
    let token = login.body.accessToken;
    if (login.body.mfaSetupRequired) {
      const setup = await req('/api/auth/mfa/setup', { method: 'POST', body: JSON.stringify({ mfaSetupToken: login.body.mfaSetupToken }) });
      const en = await req('/api/auth/mfa/enable', { method: 'POST', body: JSON.stringify({ mfaSetupToken: login.body.mfaSetupToken, totpCode: totp(setup.body.secret) }) });
      token = en.body.accessToken;
    } else if (login.body.mfaRequired && process.env.SEED_ADMIN_TOTP_SECRET) {
      const v = await req('/api/auth/mfa/verify', { method: 'POST', body: JSON.stringify({ mfaChallengeToken: login.body.mfaChallengeToken, totpCode: totp(process.env.SEED_ADMIN_TOTP_SECRET) }) });
      token = v.body.accessToken;
    }
    assert.ok(token, 'Expected MFA-verified SUPER_ADMIN token');

    const dash = await req('/api/pqc/admin/security-dashboard', { headers: { Authorization: `Bearer ${token}` } });
    assert.equal(dash.ok, true, JSON.stringify(dash.body));
    assert.ok(dash.body.pqcRegisteredDevices >= 2);
    assert.ok(dash.body.eventCountsLast50.downgradeRejections >= 1);
    assert.ok(dash.body.keyTransparencyHead?.entryHash);
    assert.ok(!JSON.stringify(dash.body).includes('Post-quantum secret hello Bob!'));
  });

  console.log(`\n🎉 ALL ${passed}/${passed} ZYRO CONNECT v2.5 PQC SECURITY TESTS PASSED!\n`);
}

run().catch((err) => {
  console.error('\n❌ v2.5 PQC SUITE FAILED:', err);
  process.exit(1);
});
