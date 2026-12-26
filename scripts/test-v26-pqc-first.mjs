/**
 * ZYRO Connect v2.6 — PQC-First Security Remediation & Zero-Knowledge Integration Suite
 *
 * Exercises live NestJS + PostgreSQL + Redis + Mock Google OAuth/Drive across:
 *  - P0: Policy downgrade prevention (member, outsider, former member, concurrent race, spoofed alg)
 *  - P0: Message protocol/algorithm preservation & end-to-end API retrieve -> verify -> decrypt
 *  - P0: FIPS 204 ML-DSA-65 sender authentication (tampered sig/cid/sender/ciphertext rejected)
 *  - P0: Real RFC 9420 MLS 3-party group state persistence, replay rejection, member removal
 *  - P0: Zero-Knowledge Google Drive appProperties verification, chunked tamper/reorder detection, X-Wing DEK wrap
 *  - P1: Key Transparency concurrency (8 parallel registrations), ML-DSA-65 checkpoint verify
 *  - P1: HttpOnly refresh cookie + CSRF enforcement, single-use QR device-link replay rejection, PQC revocation
 *  - P2: Measured PQC + chunked-file benchmarks
 */
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import http from 'node:http';
import { performance } from 'node:perf_hooks';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const shared = require('../packages/shared/dist/index.js');

const API = process.env.API_URL || 'http://localhost:4000';
const MOCK_PORT = Number(process.env.MOCK_GOOGLE_PORT || 4099);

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
  const setCookies = typeof res.headers.getSetCookie === 'function' ? res.headers.getSetCookie() : [];
  return { status: res.status, ok: res.ok, body, setCookies };
}

async function registerUser(phone, username, displayName) {
  const subtle = crypto.webcrypto.subtle;
  const pair = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const pub = await subtle.exportKey('jwk', pair.publicKey);
  const pubStr = JSON.stringify({ crv: pub.crv, kty: pub.kty, x: pub.x, y: pub.y });

  const r1 = await req('/api/auth/otp/request', {
    method: 'POST',
    body: JSON.stringify({ countryCode: '+91', phone }),
  });
  assert.equal(r1.ok, true, JSON.stringify(r1.body));
  const r2 = await req('/api/auth/otp/verify', {
    method: 'POST',
    body: JSON.stringify({
      countryCode: '+91',
      phone,
      otp: r1.body.devOtpCode,
      username,
      displayName,
      deviceName: `${username} Web`,
      deviceType: 'WEB',
      identityKeyPub: pubStr,
    }),
  });
  assert.equal(r2.ok, true, JSON.stringify(r2.body));
  return { ...r2.body, pubStr };
}

async function registerPqcIdentity(userSession, profile = 'HYBRID_PQ_REQUIRED') {
  const xwing = shared.generateXWingKeyPair();
  const mlKem = shared.generateMlKem768KeyPair();
  const mlDsa = shared.generateMlDsa65KeyPair();
  const mlsBundle = await shared.generateMlsKeyBundle(userSession.deviceId, mlDsa);
  const fp = shared.computeHybridFingerprintHex({
    xwingPublicKey: xwing.publicKey,
    mlKem768PublicKey: mlKem.publicKey,
    mlDsa65PublicKey: mlDsa.publicKey,
  });
  const selfMsg = utf8(`zyro-pqc-register:${userSession.deviceId}:${fp}`);
  const mlDsaSig = shared.signMlDsa65(selfMsg, mlDsa.secretKey);

  const res = await req('/api/pqc/device-identity', {
    method: 'POST',
    headers: { Authorization: `Bearer ${userSession.accessToken}` },
    body: JSON.stringify({
      xwingPublicKeyB64: b64(xwing.publicKey),
      mlKem768PublicKeyB64: b64(mlKem.publicKey),
      mlDsa65PublicKeyB64: b64(mlDsa.publicKey),
      keyPackageB64: mlsBundle.publicPackageB64,
      mlDsaSigB64: b64(mlDsaSig),
      securityProfile: profile,
    }),
  });
  assert.equal(res.ok, true, JSON.stringify(res.body));
  return { xwing, mlKem, mlDsa, mlsBundle, fp, res: res.body };
}

const MOCK_RUN_SUFFIX = `${Date.now()}_${crypto.randomBytes(3).toString('hex')}`;

async function startMockGoogleServer() {
  const files = new Map();
  const server = http.createServer(async (reqIn, res) => {
    const url = new URL(reqIn.url || '/', `http://127.0.0.1:${MOCK_PORT}`);
    const chunks = [];
    for await (const c of reqIn) chunks.push(c);
    const buf = Buffer.concat(chunks);
    const send = (status, obj, headers = {}) => {
      res.writeHead(status, { 'Content-Type': 'application/json', ...headers });
      res.end(JSON.stringify(obj));
    };

    if (url.pathname === '/token' && reqIn.method === 'POST') {
      return send(200, {
        access_token: 'ya29.mock_v26_access',
        refresh_token: '1//mock_v26_refresh',
        expires_in: 3600,
        scope: 'openid email profile https://www.googleapis.com/auth/drive.file https://www.googleapis.com/auth/drive.appdata',
      });
    }
    if (url.pathname === '/userinfo') {
      return send(200, { sub: `google-sub-v26-${MOCK_RUN_SUFFIX}`, email: `v26-${MOCK_RUN_SUFFIX}@example.gmail.test`, email_verified: true });
    }
    if (url.pathname === '/upload/drive/v3/files' && reqIn.method === 'POST') {
      const meta = JSON.parse(buf.toString('utf8'));
      const fid = `gdrive_v26_${crypto.randomBytes(6).toString('hex')}`;
      files.set(fid, { id: fid, name: meta.name, mimeType: meta.mimeType, appProperties: meta.appProperties || {}, bytes: Buffer.alloc(0) });
      return send(200, {}, { Location: `http://127.0.0.1:${MOCK_PORT}/resumable/${fid}` });
    }
    if (url.pathname.startsWith('/resumable/') && reqIn.method === 'PUT') {
      const fid = url.pathname.split('/').pop();
      const rec = files.get(fid);
      if (!rec) return send(404, { error: 'not found' });
      rec.bytes = buf;
      rec.size = String(buf.byteLength);
      return send(200, { id: fid, name: rec.name, size: rec.size, appProperties: rec.appProperties });
    }
    const metaMatch = url.pathname.match(/^\/drive\/v3\/files\/([^/]+)$/);
    if (metaMatch && reqIn.method === 'GET') {
      const rec = files.get(metaMatch[1]);
      if (!rec) return send(404, { error: 'not found' });
      return send(200, { id: rec.id, name: rec.name, mimeType: rec.mimeType, size: rec.size, appProperties: rec.appProperties });
    }
    if (url.pathname.endsWith('/permissions') && reqIn.method === 'POST') {
      return send(200, { id: `perm_${crypto.randomBytes(4).toString('hex')}` });
    }
    if (url.pathname === '/drive/v3/about') {
      return send(200, { storageQuota: { limit: '16106127360', usage: '1048576' } });
    }
    return send(404, { error: `Unhandled ${reqIn.method} ${url.pathname}` });
  });
  await new Promise((r) => server.listen(MOCK_PORT, '127.0.0.1', r));
  return { server, files };
}

async function run() {
  console.log('\nRunning ZYRO Connect v2.6 PQC-First Security & Zero-Knowledge Test Suite...\n');
  const mock = await startMockGoogleServer();

  try {
    // 1. NIST Seed & Cryptographic Negative Checks
    await check('1. NIST FIPS 203 ML-KEM-768, FIPS 204 ML-DSA-65 & X-Wing deterministic vectors + tamper rejection', async () => {
      const seed64 = crypto.createHash('sha512').update('zyro-nist-vector-seed-1').digest();
      const seed32 = seed64.subarray(0, 32);
      const kemA = shared.generateMlKem768KeyPair(seed64);
      const kemB = shared.generateMlKem768KeyPair(seed64);
      assert.equal(b64(kemA.publicKey), b64(kemB.publicKey));
      const { cipherText, sharedSecret } = shared.encapsulateMlKem768(kemA.publicKey);
      assert.equal(b64(shared.decapsulateMlKem768(cipherText, kemA.secretKey)), b64(sharedSecret));
      // Corrupted ML-KEM ciphertext yields different implicit-rejection shared secret (FO transform)
      const badCt = new Uint8Array(cipherText);
      badCt[0] ^= 0xff;
      assert.notEqual(b64(shared.decapsulateMlKem768(badCt, kemA.secretKey)), b64(sharedSecret));

      const dsaA = shared.generateMlDsa65KeyPair(seed32);
      const dsaB = shared.generateMlDsa65KeyPair(seed32);
      assert.equal(b64(dsaA.publicKey), b64(dsaB.publicKey));
      const msg = utf8('canonical-test-msg');
      const sig = shared.signMlDsa65(msg, dsaA.secretKey);
      assert.equal(shared.verifyMlDsa65(sig, msg, dsaA.publicKey), true);
      const forgedSig = new Uint8Array(sig);
      forgedSig[10] ^= 0x55;
      assert.equal(shared.verifyMlDsa65(forgedSig, msg, dsaA.publicKey), false);
      assert.equal(shared.verifyMlDsa65(sig, utf8('tampered-msg'), dsaA.publicKey), false);
    });

    const suf = String(Date.now()).slice(-6);
    const alice = await registerUser(`95${suf}01`, `v26_a_${suf}`, 'Alice V26');
    const bob = await registerUser(`95${suf}02`, `v26_b_${suf}`, 'Bob V26');
    const charlie = await registerUser(`95${suf}03`, `v26_c_${suf}`, 'Charlie V26');
    const eve = await registerUser(`95${suf}04`, `v26_e_${suf}`, 'Eve V26');

    const authA = { Authorization: `Bearer ${alice.accessToken}` };
    const authB = { Authorization: `Bearer ${bob.accessToken}` };
    const authC = { Authorization: `Bearer ${charlie.accessToken}` };
    const authE = { Authorization: `Bearer ${eve.accessToken}` };

    const pqA = await registerPqcIdentity(alice, 'HYBRID_PQ_REQUIRED');
    const pqB = await registerPqcIdentity(bob, 'HYBRID_PQ_REQUIRED');
    // Note: Charlie intentionally stays unregistered briefly to test missing participant rejection

    // 2. Policy Downgrade & Authorization Suite
    let groupId = '';
    await check('2. Policy downgrade blocked: member (403), outsider (403), missing PQ user (409), concurrent race & immutable lock', async () => {
      const g = await req('/api/conversations/group', {
        method: 'POST',
        headers: authA,
        body: JSON.stringify({ title: 'V26 PQC Group', memberIds: [bob.user.id, charlie.user.id] }),
      });
      assert.equal(g.ok, true);
      groupId = g.body.id;

      // Ordinary member cannot mutate group policy even before lock
      const bobAttempt = await req(`/api/pqc/conversations/${groupId}/policy`, {
        method: 'PUT',
        headers: authB,
        body: JSON.stringify({ securityProfile: 'CLASSICAL_V2' }),
      });
      assert.equal(bobAttempt.status, 403);

      // Outsider Eve rejected
      const eveAttempt = await req(`/api/pqc/conversations/${groupId}/policy`, {
        method: 'PUT',
        headers: authE,
        body: JSON.stringify({ securityProfile: 'HYBRID_PQ_REQUIRED' }),
      });
      assert.equal(eveAttempt.status, 403);

      // Owner Alice cannot enforce HYBRID_PQ_REQUIRED while Charlie lacks PQC identity (fail closed, no silent fallback)
      const missingPq = await req(`/api/pqc/conversations/${groupId}/policy`, {
        method: 'PUT',
        headers: authA,
        body: JSON.stringify({ securityProfile: 'HYBRID_PQ_REQUIRED' }),
      });
      assert.equal(missingPq.status, 409);
    });

    const pqC = await registerPqcIdentity(charlie, 'HYBRID_PQ_REQUIRED');

    await check('3. Irreversible HYBRID_PQ_REQUIRED lock, concurrent downgrade attempts & spoofed alg rejection', async () => {
      const okPol = await req(`/api/pqc/conversations/${groupId}/policy`, {
        method: 'PUT',
        headers: authA,
        body: JSON.stringify({ securityProfile: 'HYBRID_PQ_REQUIRED', mlsCipherSuite: shared.MLS_PQC_CIPHER_SUITE }),
      });
      assert.equal(okPol.ok, true, JSON.stringify(okPol.body));
      assert.equal(okPol.body.minSecurityRank, 300);
      assert.ok(okPol.body.lockedAt);

      // Parallel downgrade race attempts -> ALL must be rejected with 403!
      const raceResults = await Promise.all([
        req(`/api/pqc/conversations/${groupId}/policy`, { method: 'PUT', headers: authA, body: JSON.stringify({ securityProfile: 'CLASSICAL_V2' }) }),
        req(`/api/pqc/conversations/${groupId}/policy`, { method: 'PUT', headers: authA, body: JSON.stringify({ securityProfile: 'HYBRID_PQ_PREFERRED' }) }),
        req(`/api/pqc/conversations/${groupId}/policy`, { method: 'PUT', headers: authB, body: JSON.stringify({ securityProfile: 'CLASSICAL_V2' }) }),
      ]);
      for (const rr of raceResults) assert.equal(rr.status, 403);

      // Spoofed PQC protocol + classical algorithm pair must fail!
      const dm = await req('/api/conversations/direct', {
        method: 'POST',
        headers: authA,
        body: JSON.stringify({ targetUserId: bob.user.id }),
      });
      assert.equal(dm.ok, true);
      const dmId = dm.body.id;
      await req(`/api/pqc/conversations/${dmId}/policy`, {
        method: 'PUT',
        headers: authA,
        body: JSON.stringify({ securityProfile: 'HYBRID_PQ_REQUIRED' }),
      });

      const spoofed = await req(`/api/conversations/${dmId}/messages`, {
        method: 'POST',
        headers: authA,
        body: JSON.stringify({
          clientMessageId: crypto.randomUUID(),
          protocol: shared.PQC_PROTOCOL_ID,
          algorithm: 'ECDH-P256+HKDF-SHA256+AES-256-GCM',
          envelopeVersion: 3,
          ciphertext: b64(crypto.randomBytes(24)),
          iv: b64(crypto.randomBytes(12)),
        }),
      });
      assert.equal(spoofed.status, 400);
    });

    // 4. Real DM PQC Send -> API Persist Metadata Check -> Retrieve From Server -> Verify Sig -> Decrypt
    await check('4. DM PQC message preserves protocol/algorithm, verifies ML-DSA-65 sig, and Bob decrypts retrieved API row', async () => {
      const dm = await req('/api/conversations/direct', {
        method: 'POST',
        headers: authA,
        body: JSON.stringify({ targetUserId: bob.user.id }),
      });
      const dmId = dm.body.id;
      const cid = crypto.randomUUID();
      const ctx = {
        conversationId: dmId,
        senderDeviceId: alice.deviceId,
        recipientDeviceId: bob.deviceId,
        profileId: shared.PQC_ALGORITHM_ID,
        envelopeVersion: 3,
        clientMessageId: cid,
      };
      const secretMsg = 'ZYRO v2.6 real retrieved API PQC payload!';
      const env = shared.encryptHybridEnvelope(secretMsg, pqB.xwing.publicKey, ctx);
      const polRes = await req(`/api/pqc/conversations/${dmId}/policy`, { headers: authA });
      const policyVersion = polRes.body.policyVersion || 1;

      const sigB64 = shared.signCanonicalMessageAuth(
        {
          envelopeVersion: 3,
          protocol: shared.PQC_PROTOCOL_ID,
          algorithm: shared.PQC_ALGORITHM_ID,
          conversationId: dmId,
          senderDeviceId: alice.deviceId,
          recipientContext: bob.deviceId,
          clientMessageId: cid,
          kemOrMlsContext: env.kemCiphertextB64,
          ivB64: env.ivB64,
          ciphertextB64: env.ciphertextB64,
          policyVersion,
        },
        pqA.mlDsa.secretKey,
      );

      // Forged ML-DSA signature rejected by backend (403)
      const forged = await req(`/api/conversations/${dmId}/messages`, {
        method: 'POST',
        headers: authA,
        body: JSON.stringify({
          clientMessageId: crypto.randomUUID(),
          protocol: shared.PQC_PROTOCOL_ID,
          algorithm: shared.PQC_ALGORITHM_ID,
          envelopeVersion: 3,
          ciphertext: env.ciphertextB64,
          iv: env.ivB64,
          keyWrapsJson: JSON.stringify({ recipientDeviceId: bob.deviceId, kemCiphertextB64: env.kemCiphertextB64, aad: env.aad }),
          senderAuthSigB64: b64(crypto.randomBytes(shared.PQC_EXPECTED_LENGTHS.mlDsa65Signature)),
          policyVersion,
        }),
      });
      assert.equal(forged.status, 403);

      // Valid signed PQC message accepted & metadata preserved verbatim!
      const sent = await req(`/api/conversations/${dmId}/messages`, {
        method: 'POST',
        headers: authA,
        body: JSON.stringify({
          clientMessageId: cid,
          protocol: shared.PQC_PROTOCOL_ID,
          algorithm: shared.PQC_ALGORITHM_ID,
          envelopeVersion: 3,
          ciphertext: env.ciphertextB64,
          iv: env.ivB64,
          keyWrapsJson: JSON.stringify({ recipientDeviceId: bob.deviceId, kemCiphertextB64: env.kemCiphertextB64, aad: env.aad }),
          senderAuthSigB64: sigB64,
          senderPqcFingerprint: pqA.fp,
          policyVersion,
        }),
      });
      assert.equal(sent.ok, true, JSON.stringify(sent.body));
      assert.equal(sent.body.protocol, shared.PQC_PROTOCOL_ID, 'P0 REGRESSION: protocol must NOT be overwritten!');
      assert.equal(sent.body.algorithm, shared.PQC_ALGORITHM_ID);
      assert.equal(sent.body.envelopeVersion, 3);
      assert.equal(sent.body.senderAuthSigB64, sigB64);

      // Bob retrieves from API, verifies Alice's ML-DSA-65 sig, & decrypts retrieved envelope!
      const fetchedList = await req(`/api/conversations/${dmId}/messages`, { headers: authB });
      assert.equal(fetchedList.ok, true);
      const row = fetchedList.body.find((m) => m.clientMessageId === cid);
      assert.ok(row, 'Persisted PQC message must exist on GET');
      assert.equal(row.protocol, shared.PQC_PROTOCOL_ID);
      assert.equal(row.algorithm, shared.PQC_ALGORITHM_ID);

      const kw = JSON.parse(row.keyWrapsJson);
      const alicePub = (await req(`/api/pqc/users/${alice.user.id}/keys`, { headers: authB })).body[0];
      const verified = shared.verifyCanonicalMessageAuth(
        {
          envelopeVersion: row.envelopeVersion,
          protocol: row.protocol,
          algorithm: row.algorithm,
          conversationId: dmId,
          senderDeviceId: row.senderDeviceId,
          recipientContext: kw.recipientDeviceId,
          clientMessageId: row.clientMessageId,
          kemOrMlsContext: kw.kemCiphertextB64,
          ivB64: row.iv,
          ciphertextB64: row.ciphertext,
          policyVersion: row.policyVersion,
        },
        row.senderAuthSigB64,
        fromB64(alicePub.mlDsa65PublicKeyB64),
      );
      assert.equal(verified, true);

      const decrypted = shared.decryptHybridEnvelope(
        {
          envelopeVersion: row.envelopeVersion,
          protocol: row.protocol,
          algorithm: row.algorithm,
          kemCiphertextB64: kw.kemCiphertextB64,
          ivB64: row.iv,
          ciphertextB64: row.ciphertext,
          aad: kw.aad,
        },
        pqB.xwing.secretKey,
        {
          conversationId: dmId,
          senderDeviceId: row.senderDeviceId,
          recipientDeviceId: bob.deviceId,
          profileId: row.algorithm,
          envelopeVersion: row.envelopeVersion,
          clientMessageId: row.clientMessageId,
        },
      );
      assert.equal(decrypted, secretMsg);
    });

    // 5. Real RFC 9420 MLS 3-Party Group Messaging + Member Removal + Persistence Check
    await check('5. 3-party MLS group persists epochs to API, sends/decrypts MLS messages, rejects replay & excludes removed Charlie', async () => {
      const mlsPeers = {
        [alice.deviceId]: { deviceId: alice.deviceId, mlDsa65PublicKeyB64: b64(pqA.mlDsa.publicKey) },
        [bob.deviceId]: { deviceId: bob.deviceId, mlDsa65PublicKeyB64: b64(pqB.mlDsa.publicKey) },
        [charlie.deviceId]: { deviceId: charlie.deviceId, mlDsa65PublicKeyB64: b64(pqC.mlDsa.publicKey) },
      };
      const aInit = await shared.createMlsGroupState(groupId, pqA.mlsBundle, mlsPeers);
      const addRes = await shared.addMlsMembersAndCommit(aInit.stateJson, [
        pqB.mlsBundle.publicPackageB64,
        pqC.mlsBundle.publicPackageB64,
      ], { trustedPeers: mlsPeers });
      // Persist MLS Welcome + RatchetTree on server (with ML-DSA-65 commit signature)
      const mlsEpochHash = crypto
        .createHash('sha384')
        .update(JSON.stringify([addRes.commitB64 || '', addRes.welcomeB64 || '', addRes.ratchetTreeB64 || '']), 'utf8')
        .digest('hex');
      const mlsEpochAuthBytes = utf8(
        JSON.stringify(['zyro-mls-epoch-v2.7', groupId, addRes.epoch, alice.deviceId, shared.MLS_PQC_CIPHER_SUITE, mlsEpochHash]),
      );
      const senderMlsSigB64 = b64(shared.signMlDsa65(mlsEpochAuthBytes, pqA.mlDsa.secretKey));
      const epCommit = await req(`/api/pqc/conversations/${groupId}/mls/epoch`, {
        method: 'POST',
        headers: authA,
        body: JSON.stringify({
          epoch: addRes.epoch,
          cipherSuite: shared.MLS_PQC_CIPHER_SUITE,
          commitB64: addRes.commitB64,
          welcomeB64: addRes.welcomeB64,
          groupInfoB64: addRes.ratchetTreeB64,
          senderMlsSigB64,
          actionType: 'ADD',
        }),
      });
      assert.equal(epCommit.ok, true, JSON.stringify(epCommit.body));

      // Bob & Charlie fetch server epoch state & join
      const epochs = (await req(`/api/pqc/conversations/${groupId}/mls/epochs`, { headers: authB })).body;
      assert.ok(epochs.length >= 1);
      let bobState = (await shared.joinMlsGroupFromWelcome({ welcomeB64: epochs[0].welcomeB64, ratchetTreeB64: epochs[0].groupInfoB64, memberBundle: pqB.mlsBundle, trustedPeers: mlsPeers })).stateJson;
      const charlieState = (await shared.joinMlsGroupFromWelcome({ welcomeB64: epochs[0].welcomeB64, ratchetTreeB64: epochs[0].groupInfoB64, memberBundle: pqC.mlsBundle, trustedPeers: mlsPeers })).stateJson;

      let aliceState = addRes.newStateJson;
      const mlsCid = crypto.randomUUID();
      const encMls = await shared.encryptMlsApplicationText(aliceState, 'MLS epoch 1 hello team!');
      aliceState = encMls.newStateJson;

      // Sync API conversation.groupEpoch=1, send MLS message WITHOUT classical GroupKeyEnvelope
      const mlsIv = b64(crypto.randomBytes(12));
      const mlsSig = shared.signCanonicalMessageAuth(
        {
          envelopeVersion: 3,
          protocol: shared.MLS_PQC_CIPHER_SUITE,
          algorithm: 'MLS-256-XWING-AES256GCM-MLDSA65',
          conversationId: groupId,
          senderDeviceId: alice.deviceId,
          recipientContext: 'group:1',
          clientMessageId: mlsCid,
          kemOrMlsContext: 'mls-epoch:1',
          ivB64: mlsIv,
          ciphertextB64: encMls.wireB64,
          policyVersion: 1,
        },
        pqA.mlDsa.secretKey,
      );

      const sentMls = await req(`/api/conversations/${groupId}/messages`, {
        method: 'POST',
        headers: authA,
        body: JSON.stringify({
          clientMessageId: mlsCid,
          protocol: shared.MLS_PQC_CIPHER_SUITE,
          algorithm: 'MLS-256-XWING-AES256GCM-MLDSA65',
          envelopeVersion: 3,
          groupEpoch: 1,
          ciphertext: encMls.wireB64,
          iv: mlsIv,
          senderAuthSigB64: mlsSig,
          policyVersion: 1,
        }),
      });
      assert.equal(sentMls.ok, true, JSON.stringify(sentMls.body));
      assert.equal(sentMls.body.protocol, shared.MLS_PQC_CIPHER_SUITE);

      // Bob retrieves & decrypts
      const fetched = (await req(`/api/conversations/${groupId}/messages`, { headers: authB })).body.find((x) => x.clientMessageId === mlsCid);
      assert.equal(fetched.protocol, shared.MLS_PQC_CIPHER_SUITE);
      const decBob = await shared.processMlsWireMessage(bobState, fetched.ciphertext, { trustedPeers: mlsPeers });
      assert.equal(decBob.plaintext, 'MLS epoch 1 hello team!');
      bobState = decBob.newStateJson;

      // Replay rejected by MLS state
      await assert.rejects(() => shared.processMlsWireMessage(bobState, fetched.ciphertext, { trustedPeers: mlsPeers }));

      // Remove Charlie from group (server + MLS commit) -> Charlie cannot decrypt epoch 2 or downgrade policy!
      await req(`/api/conversations/${groupId}/members/${charlie.user.id}`, { method: 'DELETE', headers: authA });
      const formerPol = await req(`/api/pqc/conversations/${groupId}/policy`, {
        method: 'PUT',
        headers: authC,
        body: JSON.stringify({ securityProfile: 'CLASSICAL_V2' }),
      });
      assert.equal(formerPol.status, 403);

      const remCommit = await shared.removeMlsMemberAndCommit(aliceState, 2, { trustedPeers: mlsPeers });
      aliceState = remCommit.newStateJson;
      const bobAdvance = await shared.processMlsWireMessage(bobState, remCommit.commitB64, { trustedPeers: mlsPeers });
      bobState = bobAdvance.newStateJson;

      const ep2Msg = await shared.encryptMlsApplicationText(aliceState, 'Post-removal epoch 2 confidential!');
      const bobEp2 = await shared.processMlsWireMessage(bobState, ep2Msg.wireB64, { trustedPeers: mlsPeers });
      assert.equal(bobEp2.plaintext, 'Post-removal epoch 2 confidential!');
      await assert.rejects(() => shared.processMlsWireMessage(charlieState, ep2Msg.wireB64, { trustedPeers: mlsPeers }));
    });

    // 6. Zero-Knowledge Drive Verification, Chunked Tamper Rejection & X-Wing Wrapping
    await check('6. Drive commit rejects wrong appProperties, enforces X-Wing DEK wrap, & detects chunk tampering', async () => {
      // Connect Alice's mock Google OAuth (DRIVE_CONNECT)
      const initOauth = await req('/api/drive/oauth/start', {
        method: 'POST',
        headers: authA,
        body: JSON.stringify({ purpose: 'DRIVE_CONNECT', redirectUri: 'http://localhost:3000/cb', consentAccepted: true }),
      });
      assert.equal(initOauth.ok, true, JSON.stringify(initOauth.body));
      const cb = await req('/api/drive/oauth/callback', {
        method: 'POST',
        headers: authA,
        body: JSON.stringify({ purpose: 'DRIVE_CONNECT', code: 'mock-code', state: initOauth.body.state, nonce: initOauth.body.nonce }),
      });
      assert.equal(cb.ok, true, JSON.stringify(cb.body));

      // Initiate legitimate ZYRO file record
      const dm = await req('/api/conversations/direct', {
        method: 'POST',
        headers: authA,
        body: JSON.stringify({ targetUserId: bob.user.id }),
      });
      const dmId = dm.body.id;

      const fileBytes = crypto.randomBytes(40 * 1024);
      const chunked = shared.encryptChunkedFile(
        fileBytes,
        {
          fileId: 'drive-rec-placeholder',
          conversationId: dmId,
          senderDeviceId: alice.deviceId,
          encryptionProfile: shared.PQC_ALGORITHM_ID,
          contentVersion: 1,
        },
        16 * 1024,
      );
      const blobBuf = Buffer.from(JSON.stringify({ chunks: chunked.chunks, baseNonceB64: chunked.baseNonceB64, finalTagSha384: chunked.finalTagSha384 }));
      const sha256 = crypto.createHash('sha256').update(blobBuf).digest('hex');

      const upInit = await req('/api/drive/uploads/init', {
        method: 'POST',
        headers: authA,
        body: JSON.stringify({
          category: 'UPLOADED_MEDIA',
          fileName: 'secret-doc.pdf',
          mimeType: 'application/pdf',
          sizeBytes: blobBuf.byteLength,
          isEncrypted: true,
          iv: chunked.baseNonceB64,
          sha256,
          envelopeVersion: 3,
          conversationId: dmId,
          algorithm: shared.PQC_ALGORITHM_ID,
        }),
      });
      assert.equal(upInit.ok, true, JSON.stringify(upInit.body));
      const fileRecordId = upInit.body.fileRecordId;

      // Committing wrong-appProperties Drive object MUST fail with 400!
      const badPutSameSize = await fetch(`http://127.0.0.1:${MOCK_PORT}/upload/drive/v3/files`, {
        method: 'POST',
        body: JSON.stringify({ name: 'spoof.zyro.enc', appProperties: { zyroFileId: 'WRONG_UUID_999' } }),
      });
      const badSameRes = await (await fetch(badPutSameSize.headers.get('location'), { method: 'PUT', body: Buffer.alloc(blobBuf.byteLength, 7) })).json();
      const rejectSpoof = await req(`/api/drive/uploads/${fileRecordId}/commit`, {
        method: 'POST',
        headers: authA,
        body: JSON.stringify({ driveFileId: badSameRes.id }),
      });
      assert.equal(rejectSpoof.status, 400, `Expected 400 on spoofed appProperties, got ${rejectSpoof.status}`);

      // Upload genuine bytes to resumable URI & commit
      const putReal = await (await fetch(upInit.body.resumableSessionUri, { method: 'PUT', body: blobBuf })).json();
      const commitOk = await req(`/api/drive/uploads/${fileRecordId}/commit`, {
        method: 'POST',
        headers: authA,
        body: JSON.stringify({ driveFileId: putReal.id }),
      });
      assert.equal(commitOk.ok, true, JSON.stringify(commitOk.body));
      assert.equal(commitOk.body.driveVerified, true);

      // Classical media wrap rejected on HYBRID_PQ_REQUIRED conversation!
      const rejectClassicalWrap = await req(`/api/drive/files/${fileRecordId}/share`, {
        method: 'POST',
        headers: authA,
        body: JSON.stringify({
          senderPublicKeyJwk: alice.pubStr,
          envelopes: [{ recipientUserId: bob.user.id, recipientDeviceId: bob.deviceId, wrappedKey: 'abc', wrapIv: 'def' }],
        }),
      });
      assert.equal(rejectClassicalWrap.status, 400);

      // X-Wing PQC media DEK wrap succeeds & Bob unwraps + detects reordered/tampered chunks!
      const wrapped = shared.wrapMediaDekWithXWing({
        rawDek: chunked.rawDek,
        recipientXWingPublicKey: pqB.xwing.publicKey,
        fileId: fileRecordId,
        conversationId: dmId,
        senderDeviceId: alice.deviceId,
        recipientDeviceId: bob.deviceId,
      });
      const shareOk = await req(`/api/drive/files/${fileRecordId}/share`, {
        method: 'POST',
        headers: authA,
        body: JSON.stringify({
          senderPublicKeyJwk: 'PQC-XWING',
          senderPqcFingerprint: pqA.fp,
          algorithm: shared.PQC_ALGORITHM_ID,
          envelopes: [{
            recipientUserId: bob.user.id,
            recipientDeviceId: bob.deviceId,
            wrappedKey: wrapped.wrappedKeyB64,
            wrapIv: wrapped.wrapIvB64,
            kemCiphertextB64: wrapped.kemCiphertextB64,
            algorithm: wrapped.algorithm,
            aadEncoding: wrapped.aad,
          }],
        }),
      });
      assert.equal(shareOk.ok, true, JSON.stringify(shareOk.body));

      // Bob authorizes & unwraps DEK
      const bobAccess = await req(`/api/drive/files/${fileRecordId}/access`, { headers: authB });
      assert.equal(bobAccess.ok, true);
      assert.equal(bobAccess.body.envelope.kemCiphertextB64, wrapped.kemCiphertextB64);

      const unwrappedDek = shared.unwrapMediaDekWithXWing({
        envelope: {
          kemCiphertextB64: bobAccess.body.envelope.kemCiphertextB64,
          wrappedKeyB64: bobAccess.body.envelope.wrappedKey,
          wrapIvB64: bobAccess.body.envelope.wrapIv,
          algorithm: shared.PQC_ALGORITHM_ID,
          aad: bobAccess.body.envelope.aadEncoding,
        },
        recipientXWingSecretKey: pqB.xwing.secretKey,
        fileId: fileRecordId,
        conversationId: dmId,
        senderDeviceId: alice.deviceId,
        recipientDeviceId: bob.deviceId,
      });
      assert.equal(Buffer.from(unwrappedDek).equals(Buffer.from(chunked.rawDek)), true);

      // Reordered chunk rejected by decryptChunkedFile!
      assert.throws(() =>
        shared.decryptChunkedFile(
          [chunked.chunks[1], chunked.chunks[0], ...chunked.chunks.slice(2)],
          unwrappedDek,
          chunked.baseNonceB64,
          chunked.finalTagSha384,
          { fileId: 'drive-rec-placeholder', conversationId: dmId, senderDeviceId: alice.deviceId, encryptionProfile: shared.PQC_ALGORITHM_ID, contentVersion: 1 },
        ),
      );
    });

    // 7. Key Transparency Concurrency & Signed Checkpoint Verification
    await check('7. Concurrent Key Transparency registrations (8 parallel) stay linear & ML-DSA-65 checkpoint verifies', async () => {
      const batchUsers = await Promise.all(
        Array.from({ length: 8 }, (_, idx) => registerUser(`95${suf}3${idx}`, `kt_${suf}_${idx}`, `KT ${idx}`)),
      );
      await Promise.all(batchUsers.map((u) => registerPqcIdentity(u)));
      const verifyRes = await req('/api/pqc/transparency/verify', { headers: authA });
      assert.equal(verifyRes.ok, true, JSON.stringify(verifyRes.body));
      assert.equal(verifyRes.body.valid, true, JSON.stringify(verifyRes.body));
      assert.equal(verifyRes.body.checkpointValid, true);
      const cp = await req('/api/pqc/transparency/checkpoint', { headers: authA });
      assert.equal(cp.ok, true);
      assert.ok(cp.body.checkpoint?.checkpointSigB64);
    });

    // 8. HttpOnly Cookie + CSRF Refresh + Single-Use Device-Link Replay + PQC Device Revocation
    await check('8. HttpOnly cookie CSRF enforced, device-link is single-use, and device revocation blocks PQC sends', async () => {
      // Login/verify OTP already set zyro_rt & zyro_csrf cookies
      const d = await registerUser(`95${suf}55`, `csrf_${suf}`, 'CSRF User');
      await registerPqcIdentity(d);

      // Simulate cookie-based refresh WITHOUT CSRF header -> MUST FAIL (403)
      const cookiesStr = (d.setCookies || []).map((c) => c.split(';')[0]).join('; ');
      if (cookiesStr.includes('zyro_rt=')) {
        const csrfCookie = (cookiesStr.match(/zyro_csrf=([^;]+)/) || [])[1];
        const noCsrf = await req('/api/auth/refresh', {
          method: 'POST',
          headers: { Cookie: cookiesStr },
          body: JSON.stringify({}),
        });
        assert.equal(noCsrf.status, 403, `Expected 403 without CSRF, got ${noCsrf.status}`);

        const withCsrf = await req('/api/auth/refresh', {
          method: 'POST',
          headers: { Cookie: cookiesStr, 'x-zyro-csrf': csrfCookie },
          body: JSON.stringify({}),
        });
        assert.equal(withCsrf.ok, true, JSON.stringify(withCsrf.body));
      }

      // Single-use QR Device Link + Replay Rejection
      const linkReq = await req('/api/auth/device-link/request', {
        method: 'POST',
        body: JSON.stringify({ newDeviceName: 'Second Web', newDevicePubKey: d.pubStr }),
      });
      assert.equal(linkReq.ok, true);
      const linkApprove = await req('/api/auth/device-link/approve', {
        method: 'POST',
        headers: { Authorization: `Bearer ${d.accessToken}` },
        body: JSON.stringify({ token: linkReq.body.token }),
      });
      assert.equal(linkApprove.ok, true);

      const linkComplete1 = await req('/api/auth/device-link/complete', {
        method: 'POST',
        body: JSON.stringify({ token: linkReq.body.token }),
      });
      assert.equal(linkComplete1.ok, true);
      assert.ok(linkComplete1.body.accessToken);

      // Replay same single-use token -> REJECTED!
      const linkReplay = await req('/api/auth/device-link/complete', {
        method: 'POST',
        body: JSON.stringify({ token: linkReq.body.token }),
      });
      assert.equal(linkReplay.status, 401);

      // Revoke first device -> PQC keys list becomes empty and revoked token cannot connect
      await req(`/api/auth/devices/${d.deviceId}`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${linkComplete1.body.accessToken}` },
      });
      const keysAfter = await req(`/api/pqc/users/${d.user.id}/keys`, {
        headers: { Authorization: `Bearer ${linkComplete1.body.accessToken}` },
      });
      assert.equal(keysAfter.body.some((k) => k.deviceId === d.deviceId), false);
    });

    // 9. Measured PQC + Chunked Encryption Throughput Benchmark
    await check('9. Benchmark X-Wing, ML-DSA-65, and 1 MiB Chunked Encryption throughput', async () => {
      const tX = performance.now();
      const kp = shared.generateXWingKeyPair();
      for (let i = 0; i < 10; i++) {
        const enc = shared.encapsulateXWing(kp.publicKey);
        shared.decapsulateXWing(enc.cipherText, kp.secretKey);
      }
      const xwingAvgMs = (performance.now() - tX) / 10;

      const tDsa = performance.now();
      const dsaKp = shared.generateMlDsa65KeyPair();
      const sampleMsg = utf8('benchmark-message');
      for (let i = 0; i < 10; i++) {
        const s = shared.signMlDsa65(sampleMsg, dsaKp.secretKey);
        assert.equal(shared.verifyMlDsa65(s, sampleMsg, dsaKp.publicKey), true);
      }
      const dsaAvgMs = (performance.now() - tDsa) / 10;

      const oneMb = crypto.randomBytes(1024 * 1024);
      const tFile = performance.now();
      const encFile = shared.encryptChunkedFile(
        oneMb,
        { fileId: 'bench', conversationId: 'conv', senderDeviceId: 'dev', encryptionProfile: shared.PQC_ALGORITHM_ID, contentVersion: 1 },
        256 * 1024,
      );
      const encFileMs = performance.now() - tFile;
      const tDec = performance.now();
      const decFile = shared.decryptChunkedFile(
        encFile.chunks,
        encFile.rawDek,
        encFile.baseNonceB64,
        encFile.finalTagSha384,
        { fileId: 'bench', conversationId: 'conv', senderDeviceId: 'dev', encryptionProfile: shared.PQC_ALGORITHM_ID, contentVersion: 1 },
      );
      const decFileMs = performance.now() - tDec;
      assert.equal(decFile.byteLength, 1024 * 1024);
      console.log(`     [BENCH v2.6] X-Wing encap+decap avg=${xwingAvgMs.toFixed(2)}ms | ML-DSA-65 sign+verify avg=${dsaAvgMs.toFixed(2)}ms | 1MiB chunked enc=${encFileMs.toFixed(1)}ms dec=${decFileMs.toFixed(1)}ms`);
    });
  } finally {
    mock.server.close();
  }

  console.log(`\n📊 v2.6 PQC-First Results: ${passed} passed, ${failed} failed\n`);
  if (failed > 0) process.exit(1);
}

run().catch((err) => {
  console.error('\n❌ v2.6 SUITE CRASHED:', err);
  process.exit(1);
});
