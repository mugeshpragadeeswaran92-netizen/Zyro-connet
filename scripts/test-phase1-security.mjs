/**
 * ZYRO Connect v0.2 — Phase 1 Critical Security Regression & Verification Suite
 * Tests live NestJS API + PostgreSQL + Redis + Socket.IO WebSocket gateway.
 */
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { io } = require('../apps/web/node_modules/socket.io-client');

const subtle = crypto.webcrypto.subtle;
const API = process.env.API_URL || 'http://localhost:4000';
const ALLOWED_ORIGIN = process.env.ALLOWED_TEST_ORIGIN || 'http://localhost:3000';
const DISALLOWED_ORIGIN = 'https://evil-attacker.example';

const b64 = (buf) => Buffer.from(buf).toString('base64');
const fromB64 = (s) => new Uint8Array(Buffer.from(s, 'base64'));

// --- Web Crypto helpers matching apps/web/src/lib/e2ee.ts ---
async function genKeyPair() {
  const pair = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const pubJwk = await subtle.exportKey('jwk', pair.publicKey);
  const privJwk = await subtle.exportKey('jwk', pair.privateKey);
  return { pair, pubJwk, privJwk, pubStr: JSON.stringify(pubJwk) };
}

async function deriveAes(myPriv, peerPubStr, saltText, infoText) {
  const peerPub = await subtle.importKey('jwk', JSON.parse(peerPubStr), { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const bits = await subtle.deriveBits({ name: 'ECDH', public: peerPub }, myPriv, 256);
  const hkdf = await subtle.importKey('raw', bits, 'HKDF', false, ['deriveKey']);
  const enc = new TextEncoder();
  return subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: enc.encode(saltText), info: enc.encode(infoText) },
    hkdf,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

// --- RFC 6238 TOTP helper matching apps/api/src/common/totp.ts ---
const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function base32Decode(str) {
  const s = str.toUpperCase().replace(/=+$/, '');
  let bits = 0, val = 0;
  const out = [];
  for (const ch of s) {
    val = (val << 5) | BASE32.indexOf(ch);
    bits += 5;
    if (bits >= 8) {
      out.push((val >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}
function totp(secret, tsMs = Date.now()) {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(tsMs / 1000 / 30)));
  const h = crypto.createHmac('sha1', base32Decode(secret)).update(counter).digest();
  const off = h[h.length - 1] & 0x0f;
  const code =
    ((h[off] & 0x7f) << 24) | ((h[off + 1] & 0xff) << 16) | ((h[off + 2] & 0xff) << 8) | (h[off + 3] & 0xff);
  return String(code % 1_000_000).padStart(6, '0');
}

async function req(path, opts = {}) {
  const res = await fetch(`${API}${path}`, {
    ...opts,
    headers: { 'Content-Type': 'application/json', ...(opts.headers || {}) },
  });
  const body = await res.json().catch(() => ({}));
  return { status: res.status, ok: res.ok, body };
}

async function registerUser(phone, username, displayName, kp) {
  const r1 = await req('/api/auth/otp/request', {
    method: 'POST',
    body: JSON.stringify({ countryCode: '+91', phone }),
  });
  assert.equal(r1.ok, true, `OTP request failed: ${JSON.stringify(r1.body)}`);
  const r2 = await req('/api/auth/otp/verify', {
    method: 'POST',
    body: JSON.stringify({
      countryCode: '+91',
      phone,
      otp: r1.body.devOtpCode,
      username,
      displayName,
      deviceName: `${username} Device`,
      deviceType: 'WEB',
      identityKeyPub: kp.pubStr,
    }),
  });
  assert.equal(r2.ok, true, `OTP verify failed: ${JSON.stringify(r2.body)}`);
  return r2.body;
}

function connectWs(token, origin = ALLOWED_ORIGIN) {
  return new Promise((resolve, reject) => {
    const socket = io(API, {
      auth: { token },
      extraHeaders: origin ? { Origin: origin } : {},
      transports: ['websocket'],
      reconnection: false,
      timeout: 4000,
    });
    const timer = setTimeout(() => {
      socket.close();
      reject(new Error('WS connection timed out'));
    }, 4500);
    socket.on('connect', () => {
      clearTimeout(timer);
      resolve(socket);
    });
    socket.on('connect_error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
  });
}

function emitAck(socket, event, payload) {
  return new Promise((resolve) => {
    socket.emit(event, payload, (ack) => resolve(ack));
  });
}

async function run() {
  let passed = 0;
  const failed = [];
  async function check(name, fn) {
    try {
      await fn();
      passed++;
      console.log(`  PASS  ${name}`);
    } catch (err) {
      failed.push({ name, err });
      console.error(`  FAIL  ${name}\n        -> ${err.message}`);
    }
  }

  const suffix = String(Date.now()).slice(-6);
  const aliceKp = await genKeyPair();
  const bobKp = await genKeyPair();
  const charlieKp = await genKeyPair();
  const malloryKp = await genKeyPair();

  let alice, bob, charlie, mallory;
  let dmConvId, groupConvId, callId, dmMsgId;

  console.log(`\n=== ZYRO Connect v0.2 Phase 1 Security Regression Suite (${API}) ===\n`);

  await check('Production startup refuses to boot when required secrets are missing', async () => {
    const exitCode = await new Promise((resolve) => {
      const proc = spawn(process.execPath, ['apps/api/dist/main.js'], {
        env: { PATH: process.env.PATH, NODE_ENV: 'production' },
        stdio: 'pipe',
      });
      proc.on('exit', (code) => resolve(code));
    });
    assert.notEqual(exitCode, 0, 'Production API MUST exit non-zero when secrets are missing');
  });

  await check('Production seed refuses default/missing admin credentials when ALLOW_ADMIN_BOOTSTRAP=true', async () => {
    const exitCode = await new Promise((resolve) => {
      const proc = spawn(
        process.execPath,
        ['-r', 'ts-node/register', 'prisma/seed.ts'],
        {
          cwd: new URL('../apps/api', import.meta.url).pathname,
          env: {
            PATH: process.env.PATH,
            NODE_ENV: 'production',
            ALLOW_ADMIN_BOOTSTRAP: 'true',
            SEED_ADMIN_EMAIL: 'admin@zyroconnect.local',
            SEED_ADMIN_PASSWORD: 'ZyroAdmin!Dev2026ChangeMe',
          },
          stdio: 'pipe',
        },
      );
      proc.on('exit', (code) => resolve(code));
    });
    assert.notEqual(exitCode, 0, 'Production seed MUST reject .local email / weak default password');
  });

  await check('Register 4 independent users (Alice, Bob, Charlie, Mallory)', async () => {
    alice = await registerUser(`91${suffix}01`, `alice_${suffix}`, 'Alice', aliceKp);
    bob = await registerUser(`91${suffix}02`, `bob_${suffix}`, 'Bob', bobKp);
    charlie = await registerUser(`91${suffix}03`, `charlie_${suffix}`, 'Charlie', charlieKp);
    mallory = await registerUser(`91${suffix}04`, `mallory_${suffix}`, 'Mallory', malloryKp);
    assert.ok(alice.accessToken && bob.accessToken && charlie.accessToken && mallory.accessToken);
  });

  const authA = { Authorization: `Bearer ${alice.accessToken}` };
  const authB = { Authorization: `Bearer ${bob.accessToken}` };
  const authC = { Authorization: `Bearer ${charlie.accessToken}` };
  const authM = { Authorization: `Bearer ${mallory.accessToken}` };

  await check('Reject uploading private JWK parameter "d" to device key endpoint (400)', async () => {
    const bad = await req('/api/users/me/device-key', {
      method: 'PUT',
      headers: authA,
      body: JSON.stringify({ identityKeyPub: JSON.stringify(aliceKp.privJwk) }),
    });
    assert.equal(bad.status, 400);
  });

  await check('Create direct 1:1 conversation (Alice <-> Bob)', async () => {
    const res = await req('/api/conversations/direct', {
      method: 'POST',
      headers: authA,
      body: JSON.stringify({ targetUserId: bob.user.id }),
    });
    assert.equal(res.ok, true);
    dmConvId = res.body.id;
  });

  await check('Private DIRECT conversation rejects plaintextContent (400)', async () => {
    const res = await req(`/api/conversations/${dmConvId}/messages`, {
      method: 'POST',
      headers: authA,
      body: JSON.stringify({
        clientMessageId: crypto.randomUUID(),
        plaintextContent: 'leaked plaintext',
        isEncrypted: false,
      }),
    });
    assert.equal(res.status, 400);
  });

  await check('Private DIRECT conversation rejects isEncrypted=false even with ciphertext (400)', async () => {
    const res = await req(`/api/conversations/${dmConvId}/messages`, {
      method: 'POST',
      headers: authA,
      body: JSON.stringify({
        clientMessageId: crypto.randomUUID(),
        ciphertext: 'ZmFrZQ==',
        iv: 'ZmFrZWl2',
        isEncrypted: false,
      }),
    });
    assert.equal(res.status, 400);
  });

  await check('Private DIRECT conversation rejects plaintextContent alongside ciphertext (400)', async () => {
    const res = await req(`/api/conversations/${dmConvId}/messages`, {
      method: 'POST',
      headers: authA,
      body: JSON.stringify({
        clientMessageId: crypto.randomUUID(),
        ciphertext: 'ZmFrZQ==',
        iv: 'ZmFrZWl2',
        isEncrypted: true,
        protocol: 'e2ee-ecdh-p256-aes256gcm-v1',
        plaintextContent: 'sneaky plaintext',
      }),
    });
    assert.equal(res.status, 400);
  });

  await check('Two users exchange real ECDH P-256 + AES-256-GCM encrypted DM (server stores ciphertext only)', async () => {
    const msg = `Confidential DM ${suffix}`;
    const keyA = await deriveAes(aliceKp.pair.privateKey, bobKp.pubStr, `zyro-connect:${dmConvId}`, 'zyro-dm-aes256gcm-v1');
    const iv = crypto.randomBytes(12);
    const ct = await subtle.encrypt({ name: 'AES-GCM', iv }, keyA, new TextEncoder().encode(msg));
    const send = await req(`/api/conversations/${dmConvId}/messages`, {
      method: 'POST',
      headers: authA,
      body: JSON.stringify({
        clientMessageId: crypto.randomUUID(),
        ciphertext: b64(ct),
        iv: b64(iv),
        protocol: 'e2ee-ecdh-p256-aes256gcm-v1',
      }),
    });
    assert.equal(send.ok, true);
    dmMsgId = send.body.id;
    assert.equal(send.body.isEncrypted, true);
    assert.equal(send.body.plaintextContent, null);
    assert.ok(!send.body.ciphertext.includes('Confidential'));

    const listB = await req(`/api/conversations/${dmConvId}/messages`, { headers: authB });
    const stored = listB.body.find((m) => m.id === dmMsgId);
    const keyB = await deriveAes(bobKp.pair.privateKey, aliceKp.pubStr, `zyro-connect:${dmConvId}`, 'zyro-dm-aes256gcm-v1');
    const plain = await subtle.decrypt({ name: 'AES-GCM', iv: fromB64(stored.iv) }, keyB, fromB64(stored.ciphertext));
    assert.equal(new TextDecoder().decode(plain), msg);
  });

  await check('Unauthorized user (Mallory) cannot read Alice-Bob private messages (403)', async () => {
    const res = await req(`/api/conversations/${dmConvId}/messages`, { headers: authM });
    assert.equal(res.status, 403);
  });

  await check('Create 3-user group (Alice, Bob, Charlie) and reject legacy zyro-group-envelope-v1 (400)', async () => {
    const grp = await req('/api/conversations/group', {
      method: 'POST',
      headers: authA,
      body: JSON.stringify({ title: `SecGroup ${suffix}`, memberIds: [bob.user.id, charlie.user.id] }),
    });
    assert.equal(grp.ok, true);
    assert.equal(grp.body.groupEpoch, 1);
    groupConvId = grp.body.id;

    const legacy = await req(`/api/conversations/${groupConvId}/messages`, {
      method: 'POST',
      headers: authA,
      body: JSON.stringify({
        clientMessageId: crypto.randomUUID(),
        ciphertext: 'ZmFrZQ==',
        iv: 'ZmFrZWl2',
        protocol: 'zyro-group-envelope-v1',
      }),
    });
    assert.equal(legacy.status, 400, 'Legacy conversation-ID-derived protocol MUST be rejected');

    const plainGrp = await req(`/api/conversations/${groupConvId}/messages`, {
      method: 'POST',
      headers: authA,
      body: JSON.stringify({
        clientMessageId: crypto.randomUUID(),
        plaintextContent: 'group plaintext forbidden',
      }),
    });
    assert.equal(plainGrp.status, 400, 'Group plaintextContent MUST be rejected');
  });

  await check('3 users exchange e2ee-sender-key-v1 group message with epoch key rotation on removal', async () => {
    // Epoch 1: Alice generates CSPRNG 32-byte sender key and wraps for Alice, Bob, Charlie
    const rawKey1 = crypto.randomBytes(32);
    const recipients1 = [
      { userId: alice.user.id, deviceId: alice.deviceId, pub: aliceKp.pubStr },
      { userId: bob.user.id, deviceId: bob.deviceId, pub: bobKp.pubStr },
      { userId: charlie.user.id, deviceId: charlie.deviceId, pub: charlieKp.pubStr },
    ];
    const envelopes1 = [];
    for (const r of recipients1) {
      const wk = await deriveAes(aliceKp.pair.privateKey, r.pub, `zyro-group-wrap:${groupConvId}:epoch:1`, 'zyro-sender-key-wrap-v1');
      const wiv = crypto.randomBytes(12);
      const wct = await subtle.encrypt({ name: 'AES-GCM', iv: wiv }, wk, rawKey1);
      envelopes1.push({ recipientUserId: r.userId, recipientDeviceId: r.deviceId, wrappedKey: b64(wct), wrapIv: b64(wiv) });
    }
    const dist1 = await req(`/api/conversations/${groupConvId}/keys/distribute`, {
      method: 'POST',
      headers: authA,
      body: JSON.stringify({ epoch: 1, senderPublicKeyJwk: aliceKp.pubStr, envelopes: envelopes1 }),
    });
    assert.equal(dist1.ok, true);
    assert.equal(dist1.body.storedCount, 3);

    // Send group message in epoch 1
    const gKey1 = await subtle.importKey('raw', rawKey1, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
    const msg1 = `Group secret epoch 1 ${suffix}`;
    const iv1 = crypto.randomBytes(12);
    const ct1 = await subtle.encrypt({ name: 'AES-GCM', iv: iv1 }, gKey1, new TextEncoder().encode(msg1));
    const sent1 = await req(`/api/conversations/${groupConvId}/messages`, {
      method: 'POST',
      headers: authA,
      body: JSON.stringify({
        clientMessageId: crypto.randomUUID(),
        protocol: 'e2ee-sender-key-v1',
        groupEpoch: 1,
        ciphertext: b64(ct1),
        iv: b64(iv1),
      }),
    });
    assert.equal(sent1.ok, true);
    assert.equal(sent1.body.plaintextContent, null);

    // Charlie unwraps epoch 1 sender key and decrypts msg1
    const cKeys = await req(`/api/conversations/${groupConvId}/keys?epoch=1`, { headers: authC });
    assert.equal(cKeys.ok, true);
    const envC = cKeys.body.envelopes[0];
    const unwrapKeyC = await deriveAes(charlieKp.pair.privateKey, envC.senderPublicKeyJwk, `zyro-group-wrap:${groupConvId}:epoch:1`, 'zyro-sender-key-wrap-v1');
    const rawC = await subtle.decrypt({ name: 'AES-GCM', iv: fromB64(envC.wrapIv) }, unwrapKeyC, fromB64(envC.wrappedKey));
    const gKeyC = await subtle.importKey('raw', rawC, { name: 'AES-GCM' }, false, ['decrypt']);
    const plainC = await subtle.decrypt({ name: 'AES-GCM', iv: iv1 }, gKeyC, ct1);
    assert.equal(new TextDecoder().decode(plainC), msg1);

    // Remove Charlie -> epoch MUST bump to 2
    const rem = await req(`/api/conversations/${groupConvId}/members/${charlie.user.id}`, {
      method: 'DELETE',
      headers: authA,
    });
    assert.equal(rem.ok, true);
    assert.equal(rem.body.groupEpoch, 2);

    // Attempt to distribute epoch 2 key to removed Charlie -> MUST fail (403)
    const badDist = await req(`/api/conversations/${groupConvId}/keys/distribute`, {
      method: 'POST',
      headers: authA,
      body: JSON.stringify({
        epoch: 2,
        senderPublicKeyJwk: aliceKp.pubStr,
        envelopes: [{ recipientUserId: charlie.user.id, recipientDeviceId: charlie.deviceId, wrappedKey: 'AA==', wrapIv: 'AA==' }],
      }),
    });
    assert.equal(badDist.status, 403, 'Removed member must NOT receive new epoch keys');

    // Charlie cannot fetch epoch 2 keys or messages
    const cKeys2 = await req(`/api/conversations/${groupConvId}/keys?epoch=2`, { headers: authC });
    assert.equal(cKeys2.status, 403);
    const cMsgs2 = await req(`/api/conversations/${groupConvId}/messages`, { headers: authC });
    assert.equal(cMsgs2.status, 403);
  });

  await check('WebSocket rejects disallowed CORS origin', async () => {
    let rejected = false;
    try {
      const s = await connectWs(alice.accessToken, DISALLOWED_ORIGIN);
      s.close();
    } catch {
      rejected = true;
    }
    assert.equal(rejected, true, 'WebSocket MUST reject origin outside CORS_ORIGINS allowlist');
  });

  let wsA, wsB, wsM;
  await check('WebSocket authorizes typing events & rejects non-members', async () => {
    wsA = await connectWs(alice.accessToken);
    wsB = await connectWs(bob.accessToken);
    wsM = await connectWs(mallory.accessToken);

    const okTyping = await emitAck(wsA, 'typing:start', { conversationId: dmConvId });
    assert.equal(okTyping.ok, true);

    const badTypingStart = await emitAck(wsM, 'typing:start', { conversationId: dmConvId });
    assert.equal(badTypingStart.ok, false, 'Non-member typing:start MUST be rejected');

    const badTypingStop = await emitAck(wsM, 'typing:stop', { conversationId: dmConvId });
    assert.equal(badTypingStop.ok, false, 'Non-member typing:stop MUST be rejected');
  });

  await check('WebSocket call signaling enforces participant membership on answer, ice, reject, and end', async () => {
    const init = await emitAck(wsA, 'call:initiate', { conversationId: dmConvId, callType: 'VOICE', offer: { sdp: 'fake' } });
    assert.equal(init.ok, true);
    callId = init.call.id;

    // Mallory (non-member) tries every signaling event -> ALL MUST FAIL
    const mAnswer = await emitAck(wsM, 'call:answer', { callId, targetUserId: alice.user.id, answer: { sdp: 'evil' } });
    assert.equal(mAnswer.ok, false, 'Non-participant call:answer MUST fail');

    const mIce = await emitAck(wsM, 'call:ice', { callId, targetUserId: alice.user.id, candidate: { candidate: 'evil' } });
    assert.equal(mIce.ok, false, 'Non-participant call:ice MUST fail');

    const mReject = await emitAck(wsM, 'call:reject', { callId, targetUserId: alice.user.id });
    assert.equal(mReject.ok, false, 'Non-participant call:reject MUST fail');

    const mEnd = await emitAck(wsM, 'call:end', { callId, conversationId: dmConvId });
    assert.equal(mEnd.ok, false, 'Non-participant call:end MUST fail');

    // Authorized member (Bob) tries forwarding ICE to Mallory (non-member) -> MUST FAIL
    const bIceToM = await emitAck(wsB, 'call:ice', { callId, targetUserId: mallory.user.id, candidate: { candidate: 'leak' } });
    assert.equal(bIceToM.ok, false, 'ICE forwarding to non-member targetUserId MUST fail');

    // Authorized member (Bob) answers, sends ICE to Alice, and ends call -> SUCCEEDS
    const bAnswer = await emitAck(wsB, 'call:answer', { callId, targetUserId: alice.user.id, answer: { sdp: 'valid' } });
    assert.equal(bAnswer.ok, true);

    const bIce = await emitAck(wsB, 'call:ice', { callId, targetUserId: alice.user.id, candidate: { candidate: 'valid' } });
    assert.equal(bIce.ok, true);

    const bEnd = await emitAck(wsB, 'call:end', { callId });
    assert.equal(bEnd.ok, true);

    wsA.close();
    wsB.close();
    wsM.close();
  });

  await check('Admin MFA enrollment, TOTP replay rejection, backup codes, and RBAC enforcement', async () => {
    const adminEmail = process.env.SEED_ADMIN_EMAIL || 'admin@zyroconnect.local';
    const adminPassword = process.env.SEED_ADMIN_PASSWORD;
    assert.ok(adminPassword, 'SEED_ADMIN_PASSWORD must be provided in env for test run');

    // Standard user blocked from /api/admin/metrics
    const userDenied = await req('/api/admin/metrics', { headers: authA });
    assert.equal(userDenied.status, 403);

    // First admin login returns mfaSetupRequired (NOT accessToken!)
    const l1 = await req('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email: adminEmail, password: adminPassword }),
    });
    assert.equal(l1.ok, true);
    assert.equal(l1.body.accessToken, undefined, 'Admin without MFA MUST NOT receive an accessToken');
    assert.equal(l1.body.mfaSetupRequired, true);

    // Scoped setup token cannot access /api/admin/metrics or /api/users/me
    const scopeBlocked = await req('/api/admin/metrics', {
      headers: { Authorization: `Bearer ${l1.body.mfaSetupToken}` },
    });
    assert.equal(scopeBlocked.status, 401);

    // Setup + enable MFA
    const setup = await req('/api/auth/mfa/setup', {
      method: 'POST',
      body: JSON.stringify({ mfaSetupToken: l1.body.mfaSetupToken }),
    });
    assert.equal(setup.ok, true);
    const code1 = totp(setup.body.secret);
    const enabled = await req('/api/auth/mfa/enable', {
      method: 'POST',
      body: JSON.stringify({ mfaSetupToken: l1.body.mfaSetupToken, totpCode: code1 }),
    });
    assert.equal(enabled.ok, true);
    assert.equal(enabled.body.mfaEnabled, true);
    assert.equal(enabled.body.backupCodes.length, 8);

    // Now access /api/admin/metrics with MFA-verified token -> 200
    const metrics = await req('/api/admin/metrics', {
      headers: { Authorization: `Bearer ${enabled.body.accessToken}` },
    });
    assert.equal(metrics.status, 200);

    // Subsequent login requires MFA challenge
    const l2 = await req('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email: adminEmail, password: adminPassword }),
    });
    assert.equal(l2.body.mfaRequired, true);
    assert.equal(l2.body.accessToken, undefined);

    // Replaying the exact same TOTP code within the same window -> 401
    const replay = await req('/api/auth/mfa/verify', {
      method: 'POST',
      body: JSON.stringify({ mfaChallengeToken: l2.body.mfaChallengeToken, totpCode: code1 }),
    });
    assert.equal(replay.status, 401, 'Reused TOTP code MUST be rejected');

    // One-time backup code works once, fails on second use
    const backup = enabled.body.backupCodes[0];
    const bOk = await req('/api/auth/mfa/verify', {
      method: 'POST',
      body: JSON.stringify({ mfaChallengeToken: l2.body.mfaChallengeToken, backupCode: backup }),
    });
    assert.equal(bOk.status, 201);
    const bReuse = await req('/api/auth/mfa/verify', {
      method: 'POST',
      body: JSON.stringify({ mfaChallengeToken: l2.body.mfaChallengeToken, backupCode: backup }),
    });
    assert.equal(bReuse.status, 401, 'Consumed backup code MUST be rejected on reuse');
  });

  await check('Revoked device cannot use existing accessToken (REST), refresh token, or WebSocket', async () => {
    const rev = await req(`/api/auth/devices/${mallory.deviceId}`, { method: 'DELETE', headers: authM });
    assert.equal(rev.body.revoked, true);

    const restAfterRevoke = await req('/api/users/me', { headers: authM });
    assert.equal(restAfterRevoke.status, 401, 'Revoked device access token MUST be rejected immediately');

    const refreshAfterRevoke = await req('/api/auth/refresh', {
      method: 'POST',
      body: JSON.stringify({ refreshToken: mallory.refreshToken }),
    });
    assert.equal(refreshAfterRevoke.status, 401);

    let wsRejected = false;
    try {
      const s = await connectWs(mallory.accessToken);
      await new Promise((r) => {
        s.on('disconnect', () => {
          wsRejected = true;
          r();
        });
        setTimeout(r, 800);
      });
      s.close();
    } catch {
      wsRejected = true;
    }
    assert.equal(wsRejected, true, 'Revoked device MUST NOT stay connected over WebSocket');
  });

  console.log(`\nSummary: ${passed} passed, ${failed.length} failed.\n`);
  if (failed.length > 0) {
    process.exit(1);
  }
}

run().catch((err) => {
  console.error('Fatal suite error:', err);
  process.exit(1);
});
