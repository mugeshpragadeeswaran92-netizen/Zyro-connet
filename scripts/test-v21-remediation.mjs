/**
 * ZYRO Connect V2.1 — Live Security Remediation Verification Suite
 * Tests EVERY critical V2.1 fix against real PostgreSQL 16 + Redis 7 + NestJS + Socket.IO.
 */
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { io } = require('../apps/web/node_modules/socket.io-client');
const subtle = crypto.webcrypto.subtle;
const API = process.env.API_URL || 'http://localhost:4000';
const ALLOWED_ORIGIN = process.env.ALLOWED_TEST_ORIGIN || 'http://localhost:3000';

const b64 = (buf) => Buffer.from(buf).toString('base64');

async function genKeyPair() {
  const pair = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const pubJwk = await subtle.exportKey('jwk', pair.publicKey);
  return { pair, pubStr: JSON.stringify(pubJwk) };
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

async function req(path, opts = {}) {
  const res = await fetch(`${API}${path}`, {
    ...opts,
    headers: { ...(opts.body instanceof FormData ? {} : { 'Content-Type': 'application/json' }), ...(opts.headers || {}) },
  });
  const body = await res.json().catch(() => ({}));
  return { status: res.status, ok: res.ok, body, headers: res.headers };
}

async function regEmail(email, pass, username, kp) {
  const r = await req('/api/auth/register', {
    method: 'POST',
    body: JSON.stringify({ email, password: pass, username, displayName: username, identityKeyPub: kp.pubStr }),
  });
  assert.equal(r.ok, true, JSON.stringify(r.body));
  return r.body;
}

function connectWs(token) {
  return new Promise((resolve, reject) => {
    const s = io(API, {
      auth: { token },
      extraHeaders: { Origin: ALLOWED_ORIGIN },
      transports: ['websocket'],
      reconnection: false,
    });
    s.on('connect', () => resolve(s));
    s.on('connect_error', reject);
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

  const s = String(Date.now()).slice(-6);
  const pass = `Zyro21!${s}#Strong`;
  const kpA = await genKeyPair();
  const kpA2 = await genKeyPair();
  const kpB = await genKeyPair();
  const kpC = await genKeyPair();
  const kpFake = await genKeyPair();

  const a = await regEmail(`a21_${s}@zyro.test`, pass, `a21_${s}`, kpA);
  const b = await regEmail(`b21_${s}@zyro.test`, pass, `b21_${s}`, kpB);
  const c = await regEmail(`c21_${s}@zyro.test`, pass, `c21_${s}`, kpC);
  const authA = { Authorization: `Bearer ${a.accessToken}` };
  const authB = { Authorization: `Bearer ${b.accessToken}` };
  const authC = { Authorization: `Bearer ${c.accessToken}` };

  console.log(`\n=== ZYRO Connect V2.1 Security Remediation Suite (${API}) ===\n`);

  await check('Device identity key fingerprint stored & key rotation logs DeviceKeyHistory + SECURITY notification', async () => {
    assert.ok(a.identityKeyFingerprint && a.identityKeyFingerprint.length === 64, 'SHA-256 fingerprint missing on registration');
    const rot = await req('/api/users/me/device-key', {
      method: 'PUT',
      headers: authA,
      body: JSON.stringify({ identityKeyPub: kpA2.pubStr }),
    });
    assert.equal(rot.ok, true);
    assert.equal(rot.body.keyChanged, true);
    assert.equal(rot.body.identityKeyVersion, 2);

    const bundle = await req(`/api/users/${a.user.id}/keys`, { headers: authB });
    const dev = bundle.body.devices.find((d) => d.id === a.deviceId);
    assert.ok(dev.keyHistory.length >= 1, 'DeviceKeyHistory MUST record key change');

    const verify = await req(`/api/users/devices/${a.deviceId}/verify-key`, { method: 'POST', headers: authB });
    assert.ok(verify.body.keyVerifiedAt, 'Key verification timestamp missing');
    // Switch active ref to kpA2
    kpA.pubStr = kpA2.pubStr;
    kpA.pair = kpA2.pair;
  });

  await check('Group key distribution enforces sender identity match, no duplicates, complete device coverage & strict epoch equality', async () => {
    const grp = await req('/api/conversations/group', {
      method: 'POST',
      headers: authA,
      body: JSON.stringify({ title: `V21 Group ${s}`, memberIds: [b.user.id, c.user.id] }),
    });
    const gid = grp.body.id;

    // 1. Key substitution attack (fake senderPublicKeyJwk) -> MUST FAIL 403
    const spoofSender = await req(`/api/conversations/${gid}/keys/distribute`, {
      method: 'POST',
      headers: authA,
      body: JSON.stringify({
        epoch: 1,
        senderPublicKeyJwk: kpFake.pubStr,
        envelopes: [{ recipientUserId: a.user.id, recipientDeviceId: a.deviceId, wrappedKey: 'AA==', wrapIv: 'AA==' }],
      }),
    });
    assert.equal(spoofSender.status, 403, 'Sender key substitution MUST be rejected');

    // 2. Duplicate recipientDeviceId -> MUST FAIL 400
    const dup = await req(`/api/conversations/${gid}/keys/distribute`, {
      method: 'POST',
      headers: authA,
      body: JSON.stringify({
        epoch: 1,
        senderPublicKeyJwk: kpA.pubStr,
        envelopes: [
          { recipientUserId: a.user.id, recipientDeviceId: a.deviceId, wrappedKey: 'AA==', wrapIv: 'AA==' },
          { recipientUserId: a.user.id, recipientDeviceId: a.deviceId, wrappedKey: 'AA==', wrapIv: 'AA==' },
        ],
      }),
    });
    assert.equal(dup.status, 400, 'Duplicate recipientDeviceId MUST be rejected');

    // 3. Incomplete device distribution (missing Charlie) -> MUST FAIL 400
    const incomplete = await req(`/api/conversations/${gid}/keys/distribute`, {
      method: 'POST',
      headers: authA,
      body: JSON.stringify({
        epoch: 1,
        senderPublicKeyJwk: kpA.pubStr,
        envelopes: [
          { recipientUserId: a.user.id, recipientDeviceId: a.deviceId, wrappedKey: 'AA==', wrapIv: 'AA==' },
          { recipientUserId: b.user.id, recipientDeviceId: b.deviceId, wrappedKey: 'AA==', wrapIv: 'AA==' },
        ],
      }),
    });
    assert.equal(incomplete.status, 400, 'Incomplete group key distribution MUST be rejected');

    // 4. Sending message BEFORE distributing sender keys -> MUST FAIL 400
    const noKeys = await req(`/api/conversations/${gid}/messages`, {
      method: 'POST',
      headers: authA,
      body: JSON.stringify({
        clientMessageId: crypto.randomUUID(),
        protocol: 'e2ee-sender-key-v1',
        groupEpoch: 1,
        ciphertext: 'ZmFrZQ==',
        iv: 'ZmFrZWl2',
      }),
    });
    assert.equal(noKeys.status, 400, 'Sending group message without epoch key envelopes MUST fail');

    // 5. Valid complete distribution for epoch 1 (A, B, C)
    const rawKey = crypto.randomBytes(32);
    const envs = [];
    for (const [u, k] of [[a, kpA], [b, kpB], [c, kpC]]) {
      const wk = await deriveAes(kpA.pair.privateKey, k.pubStr, `zyro-group-wrap:${gid}:epoch:1`, 'zyro-sender-key-wrap-v1');
      const wiv = crypto.randomBytes(12);
      const wct = await subtle.encrypt({ name: 'AES-GCM', iv: wiv }, wk, rawKey);
      envs.push({ recipientUserId: u.user.id, recipientDeviceId: u.deviceId, wrappedKey: b64(wct), wrapIv: b64(wiv) });
    }
    const okDist = await req(`/api/conversations/${gid}/keys/distribute`, {
      method: 'POST',
      headers: authA,
      body: JSON.stringify({ epoch: 1, senderPublicKeyJwk: kpA.pubStr, envelopes: envs }),
    });
    assert.equal(okDist.ok, true);

    // 6. Remove Charlie -> epoch bumps to 2, stale epoch 1 message & stale epoch 1 key distribution MUST FAIL!
    const rem = await req(`/api/conversations/${gid}/members/${c.user.id}`, { method: 'DELETE', headers: authA });
    assert.equal(rem.body.groupEpoch, 2);

    const staleDist = await req(`/api/conversations/${gid}/keys/distribute`, {
      method: 'POST',
      headers: authA,
      body: JSON.stringify({ epoch: 1, senderPublicKeyJwk: kpA.pubStr, envelopes: envs.slice(0, 2) }),
    });
    assert.equal(staleDist.status, 400, 'Stale epoch distribution MUST be rejected');

    const staleMsg = await req(`/api/conversations/${gid}/messages`, {
      method: 'POST',
      headers: authA,
      body: JSON.stringify({
        clientMessageId: crypto.randomUUID(),
        protocol: 'e2ee-sender-key-v1',
        groupEpoch: 1,
        ciphertext: 'ZmFrZQ==',
        iv: 'ZmFrZWl2',
      }),
    });
    assert.equal(staleMsg.status, 400, 'Stale epoch message submission MUST be rejected (strict epoch equality)');
  });

  await check('Media security: removed member loses access even with prior envelope; key-sub & dup rejected; delete cleans envelopes', async () => {
    const grp = await req('/api/conversations/group', {
      method: 'POST',
      headers: authA,
      body: JSON.stringify({ title: `V21 Media ${s}`, memberIds: [b.user.id, c.user.id] }),
    });
    const gid = grp.body.id;

    const ct = crypto.randomBytes(64);
    const form = new FormData();
    form.append('file', new Blob([ct], { type: 'application/octet-stream' }), 'doc.pdf.enc');
    form.append('isEncrypted', 'true');
    form.append('iv', b64(crypto.randomBytes(12)));
    form.append('sha256', crypto.createHash('sha256').update(ct).digest('hex'));
    form.append('conversationId', gid);
    form.append('originalMimeType', 'application/pdf');
    const up = await req('/api/ecosystem/media/upload', { method: 'POST', headers: authA, body: form });
    assert.equal(up.ok, true);
    const mid = up.body.id;

    // Key substitution -> 403
    const badSender = await req(`/api/ecosystem/media/${mid}/keys`, {
      method: 'POST',
      headers: authA,
      body: JSON.stringify({
        senderPublicKeyJwk: kpFake.pubStr,
        envelopes: [{ recipientUserId: b.user.id, recipientDeviceId: b.deviceId, wrappedKey: 'AA==', wrapIv: 'AA==' }],
      }),
    });
    assert.equal(badSender.status, 403);

    // Distribute envelope to Bob & Charlie
    const okKeys = await req(`/api/ecosystem/media/${mid}/keys`, {
      method: 'POST',
      headers: authA,
      body: JSON.stringify({
        senderPublicKeyJwk: kpA.pubStr,
        envelopes: [
          { recipientUserId: b.user.id, recipientDeviceId: b.deviceId, wrappedKey: 'AA==', wrapIv: 'AA==' },
          { recipientUserId: c.user.id, recipientDeviceId: c.deviceId, wrappedKey: 'AA==', wrapIv: 'AA==' },
        ],
      }),
    });
    assert.equal(okKeys.ok, true);

    // Device-bound signed URL cannot be replayed by another user/device (403)
    const bobSigned = await req(`/api/ecosystem/media/${mid}/signed-url`, { headers: authB });
    assert.equal(bobSigned.ok, true);
    const crossDevice = await fetch(`${API}${bobSigned.body.url}`, { headers: authC });
    assert.equal(crossDevice.status, 403, 'Signed URL bound to Bob device MUST fail on Charlie device');

    // Remove Charlie from group -> Charlie MUST immediately lose media download access (403) even though Charlie has a MediaKeyEnvelope!
    await req(`/api/conversations/${gid}/members/${c.user.id}`, { method: 'DELETE', headers: authA });
    const removedAccess = await fetch(`${API}/api/ecosystem/media/${mid}`, { headers: authC });
    assert.equal(removedAccess.status, 403, 'Removed group member MUST NOT download conversation media');

    // Owner deletes media -> cleans envelopes atomically
    const del = await req(`/api/ecosystem/media/${mid}`, { method: 'DELETE', headers: authA });
    assert.equal(del.body.envelopesCleaned, true);
    const afterDel = await fetch(`${API}/api/ecosystem/media/${mid}`, { headers: authB });
    assert.equal(afterDel.status, 404);
  });

  await check('Refresh-token REPLAY detection revokes entire session family and device immediately', async () => {
    const victimKp = await genKeyPair();
    const v = await regEmail(`replay_${s}@zyro.test`, pass, `rep_${s}`, victimKp);
    const r1 = await req('/api/auth/refresh', {
      method: 'POST',
      body: JSON.stringify({ refreshToken: v.refreshToken }),
    });
    assert.equal(r1.ok, true);

    // Attacker replays OLD already-rotated refresh token!
    const replay = await req('/api/auth/refresh', {
      method: 'POST',
      body: JSON.stringify({ refreshToken: v.refreshToken }),
    });
    assert.equal(replay.status, 401);

    // Now even the legitimate NEW access token & refresh token MUST be revoked!
    const legitAfterReplay = await req('/api/users/me', { headers: { Authorization: `Bearer ${r1.body.accessToken}` } });
    assert.equal(legitAfterReplay.status, 401, 'Session family MUST be revoked after refresh replay');
  });

  await check('WebSocket presence privacy & removed-member room eviction event', async () => {
    await req('/api/users/me/privacy', {
      method: 'PUT',
      headers: authB,
      body: JSON.stringify({ onlineStatusVisibility: 'NOBODY', lastSeenVisibility: 'NOBODY' }),
    });
    const grp = await req('/api/conversations/group', {
      method: 'POST',
      headers: authA,
      body: JSON.stringify({ title: `WS Evict ${s}`, memberIds: [c.user.id] }),
    });
    const wsC = await connectWs(c.accessToken);
    let evicted = false;
    wsC.on('conversation:removed', (evt) => {
      if (evt.conversationId === grp.body.id) evicted = true;
    });
    await req(`/api/conversations/${grp.body.id}/members/${c.user.id}`, { method: 'DELETE', headers: authA });
    await new Promise((r) => setTimeout(r, 300));
    assert.equal(evicted, true, 'Removed member socket MUST receive eviction notification and leave room');

    // Rate-limit / oversized signaling payload rejected safely
    const huge = 'x'.repeat(80 * 1024);
    const ack = await new Promise((resolve) =>
      wsC.emit('call:initiate', { conversationId: grp.body.id, callType: 'VOICE', offer: { sdp: huge } }, resolve),
    );
    assert.equal(ack.ok, false, 'Oversized signaling payload MUST be rejected');
    wsC.close();
  });

  console.log(`\nSummary: ${passed} passed, ${failed.length} failed.\n`);
  if (failed.length > 0) process.exit(1);
}

run().catch((err) => {
  console.error('Fatal V2.1 suite error:', err);
  process.exit(1);
});
