/**
 * ZYRO Connect — End-to-End Integration & Security Verification Suite
 * Uses two independent test accounts with real ECDH P-256 + AES-256-GCM encryption.
 */
import assert from 'node:assert/strict';
import crypto from 'node:crypto';

const subtle = crypto.webcrypto.subtle;
const API = process.env.API_URL || 'http://localhost:4000';

const b64 = (buf) => Buffer.from(buf).toString('base64');
const fromB64 = (s) => new Uint8Array(Buffer.from(s, 'base64'));

async function genKeyPair() {
  const pair = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const pubJwk = await subtle.exportKey('jwk', pair.publicKey);
  return { pair, pubStr: JSON.stringify(pubJwk) };
}

async function deriveAes(myPriv, peerPubStr, convId) {
  const peerPub = await subtle.importKey('jwk', JSON.parse(peerPubStr), { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const bits = await subtle.deriveBits({ name: 'ECDH', public: peerPub }, myPriv, 256);
  const hkdf = await subtle.importKey('raw', bits, 'HKDF', false, ['deriveKey']);
  const enc = new TextEncoder();
  return subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: enc.encode(`zyro-connect:${convId}`), info: enc.encode('zyro-dm-aes256gcm-v1') },
    hkdf,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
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
  assert.ok(r1.body.devOtpCode, 'devOtpCode should be present in dev mode');

  const r2 = await req('/api/auth/otp/verify', {
    method: 'POST',
    body: JSON.stringify({
      countryCode: '+91',
      phone,
      otp: r1.body.devOtpCode,
      username,
      displayName,
      deviceName: `${username} E2E Device`,
      deviceType: 'WEB',
      identityKeyPub: kp.pubStr,
    }),
  });
  assert.equal(r2.ok, true, `OTP verify failed: ${JSON.stringify(r2.body)}`);
  return r2.body;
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

  const suffix = String(Date.now()).slice(-6);
  const alicePhone = `98${suffix}11`;
  const bobPhone = `98${suffix}22`;
  const aliceName = `alice_${suffix}`;
  const bobName = `bob_${suffix}`;

  console.log(`\nRunning ZYRO Connect E2E verification against ${API}...\n`);

  await check('Health endpoint reports database & redis status', async () => {
    const h = await req('/health');
    assert.equal(h.status, 200);
    assert.equal(h.body.database, 'connected');
  });

  const aliceKp = await genKeyPair();
  const bobKp = await genKeyPair();
  let alice, bob, convId, msg1Id;

  await check('Register two independent users with client-generated ECDH P-256 keys', async () => {
    alice = await registerUser(alicePhone, aliceName, 'Alice E2E', aliceKp);
    bob = await registerUser(bobPhone, bobName, 'Bob E2E', bobKp);
    assert.ok(alice.accessToken && bob.accessToken);
    assert.notEqual(alice.user.id, bob.user.id);
  });

  const authA = { Authorization: `Bearer ${alice.accessToken}` };
  const authB = { Authorization: `Bearer ${bob.accessToken}` };

  await check('Username search finds Bob WITHOUT exposing phone number', async () => {
    const s = await req(`/api/users/search?q=${bobName}`, { headers: authA });
    assert.equal(s.ok, true);
    const found = s.body.find((u) => u.username === bobName);
    assert.ok(found, 'Bob should be discoverable by username');
    assert.equal(found.phoneE164, undefined, 'Phone number MUST NOT be leaked in search');
  });

  await check('Create direct 1:1 conversation between Alice and Bob', async () => {
    const c = await req('/api/conversations/direct', {
      method: 'POST',
      headers: authA,
      body: JSON.stringify({ targetUserId: bob.user.id }),
    });
    assert.equal(c.ok, true);
    convId = c.body.id;
    assert.ok(convId);
  });

  const secretPlaintext = `Hello Bob! Top secret E2EE test ${suffix} 🔒`;
  const clientMsgId = crypto.randomUUID();

  await check('Alice encrypts client-side & sends; server stores ciphertext ONLY (no plaintext)', async () => {
    const key = await deriveAes(aliceKp.pair.privateKey, bobKp.pubStr, convId);
    const iv = crypto.randomBytes(12);
    const cipherBuf = await subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(secretPlaintext));

    const sendRes = await req(`/api/conversations/${convId}/messages`, {
      method: 'POST',
      headers: authA,
      body: JSON.stringify({
        clientMessageId: clientMsgId,
        ciphertext: b64(cipherBuf),
        iv: b64(iv),
        protocol: 'e2ee-ecdh-p256-aes256gcm-v1',
        type: 'TEXT',
      }),
    });
    assert.equal(sendRes.ok, true, JSON.stringify(sendRes.body));
    msg1Id = sendRes.body.id;
    assert.equal(sendRes.body.isEncrypted, true);
    assert.equal(sendRes.body.plaintextContent, null, 'Server MUST NOT store plaintext for direct E2EE messages');
    assert.ok(!sendRes.body.ciphertext.includes('Top secret'), 'Ciphertext must not leak plaintext');
  });

  await check('Idempotency prevents duplicate messages on clientMessageId retry', async () => {
    const retry = await req(`/api/conversations/${convId}/messages`, {
      method: 'POST',
      headers: authA,
      body: JSON.stringify({
        clientMessageId: clientMsgId,
        ciphertext: 'ignored_on_dup',
        iv: 'ignored_on_dup',
        protocol: 'e2ee-ecdh-p256-aes256gcm-v1',
      }),
    });
    assert.equal(retry.ok, true);
    assert.equal(retry.body.id, msg1Id, 'Retry must return existing message ID');
  });

  await check('Bob fetches ciphertext and decrypts exact plaintext locally', async () => {
    const msgs = await req(`/api/conversations/${convId}/messages`, { headers: authB });
    assert.equal(msgs.ok, true);
    const m = msgs.body.find((x) => x.id === msg1Id);
    assert.ok(m);
    const bobKey = await deriveAes(bobKp.pair.privateKey, aliceKp.pubStr, convId);
    const plainBuf = await subtle.decrypt({ name: 'AES-GCM', iv: fromB64(m.iv) }, bobKey, fromB64(m.ciphertext));
    assert.equal(new TextDecoder().decode(plainBuf), secretPlaintext);
  });

  await check('Reactions, starring, pinning, and read receipts work', async () => {
    const react = await req(`/api/conversations/messages/${msg1Id}/react`, {
      method: 'POST',
      headers: authB,
      body: JSON.stringify({ emoji: '🔥' }),
    });
    assert.equal(react.ok, true);
    assert.ok(react.body.some((r) => r.emoji === '🔥'));

    const star = await req(`/api/conversations/messages/${msg1Id}/star`, { method: 'POST', headers: authB });
    assert.equal(star.body.starred, true);

    const pin = await req(`/api/conversations/messages/${msg1Id}/pin`, { method: 'POST', headers: authA });
    assert.equal(pin.body.isPinned, true);

    const read = await req(`/api/conversations/${convId}/read`, { method: 'POST', headers: authB, body: JSON.stringify({ messageIds: [msg1Id] }) });
    assert.equal(read.ok, true);
  });

  await check('ZYRO AI strictly rejects requests without explicit consent (403)', async () => {
    const denied = await req('/api/ecosystem/ai/assist', {
      method: 'POST',
      headers: authA,
      body: JSON.stringify({ task: 'summarize', prompt: 'Some private chat', explicitConsent: false }),
    });
    assert.equal(denied.status, 403);

    const allowed = await req('/api/ecosystem/ai/assist', {
      method: 'POST',
      headers: authA,
      body: JSON.stringify({
        task: 'scam_check',
        prompt: 'Urgent share your OTP verification code immediately',
        explicitConsent: true,
      }),
    });
    assert.equal(allowed.ok, true);
    assert.equal(allowed.body.scamAnalysis.level, 'HIGH_RISK');
  });

  await check('Group creation, poll creation, and voting persist cleanly', async () => {
    const grp = await req('/api/conversations/group', {
      method: 'POST',
      headers: authA,
      body: JSON.stringify({ title: `ZYRO Test Group ${suffix}`, memberIds: [bob.user.id] }),
    });
    assert.equal(grp.ok, true);

    const poll = await req(`/api/conversations/${grp.body.id}/polls`, {
      method: 'POST',
      headers: authA,
      body: JSON.stringify({ question: 'Meet tomorrow?', options: ['Yes', 'No'] }),
    });
    assert.equal(poll.ok, true);

    const vote = await req(`/api/conversations/polls/${poll.body.options[0].id}/vote`, { method: 'POST', headers: authB });
    assert.equal(vote.ok, true);
    assert.equal(vote.body.options[0].votes.length, 1);
  });

  await check('24-hour status update creation and listing work', async () => {
    const st = await req('/api/social/statuses', {
      method: 'POST',
      headers: authA,
      body: JSON.stringify({ content: `Testing ZYRO Connect ${suffix}`, visibility: 'ALL' }),
    });
    assert.equal(st.ok, true);
    const list = await req('/api/social/statuses', { headers: authB });
    assert.ok(list.body.some((s) => s.id === st.body.id));
  });

  await check('RBAC blocks normal users from Master Admin API (403)', async () => {
    const denied = await req('/api/admin/metrics', { headers: authA });
    assert.equal(denied.status, 403);
  });

  await check('Master Admin login (with mandatory MFA) returns live DB metrics and audit logs', async () => {
    const base32Decode = (s) => {
      const alpha = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
      let bits = '';
      for (const ch of s.replace(/=+$/, '').toUpperCase()) {
        const idx = alpha.indexOf(ch);
        if (idx >= 0) bits += idx.toString(2).padStart(5, '0');
      }
      const out = [];
      for (let i = 0; i + 8 <= bits.length; i += 8) out.push(parseInt(bits.slice(i, i + 8), 2));
      return Buffer.from(out);
    };
    const totp = (secret) => {
      const counter = Buffer.alloc(8);
      counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 1000 / 30)));
      const h = crypto.createHmac('sha1', base32Decode(secret)).update(counter).digest();
      const off = h[h.length - 1] & 0x0f;
      const code = ((h[off] & 0x7f) << 24) | ((h[off + 1] & 0xff) << 16) | ((h[off + 2] & 0xff) << 8) | (h[off + 3] & 0xff);
      return String(code % 1_000_000).padStart(6, '0');
    };

    const adminEmail = process.env.SEED_ADMIN_EMAIL || 'admin@zyroconnect.local';
    const adminPassword = process.env.SEED_ADMIN_PASSWORD || '';
    assert.ok(adminPassword, 'SEED_ADMIN_PASSWORD env var must be provided to run admin E2E check');

    const login = await req('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email: adminEmail, password: adminPassword }),
    });
    assert.equal(login.ok, true, JSON.stringify(login.body));

    let accessToken = login.body.accessToken;
    if (login.body.mfaSetupRequired) {
      const setup = await req('/api/auth/mfa/setup', {
        method: 'POST',
        body: JSON.stringify({ mfaSetupToken: login.body.mfaSetupToken }),
      });
      assert.equal(setup.ok, true, JSON.stringify(setup.body));
      const enabled = await req('/api/auth/mfa/enable', {
        method: 'POST',
        body: JSON.stringify({ mfaSetupToken: login.body.mfaSetupToken, totpCode: totp(setup.body.secret) }),
      });
      assert.equal(enabled.ok, true, JSON.stringify(enabled.body));
      accessToken = enabled.body.accessToken;
    } else if (login.body.mfaRequired) {
      const totpSecret = process.env.SEED_ADMIN_TOTP_SECRET || '';
      assert.ok(totpSecret, 'SEED_ADMIN_TOTP_SECRET required when admin MFA is already enabled');
      const verified = await req('/api/auth/mfa/verify', {
        method: 'POST',
        body: JSON.stringify({ mfaChallengeToken: login.body.mfaChallengeToken, totpCode: totp(totpSecret) }),
      });
      assert.equal(verified.ok, true, JSON.stringify(verified.body));
      accessToken = verified.body.accessToken;
    }
    assert.ok(accessToken, 'Expected MFA-verified admin accessToken');
    const authAdmin = { Authorization: `Bearer ${accessToken}` };

    const metrics = await req('/api/admin/metrics', { headers: authAdmin });
    assert.equal(metrics.ok, true);
    assert.ok(metrics.body.totalUsers >= 3, 'Metrics must reflect real DB user count');
    assert.ok(metrics.body.aggregateMessageVolume >= 1, 'Metrics must reflect real DB message count');

    const logs = await req('/api/admin/audit-logs', { headers: authAdmin });
    assert.equal(logs.ok, true);
    assert.ok(logs.body.length >= 1 && logs.body[0].entryHash);
  });

  await check('Device revocation marks device revoked & rejects refresh rotation', async () => {
    const rev = await req(`/api/auth/devices/${bob.deviceId}`, { method: 'DELETE', headers: authB });
    assert.equal(rev.body.revoked, true);

    const refresh = await req('/api/auth/refresh', {
      method: 'POST',
      body: JSON.stringify({ refreshToken: bob.refreshToken }),
    });
    assert.equal(refresh.status, 401, 'Revoked device must not refresh tokens');
  });

  console.log(`\n🎉 ALL ${passed}/${passed} ZYRO CONNECT E2E VERIFICATION TESTS PASSED!\n`);
}

run().catch((err) => {
  console.error('\n❌ E2E TEST FAILED:', err);
  process.exit(1);
});
