/**
 * ZYRO Connect V2 — Live Integration, Functional & Security Verification Suite
 */
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const subtle = crypto.webcrypto.subtle;
const API = process.env.API_URL || 'http://localhost:4000';
const b64 = (buf) => Buffer.from(buf).toString('base64');
const fromB64 = (s) => new Uint8Array(Buffer.from(s, 'base64'));

async function genKeyPair() {
  const pair = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const pubJwk = await subtle.exportKey('jwk', pair.publicKey);
  return { pair, pubStr: JSON.stringify(pubJwk) };
}

async function req(p, opts = {}) {
  const res = await fetch(`${API}${p}`, {
    ...opts,
    headers: { ...(opts.body instanceof FormData ? {} : { 'Content-Type': 'application/json' }), ...(opts.headers || {}) },
  });
  const body = await res.json().catch(() => ({}));
  return { status: res.status, ok: res.ok, body, headers: res.headers };
}

async function registerEmailUser(email, password, username, displayName, kp) {
  const r = await req('/api/auth/register', {
    method: 'POST',
    body: JSON.stringify({ email, password, username, displayName, identityKeyPub: kp.pubStr }),
  });
  assert.equal(r.ok, true, `Email register failed: ${JSON.stringify(r.body)}`);
  return r.body;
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
  const kpA = await genKeyPair();
  const kpB = await genKeyPair();
  const kpC = await genKeyPair();
  let uA, uB, uC, authA, authB, authC, dmId, groupId, mediaId, signedUrl;
  const strongPass = `ZyroV2!${s}#Strong`;

  console.log(`\n=== ZYRO Connect V2 Live Integration & Security Suite (${API}) ===\n`);

  await check('Email registration, logout revocation, and password reset flow', async () => {
    uA = await registerEmailUser(`va_${s}@zyro.test`, strongPass, `va_${s}`, 'User A', kpA);
    uB = await registerEmailUser(`vb_${s}@zyro.test`, strongPass, `vb_${s}`, 'User B', kpB);
    uC = await registerEmailUser(`vc_${s}@zyro.test`, strongPass, `vc_${s}`, 'User C', kpC);
    authA = { Authorization: `Bearer ${uA.accessToken}` };
    authB = { Authorization: `Bearer ${uB.accessToken}` };
    authC = { Authorization: `Bearer ${uC.accessToken}` };

    const resetReq = await req('/api/auth/password-reset/request', {
      method: 'POST',
      body: JSON.stringify({ email: `vc_${s}@zyro.test` }),
    });
    assert.equal(resetReq.ok, true);
    assert.ok(resetReq.body.devResetToken, 'Dev reset token returned only in dev');

    const newPass = `ZyroNew!${s}#Reset`;
    const resetDone = await req('/api/auth/password-reset/confirm', {
      method: 'POST',
      body: JSON.stringify({ token: resetReq.body.devResetToken, newPassword: newPass }),
    });
    assert.equal(resetDone.body.reset, true);

    // Old session for uC MUST be revoked after password reset
    const oldMe = await req('/api/users/me', { headers: authC });
    assert.equal(oldMe.status, 401);

    // Re-login with new password
    const loginC = await req('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email: `vc_${s}@zyro.test`, password: newPass }),
    });
    assert.equal(loginC.ok, true);
    uC = loginC.body;
    authC = { Authorization: `Bearer ${uC.accessToken}` };
  });

  await check('Brute-force protection locks account after 5 consecutive failed logins', async () => {
    const victimEmail = `lock_${s}@zyro.test`;
    await registerEmailUser(victimEmail, strongPass, `lk_${s}`, 'Lock User', await genKeyPair());
    for (let i = 0; i < 5; i++) {
      const bad = await req('/api/auth/login', {
        method: 'POST',
        body: JSON.stringify({ email: victimEmail, password: 'WrongPassword123!' }),
      });
      assert.equal(bad.status, 401);
    }
    const locked = await req('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email: victimEmail, password: strongPass }),
    });
    assert.equal(locked.status, 403, '6th login attempt MUST be blocked by account lockout');
  });

  await check('Crypto-agility rejects envelopeVersion=1 and unimplemented V3 PQC spoof', async () => {
    const dm = await req('/api/conversations/direct', {
      method: 'POST',
      headers: authA,
      body: JSON.stringify({ targetUserId: uB.user.id }),
    });
    dmId = dm.body.id;

    const oldEnv = await req(`/api/conversations/${dmId}/messages`, {
      method: 'POST',
      headers: authA,
      body: JSON.stringify({
        clientMessageId: crypto.randomUUID(),
        ciphertext: 'ZmFrZQ==',
        iv: 'ZmFrZWl2',
        envelopeVersion: 1,
        protocol: 'e2ee-ecdh-p256-aes256gcm-v1',
      }),
    });
    assert.equal(oldEnv.status, 400);

    const fakePq = await req(`/api/conversations/${dmId}/messages`, {
      method: 'POST',
      headers: authA,
      body: JSON.stringify({
        clientMessageId: crypto.randomUUID(),
        ciphertext: 'ZmFrZQ==',
        iv: 'ZmFrZWl2',
        envelopeVersion: 3,
        algorithm: 'HYBRID-X25519-MLKEM768+HKDF-SHA384+AES-256-GCM',
        protocol: 'e2ee-ecdh-p256-aes256gcm-v1',
      }),
    });
    assert.equal(fakePq.status, 400, 'Unimplemented V3 PQC profile MUST be rejected until active');
  });

  await check('Media security: reject unencrypted upload, executable .exe, and SVG/HTML magic bytes', async () => {
    const f1 = new FormData();
    f1.append('file', new Blob([Buffer.from('hello')], { type: 'text/plain' }), 'note.txt');
    f1.append('isEncrypted', 'false');
    const r1 = await req('/api/ecosystem/media/upload', { method: 'POST', headers: authA, body: f1 });
    assert.equal(r1.status, 400);

    const f2 = new FormData();
    f2.append('file', new Blob([Buffer.from('fake')], { type: 'application/octet-stream' }), 'malware.exe');
    f2.append('iv', b64(crypto.randomBytes(12)));
    const r2 = await req('/api/ecosystem/media/upload', { method: 'POST', headers: authA, body: f2 });
    assert.equal(r2.status, 400);

    const f3 = new FormData();
    f3.append('file', new Blob([Buffer.from('<script>alert(1)</script>')], { type: 'text/plain' }), 'xss.txt');
    f3.append('iv', b64(crypto.randomBytes(12)));
    const r3 = await req('/api/ecosystem/media/upload', { method: 'POST', headers: authA, body: f3 });
    assert.equal(r3.status, 400);
  });

  await check('Media E2EE at rest, SHA-256 check, IDOR block (403), signed URL & tamper reject', async () => {
    const secretFileBytes = Buffer.from(`TOP_SECRET_PDF_PAYLOAD_${s}`);
    const mediaKeyRaw = crypto.randomBytes(32);
    const mediaIv = crypto.randomBytes(12);
    const mk = await subtle.importKey('raw', mediaKeyRaw, { name: 'AES-GCM' }, false, ['encrypt']);
    const ctBuf = Buffer.from(await subtle.encrypt({ name: 'AES-GCM', iv: mediaIv }, mk, secretFileBytes));
    const ctSha = crypto.createHash('sha256').update(ctBuf).digest('hex');

    const form = new FormData();
    form.append('file', new Blob([ctBuf], { type: 'application/octet-stream' }), 'secret.pdf.enc');
    form.append('isEncrypted', 'true');
    form.append('iv', b64(mediaIv));
    form.append('sha256', ctSha);
    form.append('conversationId', dmId);
    form.append('originalMimeType', 'application/pdf');

    const up = await req('/api/ecosystem/media/upload', { method: 'POST', headers: authA, body: form });
    assert.equal(up.ok, true, JSON.stringify(up.body));
    mediaId = up.body.id;

    // Verify raw file on disk does NOT contain plaintext
    const diskPath = path.resolve('storage/media', up.body.storageKey);
    if (fs.existsSync(diskPath)) {
      const diskBytes = fs.readFileSync(diskPath);
      assert.ok(!diskBytes.includes('TOP_SECRET_PDF_PAYLOAD'), 'Disk file MUST contain only ciphertext');
    }

    // IDOR: User C (not in dmId) MUST get 403
    const idor = await fetch(`${API}/api/ecosystem/media/${mediaId}`, { headers: authC });
    assert.equal(idor.status, 403, 'Unauthorized user MUST NOT download private attachment');

    // Authorized User B requests short-lived signed URL and downloads
    const sUrl = await req(`/api/ecosystem/media/${mediaId}/signed-url`, { headers: authB });
    assert.equal(sUrl.ok, true);
    signedUrl = sUrl.body.url;
    const dlOk = await fetch(`${API}${signedUrl}`, { headers: authB });
    assert.equal(dlOk.status, 200);
    assert.equal(dlOk.headers.get('x-content-type-options'), 'nosniff');

    // Tampered signature rejected (403)
    const dlBad = await fetch(`${API}${signedUrl}deadbeef`, { headers: authB });
    assert.equal(dlBad.status, 403);

    // Owner deletes attachment
    const del = await req(`/api/ecosystem/media/${mediaId}`, { method: 'DELETE', headers: authA });
    assert.equal(del.body.deleted, true);
  });

  await check('Group lifecycle: promote admin, invite regen/join, audit history, ownership transfer, soft delete', async () => {
    const grp = await req('/api/conversations/group', {
      method: 'POST',
      headers: authA,
      body: JSON.stringify({ title: `V2 Group ${s}`, memberIds: [uB.user.id] }),
    });
    assert.equal(grp.ok, true);
    groupId = grp.body.id;

    const promote = await req(`/api/conversations/${groupId}/members/${uB.user.id}/role`, {
      method: 'PATCH',
      headers: authA,
      body: JSON.stringify({ role: 'ADMIN' }),
    });
    assert.equal(promote.body.role, 'ADMIN');

    const regen = await req(`/api/conversations/${groupId}/invite/regenerate`, { method: 'POST', headers: authB });
    assert.equal(regen.ok, true);
    const join = await req(`/api/conversations/join/${regen.body.inviteCode}`, { method: 'POST', headers: authC });
    assert.equal(join.ok, true);
    assert.equal(join.body.groupEpoch, 2, 'Joining via invite MUST increment groupEpoch');

    const transfer = await req(`/api/conversations/${groupId}/transfer-ownership`, {
      method: 'POST',
      headers: authA,
      body: JSON.stringify({ newOwnerUserId: uB.user.id }),
    });
    assert.equal(transfer.ok, true);

    const audits = await req(`/api/conversations/${groupId}/audit-events`, { headers: authB });
    assert.ok(audits.body.length >= 4, 'Group audit events must track role/invite/join/transfer');

    // Old owner can no longer delete after transferring ownership (403)
    const denyDel = await req(`/api/conversations/${groupId}`, { method: 'DELETE', headers: authA });
    assert.equal(denyDel.status, 403);

    // New owner deletes group
    const okDel = await req(`/api/conversations/${groupId}`, { method: 'DELETE', headers: authB });
    assert.equal(okDel.body.deleted, true);
  });

  await check('Status privacy strictly enforced on view and react (403 for excluded user)', async () => {
    const st = await req('/api/social/statuses', {
      method: 'POST',
      headers: authA,
      body: JSON.stringify({ content: 'Private friends only', visibility: 'SELECTED', visibleToIds: [uB.user.id] }),
    });
    assert.equal(st.ok, true);

    const cView = await req(`/api/social/statuses/${st.body.id}/view`, { method: 'POST', headers: authC });
    assert.equal(cView.status, 403);
    const cReact = await req(`/api/social/statuses/${st.body.id}/react`, {
      method: 'POST',
      headers: authC,
      body: JSON.stringify({ emoji: '👍' }),
    });
    assert.equal(cReact.status, 403);

    const bView = await req(`/api/social/statuses/${st.body.id}/view`, { method: 'POST', headers: authB });
    assert.equal(bView.ok, true);
  });

  await check('Channel RBAC returns 403 for non-owner post; owner post & reaction succeed', async () => {
    const ch = await req('/api/social/channels', {
      method: 'POST',
      headers: authA,
      body: JSON.stringify({ handle: `zyro_ch_${s}`, name: `Channel ${s}` }),
    });
    assert.equal(ch.ok, true);
    const denied = await req(`/api/social/channels/${ch.body.id}/posts`, {
      method: 'POST',
      headers: authB,
      body: JSON.stringify({ content: 'Unauthorized post' }),
    });
    assert.equal(denied.status, 403);

    const post = await req(`/api/social/channels/${ch.body.id}/posts`, {
      method: 'POST',
      headers: authA,
      body: JSON.stringify({ content: 'Official update' }),
    });
    assert.equal(post.ok, true);

    const react = await req(`/api/social/channels/posts/${post.body.id}/react`, {
      method: 'POST',
      headers: authB,
      body: JSON.stringify({ emoji: '🚀' }),
    });
    assert.equal(react.body.reactions['🚀'], 1);
  });

  await check('AI refuses processing without explicitConsent=true and logs usage when consented', async () => {
    const denied = await req('/api/ecosystem/ai/assist', {
      method: 'POST',
      headers: authA,
      body: JSON.stringify({ task: 'scam_check', prompt: 'Share OTP now', explicitConsent: false }),
    });
    assert.equal(denied.status, 403);

    const allowed = await req('/api/ecosystem/ai/assist', {
      method: 'POST',
      headers: authA,
      body: JSON.stringify({ task: 'link_check', prompt: 'Click http://bit.ly/claim-free-kyc now', explicitConsent: true }),
    });
    assert.equal(allowed.ok, true);
    assert.ok(allowed.body.suspiciousLinks.length >= 1);

    const usage = await req('/api/ecosystem/ai/usage', { headers: authA });
    assert.ok(usage.body.count >= 1);
  });

  console.log(`\nSummary: ${passed} passed, ${failed.length} failed.\n`);
  if (failed.length > 0) process.exit(1);
}

run().catch((err) => {
  console.error('Fatal V2 suite error:', err);
  process.exit(1);
});
