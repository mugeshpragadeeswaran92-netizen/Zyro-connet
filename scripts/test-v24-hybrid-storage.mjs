/**
 * ZYRO Connect V2.4 — Zero-Cost Hybrid Storage, Google OAuth PKCE, 1 GB Quota & Encrypted Backup Suite
 *
 * Uses a real local HTTP server simulating Google OAuth2 + Drive v3 REST endpoints
 * (pointed to via env vars in non-production ONLY) so the real NestJS GoogleDriveProvider
 * executes real PKCE, token encryption, resumable upload, permission, revoke, outage & quota code paths.
 */
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import http from 'node:http';

const API = process.env.API_URL || 'http://localhost:4000';
const MOCK_PORT = Number(process.env.MOCK_GOOGLE_PORT || 4099);

async function req(path, opts = {}) {
  const res = await fetch(`${API}${path}`, {
    ...opts,
    headers: { 'Content-Type': 'application/json', ...(opts.headers || {}) },
  });
  const body = await res.json().catch(() => ({}));
  return { status: res.status, ok: res.ok, body };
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
  assert.equal(r1.ok, true);
  const r2 = await req('/api/auth/otp/verify', {
    method: 'POST',
    body: JSON.stringify({
      countryCode: '+91',
      phone,
      otp: r1.body.devOtpCode,
      username,
      displayName,
      deviceName: `${username} V2.4`,
      deviceType: 'WEB',
      identityKeyPub: pubStr,
    }),
  });
  assert.equal(r2.ok, true);
  return { ...r2.body, kp: { pair, pubStr } };
}

async function startMockGoogleServer() {
  const state = {
    mode: 'normal', // normal | outage | quota_exhausted | revoked
    files: new Map(),
    permissions: new Map(),
    revokedTokens: [],
    lastUserEmail: 'alice@example.gmail.test',
    lastUserSub: 'google-sub-alice',
  };

  const server = http.createServer(async (reqIn, res) => {
    const url = new URL(reqIn.url || '/', `http://127.0.0.1:${MOCK_PORT}`);
    const chunks = [];
    for await (const c of reqIn) chunks.push(c);
    const bodyStr = Buffer.concat(chunks).toString('utf8');

    const send = (status, obj, headers = {}) => {
      res.writeHead(status, { 'Content-Type': 'application/json', ...headers });
      res.end(JSON.stringify(obj));
    };

    if (state.mode === 'outage' && url.pathname.startsWith('/drive/')) {
      return send(503, { error: { message: 'Simulated Google Drive outage' } });
    }
    if (state.mode === 'quota_exhausted' && url.pathname.includes('/upload/')) {
      return send(403, { error: { errors: [{ reason: 'storageQuotaExceeded' }], message: 'storageQuotaExceeded' } });
    }

    if (url.pathname === '/token' && reqIn.method === 'POST') {
      if (state.mode === 'revoked') {
        return send(400, { error: 'invalid_grant', error_description: 'Token has been revoked.' });
      }
      const params = new URLSearchParams(bodyStr);
      const grant = params.get('grant_type');
      if (grant === 'authorization_code') {
        assert.ok(params.get('code_verifier'), 'PKCE code_verifier MUST be sent');
        return send(200, {
          access_token: `ya29.mock_${crypto.randomBytes(8).toString('hex')}`,
          refresh_token: `1//mock_refresh_${crypto.randomBytes(8).toString('hex')}`,
          expires_in: 3600,
          scope: 'openid email profile https://www.googleapis.com/auth/drive.file https://www.googleapis.com/auth/drive.appdata',
        });
      }
      if (grant === 'refresh_token') {
        return send(200, {
          access_token: `ya29.refreshed_${crypto.randomBytes(8).toString('hex')}`,
          expires_in: 3600,
          scope: 'https://www.googleapis.com/auth/drive.file https://www.googleapis.com/auth/drive.appdata',
        });
      }
      return send(400, { error: 'unsupported_grant_type' });
    }

    if (url.pathname === '/revoke' && reqIn.method === 'POST') {
      const params = new URLSearchParams(bodyStr);
      state.revokedTokens.push(params.get('token'));
      return send(200, {});
    }

    if (url.pathname === '/userinfo' && reqIn.method === 'GET') {
      return send(200, {
        sub: state.lastUserSub,
        email: state.lastUserEmail,
        email_verified: true,
      });
    }

    if (url.pathname === '/upload/drive/v3/files' && reqIn.method === 'POST') {
      const size = Number(reqIn.headers['x-upload-content-length'] || 0);
      const fid = `gdrive_${crypto.randomBytes(6).toString('hex')}`;
      state.files.set(fid, { id: fid, name: 'enc', mimeType: 'application/octet-stream', size });
      return send(200, {}, { Location: `http://127.0.0.1:${MOCK_PORT}/resumable/${fid}` });
    }

    const permMatch = url.pathname.match(/^\/drive\/v3\/files\/([^/]+)\/permissions$/);
    if (permMatch && reqIn.method === 'POST') {
      const pid = `perm_${crypto.randomBytes(4).toString('hex')}`;
      state.permissions.set(`${permMatch[1]}:${pid}`, JSON.parse(bodyStr || '{}'));
      return send(200, { id: pid });
    }

    const permDelMatch = url.pathname.match(/^\/drive\/v3\/files\/([^/]+)\/permissions\/([^/]+)$/);
    if (permDelMatch && reqIn.method === 'DELETE') {
      state.permissions.delete(`${permDelMatch[1]}:${permDelMatch[2]}`);
      res.writeHead(204);
      return res.end();
    }

    const fileMatch = url.pathname.match(/^\/drive\/v3\/files\/([^/]+)$/);
    if (fileMatch && reqIn.method === 'GET') {
      const f = state.files.get(fileMatch[1]);
      if (!f) return send(404, { error: { message: 'File not found' } });
      return send(200, f);
    }
    if (fileMatch && reqIn.method === 'DELETE') {
      state.files.delete(fileMatch[1]);
      res.writeHead(204);
      return res.end();
    }

    return send(404, { error: 'unhandled mock route', path: url.pathname });
  });

  await new Promise((resolve) => server.listen(MOCK_PORT, '127.0.0.1', resolve));
  return { server, state };
}

async function run() {
  const { server, state } = await startMockGoogleServer();
  let passed = 0;
  const check = (name, fn) =>
    Promise.resolve()
      .then(fn)
      .then(() => {
        passed++;
        console.log(`  ✅ ${name}`);
      });

  try {
    const suffix = String(Date.now()).slice(-6);
    console.log(`\nRunning ZYRO Connect V2.4 Hybrid Storage Suite against ${API}...\n`);

    const alice = await registerUser(`94${suffix}11`, `v24_a_${suffix}`, 'Alice V24');
    const bob = await registerUser(`94${suffix}22`, `v24_b_${suffix}`, 'Bob V24');
    const mallory = await registerUser(`94${suffix}33`, `v24_m_${suffix}`, 'Mallory V24');
    const authA = { Authorization: `Bearer ${alice.accessToken}` };
    const authB = { Authorization: `Bearer ${bob.accessToken}` };
    const authM = { Authorization: `Bearer ${mallory.accessToken}` };

    await check('Narrow scope enforcement rejects unrestricted drive scope & missing consent', async () => {
      const noConsent = await req('/api/drive/oauth/start', {
        method: 'POST',
        headers: authA,
        body: JSON.stringify({ purpose: 'DRIVE_CONNECT', redirectUri: 'http://localhost:3000/cb', consentAccepted: false }),
      });
      assert.equal(noConsent.status, 400);

      const broad = await req('/api/drive/oauth/start', {
        method: 'POST',
        headers: authA,
        body: JSON.stringify({
          purpose: 'DRIVE_CONNECT',
          redirectUri: 'http://localhost:3000/cb',
          consentAccepted: true,
          scopes: ['https://www.googleapis.com/auth/drive'],
        }),
      });
      assert.equal(broad.status, 400);
    });

    await check('Google Sign-In link is independent from Google Drive authorization', async () => {
      state.lastUserSub = `sub_a_${suffix}`;
      state.lastUserEmail = `alice_${suffix}@example.test`;
      const s1 = await req('/api/drive/oauth/start', {
        method: 'POST',
        headers: authA,
        body: JSON.stringify({ purpose: 'SIGN_IN', redirectUri: 'http://localhost:3000/cb' }),
      });
      assert.equal(s1.ok, true);
      assert.equal(s1.body.pkceMethod, 'S256');
      assert.ok(s1.body.authorizationUrl.includes('code_challenge_method=S256'));

      const c1 = await req('/api/drive/oauth/callback', {
        method: 'POST',
        headers: authA,
        body: JSON.stringify({ purpose: 'SIGN_IN', code: 'auth-code-1', state: s1.body.state, nonce: s1.body.nonce }),
      });
      assert.equal(c1.ok, true);
      assert.equal(c1.body.driveAuthorized, false, 'SIGN_IN must NOT silently grant Drive access');
      assert.equal(c1.body.encryptedRefreshToken, undefined, 'Tokens must never be exposed');
      assert.equal(c1.body.accessToken, undefined);

      // State replay strictly rejected (403)
      const replay = await req('/api/drive/oauth/callback', {
        method: 'POST',
        headers: authA,
        body: JSON.stringify({ purpose: 'SIGN_IN', code: 'auth-code-1', state: s1.body.state }),
      });
      assert.equal(replay.status, 403);
    });

    await check('Independent Drive OAuth connect succeeds for Alice & Bob (encrypted refresh tokens)', async () => {
      for (const [u, auth, sub, email] of [
        [alice, authA, `sub_a_${suffix}`, `alice_${suffix}@example.test`],
        [bob, authB, `sub_b_${suffix}`, `bob_${suffix}@example.test`],
      ]) {
        state.lastUserSub = sub;
        state.lastUserEmail = email;
        const start = await req('/api/drive/oauth/start', {
          method: 'POST',
          headers: auth,
          body: JSON.stringify({ purpose: 'DRIVE_CONNECT', redirectUri: 'http://localhost:3000/cb', consentAccepted: true }),
        });
        assert.equal(start.ok, true);
        const cb = await req('/api/drive/oauth/callback', {
          method: 'POST',
          headers: auth,
          body: JSON.stringify({ purpose: 'DRIVE_CONNECT', code: `code-${u.user.id}`, state: start.body.state, nonce: start.body.nonce }),
        });
        assert.equal(cb.ok, true, JSON.stringify(cb.body));
        assert.equal(cb.body.driveAuthorized, true);
        assert.equal(cb.body.driveStatus, 'CONNECTED');
        assert.ok(!JSON.stringify(cb.body).includes('ya29.'), 'Access token leaked in response');
        assert.ok(!JSON.stringify(cb.body).includes('1//'), 'Refresh token leaked in response');
      }
    });

    let groupId;
    let uploadedFileId;
    let remoteDriveId;

    await check('Encrypted upload rejects unencrypted/HTML, supports resumable commit & size verification', async () => {
      const grp = await req('/api/conversations/group', {
        method: 'POST',
        headers: authA,
        body: JSON.stringify({ title: `V24 Group ${suffix}`, memberIds: [bob.user.id] }),
      });
      assert.equal(grp.ok, true);
      groupId = grp.body.id;

      // Reject unencrypted & SVG/HTML
      const unenc = await req('/api/drive/uploads/init', {
        method: 'POST',
        headers: authA,
        body: JSON.stringify({
          conversationId: groupId, category: 'UPLOADED_MEDIA', fileName: 'a.bin', mimeType: 'application/octet-stream',
          sizeBytes: 100, isEncrypted: false, iv: 'abc', sha256: 'deadbeef',
        }),
      });
      assert.equal(unenc.status, 400);

      const html = await req('/api/drive/uploads/init', {
        method: 'POST',
        headers: authA,
        body: JSON.stringify({
          conversationId: groupId, category: 'UPLOADED_MEDIA', fileName: 'x.html', mimeType: 'text/html',
          sizeBytes: 100, isEncrypted: true, iv: 'abc', sha256: 'deadbeef',
        }),
      });
      assert.equal(html.status, 400);

      // Valid init -> abort releases reservation & does NOT count quota
      const abortInit = await req('/api/drive/uploads/init', {
        method: 'POST',
        headers: authA,
        body: JSON.stringify({
          conversationId: groupId, category: 'UPLOADED_MEDIA', fileName: 'tmp.enc', mimeType: 'image/png',
          sizeBytes: 2048, isEncrypted: true, iv: 'iv1', sha256: 'a'.repeat(64),
        }),
      });
      assert.equal(abortInit.ok, true);
      await req(`/api/drive/uploads/${abortInit.body.fileRecordId}/abort`, { method: 'POST', headers: authA });
      const qAfterAbort = await req('/api/drive/quota', { headers: authA });
      assert.equal(qAfterAbort.body.usedBytes, 0);
      assert.equal(qAfterAbort.body.reservedBytes, 0);

      // Valid init -> size mismatch rejected -> exact size commit succeeds
      const init = await req('/api/drive/uploads/init', {
        method: 'POST',
        headers: authA,
        body: JSON.stringify({
          conversationId: groupId, category: 'UPLOADED_MEDIA', fileName: 'photo.enc', mimeType: 'image/png',
          sizeBytes: 4096, isEncrypted: true, iv: 'iv2', sha256: 'b'.repeat(64),
        }),
      });
      assert.equal(init.ok, true);
      uploadedFileId = init.body.fileRecordId;

      remoteDriveId = `gdrive_real_${suffix}`;
      state.files.set(remoteDriveId, { id: remoteDriveId, name: 'photo.enc', mimeType: 'application/octet-stream', size: 1234 });
      const badCommit = await req(`/api/drive/uploads/${uploadedFileId}/commit`, {
        method: 'POST',
        headers: authA,
        body: JSON.stringify({ driveFileId: remoteDriveId }),
      });
      assert.equal(badCommit.status, 400);

      state.files.set(remoteDriveId, { id: remoteDriveId, name: 'photo.enc', mimeType: 'application/octet-stream', size: 4096 });
      const goodCommit = await req(`/api/drive/uploads/${uploadedFileId}/commit`, {
        method: 'POST',
        headers: authA,
        body: JSON.stringify({ driveFileId: remoteDriveId }),
      });
      assert.equal(goodCommit.ok, true);
      const qNow = await req('/api/drive/quota', { headers: authA });
      assert.equal(qNow.body.usedBytes, 4096);
    });

    await check('Sharing grants Bob access, blocks Mallory (403), and revokes Bob on group removal', async () => {
      const share = await req(`/api/drive/files/${uploadedFileId}/share`, {
        method: 'POST',
        headers: authA,
        body: JSON.stringify({
          senderPublicKeyJwk: alice.kp.pubStr,
          envelopes: [
            { recipientUserId: alice.user.id, recipientDeviceId: alice.deviceId, wrappedKey: 'wkA', wrapIv: 'ivA' },
            { recipientUserId: bob.user.id, recipientDeviceId: bob.deviceId, wrappedKey: 'wkB', wrapIv: 'ivB' },
          ],
        }),
      });
      assert.equal(share.ok, true, JSON.stringify(share.body));

      // Bob can access; Mallory blocked (403); Bob's quota stays 0 (received files not counted!)
      const bobAccess = await req(`/api/drive/files/${uploadedFileId}/access`, { headers: authB });
      assert.equal(bobAccess.ok, true);
      assert.equal(bobAccess.body.driveFileId, remoteDriveId);
      const bobQuota = await req('/api/drive/quota', { headers: authB });
      assert.equal(bobQuota.body.usedBytes, 0, 'Received files MUST NOT count toward recipient quota');

      const malAccess = await req(`/api/drive/files/${uploadedFileId}/access`, { headers: authM });
      assert.equal(malAccess.status, 403);

      // Remove Bob from group -> revoke Drive permission -> Bob loses access (403)
      const rem = await req(`/api/conversations/${groupId}/members/${bob.user.id}`, { method: 'DELETE', headers: authA });
      assert.equal(rem.ok, true);
      const rev = await req(`/api/drive/conversations/${groupId}/revoke/${bob.user.id}`, { method: 'POST', headers: authA });
      assert.equal(rev.ok, true);
      assert.equal(rev.body.revokedCount, 1);

      const bobAfter = await req(`/api/drive/files/${uploadedFileId}/access`, { headers: authB });
      assert.equal(bobAfter.status, 403);
    });

    await check('Concurrent 1 GB quota reservations serialize under FOR UPDATE (reject over-allocation with 507)', async () => {
      // Bob has 0 used; fire 11 concurrent 100 MiB reservations (1100 MiB > 1024 MiB)
      const size100Mb = 100 * 1024 * 1024;
      const results = await Promise.all(
        Array.from({ length: 11 }, (_, idx) =>
          req('/api/drive/uploads/init', {
            method: 'POST',
            headers: authB,
            body: JSON.stringify({
              category: 'SAVED_FILE',
              fileName: `chunk_${idx}.enc`,
              mimeType: 'application/octet-stream',
              sizeBytes: size100Mb,
              isEncrypted: true,
              iv: `iv${idx}`,
              sha256: String(idx).padStart(64, '0'),
            }),
          }),
        ),
      );
      const okOnes = results.filter((r) => r.ok);
      const rejected = results.filter((r) => r.status === 507);
      assert.equal(okOnes.length, 10, `Expected exactly 10 reservations within 1 GiB, got ${okOnes.length}`);
      assert.equal(rejected.length, 1, `Expected 1 over-quota 507 rejection, got ${rejected.length}`);
      // Clean up Bob's reservations
      for (const r of okOnes) {
        await req(`/api/drive/uploads/${r.body.fileRecordId}/abort`, { method: 'POST', headers: authB });
      }
      const qCheck = await req('/api/drive/quota', { headers: authB });
      assert.equal(qCheck.body.reservedBytes, 0);
      assert.ok(qCheck.body.alerts.some((a) => a.level === 'WARN_80' || a.level === 'LIMIT_100'));
    });

    await check('Encrypted backups in appDataFolder reject server keys, prevent duplicates, and detect corruption', async () => {
      const init = await req('/api/drive/uploads/init', {
        method: 'POST',
        headers: authA,
        body: JSON.stringify({
          category: 'ENCRYPTED_BACKUP', fileName: 'backup-v1.enc', mimeType: 'application/octet-stream',
          sizeBytes: 2048, isEncrypted: true, iv: 'biv1', sha256: 'c'.repeat(64),
        }),
      });
      assert.equal(init.ok, true);
      assert.equal(init.body.driveArea, 'APP_DATA');
      const bDriveId = `gdrive_bk_${suffix}`;
      state.files.set(bDriveId, { id: bDriveId, name: 'backup-v1.enc', mimeType: 'application/octet-stream', size: 2048 });
      const committed = await req(`/api/drive/uploads/${init.body.fileRecordId}/commit`, {
        method: 'POST',
        headers: authA,
        body: JSON.stringify({ driveFileId: bDriveId }),
      });
      assert.equal(committed.ok, true);

      // Server MUST reject any backup decryption key / passphrase
      const keyLeak = await req('/api/drive/backups', {
        method: 'POST',
        headers: authA,
        body: JSON.stringify({
          driveFileRecordId: init.body.fileRecordId,
          contentSha256: 'd'.repeat(64),
          idempotencyKey: 'bk-1',
          passphrase: 'super-secret-never-send',
        }),
      });
      assert.equal(keyLeak.status, 400);

      const m1 = await req('/api/drive/backups', {
        method: 'POST',
        headers: authA,
        body: JSON.stringify({
          driveFileRecordId: init.body.fileRecordId,
          contentSha256: 'd'.repeat(64),
          idempotencyKey: 'bk-1',
          conversationCount: 2,
          messageCount: 15,
        }),
      });
      assert.equal(m1.ok, true);
      assert.equal(m1.body.backupVersion, 1);

      // Duplicate prevented
      const dup = await req('/api/drive/backups', {
        method: 'POST',
        headers: authA,
        body: JSON.stringify({
          driveFileRecordId: init.body.fileRecordId,
          contentSha256: 'd'.repeat(64),
          idempotencyKey: 'bk-2',
        }),
      });
      assert.equal(dup.body.duplicatePrevented, true);

      // Valid verify succeeds; corrupted hash fails & marks CORRUPTED -> blocks restore
      const vOk = await req(`/api/drive/backups/${m1.body.id}/verify`, {
        method: 'POST',
        headers: authA,
        body: JSON.stringify({ reportedSha256: 'd'.repeat(64) }),
      });
      assert.equal(vOk.body.status, 'VERIFIED');

      const vBad = await req(`/api/drive/backups/${m1.body.id}/verify`, {
        method: 'POST',
        headers: authA,
        body: JSON.stringify({ reportedSha256: 'e'.repeat(64) }),
      });
      assert.equal(vBad.status, 400);

      const resBlocked = await req(`/api/drive/backups/${m1.body.id}/restored`, { method: 'POST', headers: authA });
      assert.equal(resBlocked.status, 400);
    });

    await check('Text messaging continues working during Google Drive outage & quota exhaustion', async () => {
      state.mode = 'quota_exhausted';
      const qFail = await req('/api/drive/uploads/init', {
        method: 'POST',
        headers: authA,
        body: JSON.stringify({
          category: 'SAVED_FILE', fileName: 'big.enc', mimeType: 'application/octet-stream',
          sizeBytes: 1024, isEncrypted: true, iv: 'ivQ', sha256: 'f'.repeat(64),
        }),
      });
      assert.equal(qFail.status, 507);

      state.mode = 'outage';
      // Direct encrypted text message between Alice and Bob MUST succeed unaffected
      const dm = await req('/api/conversations/direct', {
        method: 'POST',
        headers: authA,
        body: JSON.stringify({ targetUserId: bob.user.id }),
      });
      assert.equal(dm.ok, true);
      const msg = await req(`/api/conversations/${dm.body.id}/messages`, {
        method: 'POST',
        headers: authA,
        body: JSON.stringify({
          clientMessageId: crypto.randomUUID(),
          protocol: 'e2ee-ecdh-p256-aes256gcm-v1',
          ciphertext: Buffer.from('encrypted-during-drive-outage').toString('base64'),
          iv: crypto.randomBytes(12).toString('base64'),
        }),
      });
      assert.equal(msg.ok, true, 'Text messaging MUST NEVER be blocked by Drive outage');

      // Revoked token transitions Drive status cleanly
      state.mode = 'revoked';
      const revCheck = await req('/api/drive/uploads/init', {
        method: 'POST',
        headers: authA,
        body: JSON.stringify({
          category: 'SAVED_FILE', fileName: 'after-rev.enc', mimeType: 'application/octet-stream',
          sizeBytes: 512, isEncrypted: true, iv: 'ivR', sha256: '1'.repeat(64),
        }),
      });
      assert.equal(revCheck.status, 401);
      const stAfter = await req('/api/drive/status', { headers: authA });
      assert.equal(stAfter.body.driveStatus, 'REVOKED');

      // Disconnect revokes & clears local encrypted token
      state.mode = 'normal';
      const disc = await req('/api/drive/disconnect', { method: 'POST', headers: authB });
      assert.equal(disc.body.disconnected, true);
      assert.ok(state.revokedTokens.length >= 1, 'Expected remote Google revoke call');
    });

    console.log(`\n🎉 ALL ${passed}/${passed} ZYRO CONNECT V2.4 HYBRID STORAGE TESTS PASSED!\n`);
  } finally {
    server.close();
  }
}

run().catch((err) => {
  console.error('\n❌ V2.4 SUITE FAILED:', err);
  process.exit(1);
});
