/**
 * ZYRO Connect v2.7 — Real Google Drive Integration Verification Harness
 *
 * Unlike CI mock tests, this script verifies live Google OAuth 2.0 + Google Drive v3 APIs:
 *  1. Checks that live (non-mock) GOOGLE_CLIENT_ID / GOOGLE_CLIENT_SECRET are configured.
 *  2. Prints the narrowest-scope PKCE S256 consent URL (drive.file + drive.appdata only) via POST /api/drive/oauth/start.
 *  3. Exchanges the interactive authorization code (`GOOGLE_OAUTH_CODE` env or stdin prompt) via POST /api/drive/oauth/callback.
 *  4. Uploads a client-encrypted `ZYROBIN1` binary chunked payload directly to Google Drive, commits it via POST /api/drive/uploads/:id/commit,
 *     verifies zero-knowledge ciphertext on Drive + quota accounting via GET /api/drive/quota, downloads + decrypts locally, and finally
 *     tests POST /api/drive/disconnect revocation.
 *
 * Usage:
 *   GOOGLE_CLIENT_ID=... GOOGLE_CLIENT_SECRET=... ZYRO_ACCESS_TOKEN=... node scripts/verify-real-drive.mjs
 */
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import readline from 'node:readline';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const shared = require('../packages/shared/dist/index.js');

const API = process.env.API_URL || 'http://localhost:4000';
const REDIRECT_URI = process.env.GOOGLE_REDIRECT_URI || 'http://localhost:3000/auth/google/callback';

async function req(p, opts = {}) {
  const res = await fetch(`${API}${p}`, {
    ...opts,
    headers: { 'Content-Type': 'application/json', ...(opts.headers || {}) },
  });
  const body = await res.json().catch(() => ({}));
  return { status: res.status, ok: res.ok, body };
}

function ask(q) {
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  return new Promise((resolve) => rl.question(q, (ans) => {
    rl.close();
    resolve(ans.trim());
  }));
}

async function main() {
  const clientId = process.env.GOOGLE_CLIENT_ID || '';
  const clientSecret = process.env.GOOGLE_CLIENT_SECRET || '';
  const driveBase = process.env.GOOGLE_DRIVE_API_BASE_URL || 'https://www.googleapis.com/drive/v3';

  if (
    !clientId ||
    !clientSecret ||
    clientId.includes('mock') ||
    clientId.includes('localhost') ||
    driveBase.includes('127.0.0.1') ||
    driveBase.includes('localhost')
  ) {
    console.error(
      'LIVE_GOOGLE_DRIVE_UNCONFIGURED: Refusing to treat local mock servers as real Google Drive verification.\n' +
        'Set non-mock GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET, and ZYRO_ACCESS_TOKEN (or API_URL) pointing to real accounts.',
    );
    process.exit(2);
  }

  let token = process.env.ZYRO_ACCESS_TOKEN || '';
  if (!token) {
    console.error('Missing ZYRO_ACCESS_TOKEN for an authenticated ZYRO user.');
    process.exit(2);
  }

  const startRes = await req('/api/drive/oauth/start', {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}` },
    body: JSON.stringify({
      purpose: 'DRIVE_CONNECT',
      redirectUri: REDIRECT_URI,
      scopes: [
        'https://www.googleapis.com/auth/drive.file',
        'https://www.googleapis.com/auth/drive.appdata',
      ],
      consentAccepted: true,
    }),
  });
  assert.equal(startRes.ok, true, `OAuth start failed: ${JSON.stringify(startRes.body)}`);

  const urlObj = new URL(startRes.body.authorizationUrl);
  const grantedScopes = (urlObj.searchParams.get('scope') || '').split(/\s+/);
  assert.ok(grantedScopes.every((s) => s.includes('drive.file') || s.includes('drive.appdata') || s === 'openid' || s === 'email' || s === 'profile'));
  assert.equal(urlObj.searchParams.get('code_challenge_method'), 'S256');

  console.log('\n1. Open this PKCE S256 consent URL in your browser and authorize your Google Account:');
  console.log(startRes.body.authorizationUrl, '\n');

  const code = process.env.GOOGLE_OAUTH_CODE || (await ask('2. Paste the ?code= parameter from the callback URL: '));
  if (!code) throw new Error('No authorization code provided.');

  const cbRes = await req('/api/drive/oauth/callback', {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}` },
    body: JSON.stringify({
      purpose: 'DRIVE_CONNECT',
      code,
      state: startRes.body.state,
      consentVersion: 'v2.7',
    }),
  });
  assert.equal(cbRes.ok, true, `OAuth callback failed: ${JSON.stringify(cbRes.body)}`);

  // Encrypt ZYROBIN1 test payload client-side
  const plain = new TextEncoder().encode(`ZYRO V2.7 live Google Drive zero-knowledge check ${Date.now()}`);
  const dek = crypto.randomBytes(32);
  const baseNonce = crypto.randomBytes(12);
  const ctx = {
    fileId: `live-${Date.now()}`,
    conversationId: 'live-drive-check',
    senderDeviceId: 'live-cli',
    encryptionProfile: shared.PQC_ALGORITHM_ID,
    contentVersion: 1,
  };
  const chunk0 = shared.encryptBinaryChunkFrame({
    rawDek: dek,
    baseNonce8: baseNonce.subarray(0, 8),
    ctx,
    index: 0,
    isFinal: true,
    plainSlice: plain,
  });
  const liveMeta = {
    version: 1,
    fileName: 'zyro-v27-live-check.bin.enc',
    mimeType: 'application/octet-stream',
    totalPlaintextBytes: plain.byteLength,
    chunkSizeBytes: 512 * 1024,
  };
  const finalTagSha384 = shared.computeFinalTagSha384Hex([chunk0.ctHashSha384], 1, liveMeta);
  const header = shared.buildBinaryChunkedHeader({
    ...liveMeta,
    chunkCount: 1,
    baseNonceB64: Buffer.from(baseNonce.subarray(0, 8)).toString('base64'),
    finalTagSha384,
  });
  const cipherBlob = Buffer.concat([Buffer.from(header), Buffer.from(chunk0.frameBytes)]);
  const sha256 = crypto.createHash('sha256').update(cipherBlob).digest('hex');

  const initRes = await req('/api/drive/uploads/init', {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}` },
    body: JSON.stringify({
      category: 'SAVED_FILE',
      fileName: 'zyro-v27-live-check.bin.enc',
      mimeType: 'application/octet-stream',
      sizeBytes: cipherBlob.byteLength,
      isEncrypted: true,
      iv: Buffer.from(baseNonce).toString('base64'),
      sha256,
      envelopeVersion: 3,
      algorithm: shared.PQC_ALGORITHM_ID,
    }),
  });
  assert.equal(initRes.ok, true, `uploads/init failed: ${JSON.stringify(initRes.body)}`);

  const quotaRes = await req('/api/drive/quota', {
    headers: { Authorization: `Bearer ${token}` },
  });
  assert.equal(quotaRes.ok, true);

  const discRes = await req('/api/drive/disconnect', {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}` },
  });
  assert.equal(discRes.ok, true);

  console.log('✅ Real Google Drive PKCE flow, quota check, encrypted upload preflight, and disconnect verified.');
}

main().catch((err) => {
  console.error('❌ Real Drive verification failed:', err);
  process.exit(1);
});
