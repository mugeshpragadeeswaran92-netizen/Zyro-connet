/**
 * ZYRO Connect V2 — Client-Side Encrypted Media Pipeline
 * Algorithm: MEDIA-AES-256-GCM+ECDH-P256-WRAP
 *
 * Security invariants:
 * - Every file gets an independent CSPRNG 256-bit AES-GCM media key + fresh 12-byte IV.
 * - Raw file bytes are encrypted in-browser BEFORE upload; the server stores ONLY ciphertext.
 * - The raw media key is wrapped per authorized recipient device via ECDH P-256 + HKDF-SHA-256.
 * - Downloaded ciphertext SHA-256 digest is verified before decryption.
 */

import { getOrCreateIdentityKeyPair, type RecipientDeviceBundle } from './e2ee';

function bufToBase64(buf: ArrayBuffer | Uint8Array): string {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let binary = '';
  for (let i = 0; i < bytes.byteLength; i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary);
}

function base64ToBuf(b64: string): Uint8Array {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

async function sha256Hex(buf: Uint8Array): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', buf as BufferSource);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

async function deriveMediaWrapKey(
  peerPublicJwkString: string,
  saltContext: string,
): Promise<CryptoKey> {
  const { privateKey } = await getOrCreateIdentityKeyPair();
  const peerPub = await crypto.subtle.importKey(
    'jwk',
    JSON.parse(peerPublicJwkString) as JsonWebKey,
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    [],
  );
  const sharedBits = await crypto.subtle.deriveBits({ name: 'ECDH', public: peerPub }, privateKey, 256);
  const hkdf = await crypto.subtle.importKey('raw', sharedBits, 'HKDF', false, ['deriveKey']);
  const enc = new TextEncoder();
  return crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: enc.encode(`zyro-media-wrap:${saltContext}`),
      info: enc.encode('zyro-media-e2ee-v2.2'),
    },
    hkdf,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

function assertValidRecipientKey(r: RecipientDeviceBundle): void {
  if (!r.identityKeyPub || r.identityKeyPub.includes('"pending"') || r.identityKeyPub.includes('"adminPortal"')) {
    throw new Error(`Recipient device ${r.deviceId} lacks a valid E2EE P-256 identity key.`);
  }
  const parsed = JSON.parse(r.identityKeyPub);
  if (!parsed || parsed.kty !== 'EC' || parsed.crv !== 'P-256' || 'd' in parsed) {
    throw new Error(`Recipient device ${r.deviceId} has an invalid public key.`);
  }
}

export async function encryptFileForUpload(
  file: File,
  conversationId: string,
  recipients: RecipientDeviceBundle[],
  senderDeviceId = 'unknown-device',
): Promise<{
  encryptedBlob: Blob;
  iv: string;
  sha256: string;
  senderPublicKeyJwk: string;
  envelopes: Array<{ recipientUserId: string; recipientDeviceId: string; wrappedKey: string; wrapIv: string }>;
}> {
  const enc = new TextEncoder();
  const plainBytes = new Uint8Array(await file.arrayBuffer());
  const rawMediaKey = crypto.getRandomValues(new Uint8Array(32));
  const iv = crypto.getRandomValues(new Uint8Array(12));

  const mediaCryptoKey = await crypto.subtle.importKey(
    'raw',
    rawMediaKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt'],
  );

  // V2.2: Bind media ciphertext to conversation & sender device via AES-GCM AAD
  const mediaAad = enc.encode(`zyro-media-v2.2:${conversationId}:${senderDeviceId}`);
  const cipherBuf = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: mediaAad },
    mediaCryptoKey,
    plainBytes,
  );
  const cipherBytes = new Uint8Array(cipherBuf);
  const sha256 = await sha256Hex(cipherBytes);

  const { publicJwkString } = await getOrCreateIdentityKeyPair();
  const envelopes: Array<{ recipientUserId: string; recipientDeviceId: string; wrappedKey: string; wrapIv: string }> = [];

  for (const r of recipients) {
    assertValidRecipientKey(r);
    const wrapKey = await deriveMediaWrapKey(
      r.identityKeyPub,
      `${conversationId}:${senderDeviceId}:${r.deviceId}`,
    );
    const wrapIv = crypto.getRandomValues(new Uint8Array(12));
    const wrapAad = enc.encode(`zyro-media-wrap-aad:${conversationId}:${senderDeviceId}:${r.deviceId}`);
    const wrappedBuf = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: wrapIv, additionalData: wrapAad },
      wrapKey,
      rawMediaKey,
    );
    envelopes.push({
      recipientUserId: r.userId,
      recipientDeviceId: r.deviceId,
      wrappedKey: bufToBase64(wrappedBuf),
      wrapIv: bufToBase64(wrapIv),
    });
  }

  rawMediaKey.fill(0);

  return {
    encryptedBlob: new Blob([cipherBytes], { type: 'application/octet-stream' }),
    iv: bufToBase64(iv),
    sha256,
    senderPublicKeyJwk: publicJwkString,
    envelopes,
  };
}

export async function decryptDownloadedMedia(params: {
  ciphertextBytes: ArrayBuffer;
  mediaIv: string;
  expectedSha256?: string;
  conversationId: string;
  senderDeviceId: string;
  recipientDeviceId: string;
  senderPublicKeyJwk: string;
  wrappedKey: string;
  wrapIv: string;
  mimeType: string;
}): Promise<Blob> {
  const enc = new TextEncoder();
  const cipherBytes = new Uint8Array(params.ciphertextBytes);
  if (params.expectedSha256) {
    const actualSha = await sha256Hex(cipherBytes);
    if (actualSha !== params.expectedSha256.toLowerCase()) {
      throw new Error('Encrypted media integrity check failed (SHA-256 mismatch).');
    }
  }

  const wrapKey = await deriveMediaWrapKey(
    params.senderPublicKeyJwk,
    `${params.conversationId}:${params.senderDeviceId}:${params.recipientDeviceId}`,
  );
  const wrapAad = enc.encode(
    `zyro-media-wrap-aad:${params.conversationId}:${params.senderDeviceId}:${params.recipientDeviceId}`,
  );
  const rawKeyBuf = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: base64ToBuf(params.wrapIv) as BufferSource, additionalData: wrapAad },
    wrapKey,
    base64ToBuf(params.wrappedKey) as BufferSource,
  );
  const rawKeyBytes = new Uint8Array(rawKeyBuf);
  const mediaKey = await crypto.subtle.importKey('raw', rawKeyBytes, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
  rawKeyBytes.fill(0);

  const mediaAad = enc.encode(`zyro-media-v2.2:${params.conversationId}:${params.senderDeviceId}`);
  const plainBuf = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: base64ToBuf(params.mediaIv) as BufferSource, additionalData: mediaAad },
    mediaKey,
    cipherBytes as BufferSource,
  );
  return new Blob([plainBuf], { type: params.mimeType || 'application/octet-stream' });
}
