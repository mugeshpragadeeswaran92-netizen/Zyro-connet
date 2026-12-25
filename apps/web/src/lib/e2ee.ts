/**
 * ZYRO Connect Client-Side End-to-End Encryption (Web Crypto API)
 *
 * Protocols:
 *  - Direct 1:1 conversations: e2ee-ecdh-p256-aes256gcm-v1
 *    (ECDH P-256 + HKDF-SHA-256 + AES-256-GCM with fresh 12-byte random IV per message)
 *  - Group conversations: e2ee-sender-key-v1
 *    (Per-epoch CSPRNG 256-bit AES-GCM sender keys wrapped per-recipient-device via
 *     ECDH P-256 + HKDF-SHA-256 + AES-256-GCM; epoch rotates on add/remove/revoke)
 *
 * Key Storage Hardening (v0.2 Phase 1):
 *  - Identity private keys (ECDH P-256) are generated with `extractable: false` and
 *    persisted ONLY as non-extractable CryptoKey handles inside IndexedDB
 *    (`zyro_connect_keystore_v2`). Raw private key bytes are NEVER stored in localStorage
 *    and cannot be exported via Web Crypto `exportKey()`.
 *  - Legacy conversation-ID-derived fallback keys (`zyro-group-envelope-v1`) have been
 *    COMPLETELY REMOVED.
 *
 * Honest Security Disclosure:
 *  - This is NOT Signal Protocol (`libsignal` Double Ratchet) and NOT formally audited
 *    MLS (RFC 9420). Do not claim Signal-level security until an audited protocol
 *    library replaces these Web Crypto primitives.
 *  - Non-extractable IndexedDB keys prevent casual exfiltration / localStorage scraping,
 *    but must be combined with strict CSP to reduce same-origin XSS confused-deputy risk.
 */

import {
  buildGroupMessageAadV1,
  formatSafetyNumberFromHash,
  type GroupMessageAadContext,
  type SafetyNumberResult,
} from '@zyro/shared';

export const DIRECT_E2EE_PROTOCOL = 'e2ee-ecdh-p256-aes256gcm-v1';
export const GROUP_E2EE_PROTOCOL = 'e2ee-sender-key-v1';

const KEYSTORE_DB_NAME = 'zyro_connect_keystore_v2';
const KEYSTORE_DB_VERSION = 1;
const STORE_IDENTITY = 'identity_keys';
const STORE_SENDER_KEYS = 'group_sender_keys';

// Legacy v0.1.0 localStorage keys (migrated & deleted immediately)
const LEGACY_PRIV_KEY = 'zyro_e2ee_identity_priv_jwk';
const LEGACY_PUB_KEY = 'zyro_e2ee_identity_pub_jwk';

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

function openKeyStore(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(KEYSTORE_DB_NAME, KEYSTORE_DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE_IDENTITY)) {
        db.createObjectStore(STORE_IDENTITY, { keyPath: 'id' });
      }
      if (!db.objectStoreNames.contains(STORE_SENDER_KEYS)) {
        db.createObjectStore(STORE_SENDER_KEYS, { keyPath: 'id' });
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function idbGet<T>(storeName: string, key: string): Promise<T | null> {
  const db = await openKeyStore();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(storeName, 'readonly');
    const req = tx.objectStore(storeName).get(key);
    req.onsuccess = () => resolve((req.result as T) ?? null);
    req.onerror = () => reject(req.error);
  });
}

async function idbPut<T>(storeName: string, value: T): Promise<void> {
  const db = await openKeyStore();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(storeName, 'readwrite');
    tx.objectStore(storeName).put(value);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}

interface StoredIdentity {
  id: string;
  publicJwk: JsonWebKey;
  publicJwkString: string;
  privateKey: CryptoKey; // non-extractable CryptoKey
  createdAt: number;
}

interface StoredSenderKey {
  id: string; // `${conversationId}:${epoch}:${senderDeviceId}`
  key: CryptoKey; // non-extractable AES-256-GCM CryptoKey
  createdAt: number;
}

// Memory-only fallback strictly for SSR / environments without IndexedDB
let memoryIdentity: StoredIdentity | null = null;

function isValidPublicJwkString(s?: string | null): s is string {
  if (!s) return false;
  if (s.includes('"pending"') || s.includes('"adminPortal"')) return false;
  try {
    const parsed = JSON.parse(s);
    return parsed && parsed.kty === 'EC' && parsed.crv === 'P-256' && !('d' in parsed);
  } catch {
    return false;
  }
}

export async function getOrCreateIdentityKeyPair(): Promise<{
  publicJwk: JsonWebKey;
  publicJwkString: string;
  privateKey: CryptoKey;
}> {
  if (typeof window === 'undefined' || typeof indexedDB === 'undefined') {
    if (memoryIdentity) return memoryIdentity;
    const pair = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
    const publicJwk = await crypto.subtle.exportKey('jwk', pair.publicKey);
    const publicJwkString = JSON.stringify(publicJwk);
    memoryIdentity = { id: 'primary', publicJwk, publicJwkString, privateKey: pair.privateKey, createdAt: Date.now() };
    return memoryIdentity;
  }

  // 1. Check hardened IndexedDB keystore first
  const existing = await idbGet<StoredIdentity>(STORE_IDENTITY, 'primary');
  if (existing && existing.privateKey && !existing.privateKey.extractable) {
    // Scrub any leftover legacy key in localStorage if present
    localStorage.removeItem(LEGACY_PRIV_KEY);
    return {
      publicJwk: existing.publicJwk,
      publicJwkString: existing.publicJwkString,
      privateKey: existing.privateKey,
    };
  }

  // 2. Migrate legacy localStorage v0.1.0 JWK into non-extractable IndexedDB key and wipe localStorage immediately
  const legacyPriv = localStorage.getItem(LEGACY_PRIV_KEY);
  const legacyPub = localStorage.getItem(LEGACY_PUB_KEY);
  if (legacyPriv && legacyPub) {
    try {
      const publicJwk = JSON.parse(legacyPub) as JsonWebKey;
      const privateJwk = JSON.parse(legacyPriv) as JsonWebKey;
      const nonExtractablePriv = await crypto.subtle.importKey(
        'jwk',
        privateJwk,
        { name: 'ECDH', namedCurve: 'P-256' },
        false, // LOCKED: non-extractable
        ['deriveBits'],
      );
      const record: StoredIdentity = {
        id: 'primary',
        publicJwk,
        publicJwkString: legacyPub,
        privateKey: nonExtractablePriv,
        createdAt: Date.now(),
      };
      await idbPut(STORE_IDENTITY, record);
      localStorage.removeItem(LEGACY_PRIV_KEY);
      localStorage.removeItem(LEGACY_PUB_KEY);
      return { publicJwk, publicJwkString: legacyPub, privateKey: nonExtractablePriv };
    } catch {
      localStorage.removeItem(LEGACY_PRIV_KEY);
      localStorage.removeItem(LEGACY_PUB_KEY);
    }
  }

  // 3. Generate brand-new non-extractable ECDH P-256 keypair
  const pair = await crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    false, // Private key is NEVER extractable
    ['deriveBits'],
  );

  // Public key is safe to export as JWK for server directory distribution
  const publicJwk = await crypto.subtle.exportKey('jwk', pair.publicKey);
  const publicJwkString = JSON.stringify(publicJwk);

  await idbPut<StoredIdentity>(STORE_IDENTITY, {
    id: 'primary',
    publicJwk,
    publicJwkString,
    privateKey: pair.privateKey,
    createdAt: Date.now(),
  });

  // Never store private key in localStorage
  localStorage.removeItem(LEGACY_PRIV_KEY);
  localStorage.removeItem(LEGACY_PUB_KEY);

  return { publicJwk, publicJwkString, privateKey: pair.privateKey };
}

async function derivePairwiseAesKey(
  peerPublicJwkString: string,
  saltText: string,
  infoText: string,
): Promise<CryptoKey> {
  if (!isValidPublicJwkString(peerPublicJwkString)) {
    throw new Error('Recipient does not have a valid ECDH P-256 public key registered.');
  }
  const { privateKey } = await getOrCreateIdentityKeyPair();
  const peerJwk = JSON.parse(peerPublicJwkString) as JsonWebKey;
  const peerPub = await crypto.subtle.importKey(
    'jwk',
    peerJwk,
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    [],
  );

  const sharedBits = await crypto.subtle.deriveBits({ name: 'ECDH', public: peerPub }, privateKey, 256);
  const hkdfKey = await crypto.subtle.importKey('raw', sharedBits, 'HKDF', false, ['deriveKey']);
  const enc = new TextEncoder();
  return crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: enc.encode(saltText),
      info: enc.encode(infoText),
    },
    hkdfKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

// --- Direct 1:1 Encryption (e2ee-ecdh-p256-aes256gcm-v1) ---

export async function encryptMessage(
  plaintext: string,
  conversationId: string,
  peerPublicJwkString?: string | null,
): Promise<{ ciphertext: string; iv: string; protocol: string }> {
  if (!isValidPublicJwkString(peerPublicJwkString)) {
    throw new Error(
      'Cannot send unencrypted message: peer device has no valid ECDH P-256 public key. Legacy fallback encryption has been removed.',
    );
  }
  const ivBytes = crypto.getRandomValues(new Uint8Array(12));
  const key = await derivePairwiseAesKey(
    peerPublicJwkString,
    `zyro-connect:${conversationId}`,
    'zyro-dm-aes256gcm-v1',
  );
  const cipherBuf = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: ivBytes },
    key,
    new TextEncoder().encode(plaintext),
  );
  return {
    ciphertext: bufToBase64(cipherBuf),
    iv: bufToBase64(ivBytes),
    protocol: DIRECT_E2EE_PROTOCOL,
  };
}

export async function decryptMessage(
  ciphertext: string,
  iv: string,
  conversationId: string,
  protocol: string,
  peerPublicJwkString?: string | null,
): Promise<string> {
  if (protocol === 'zyro-group-envelope-v1') {
    return '[Legacy insecure group message rejected by v0.2 security policy]';
  }
  if (!isValidPublicJwkString(peerPublicJwkString)) {
    return '[Encrypted message — peer public key unavailable]';
  }
  try {
    const key = await derivePairwiseAesKey(
      peerPublicJwkString,
      `zyro-connect:${conversationId}`,
      'zyro-dm-aes256gcm-v1',
    );
    const plainBuf = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: base64ToBuf(iv) as BufferSource },
      key,
      base64ToBuf(ciphertext) as BufferSource,
    );
    return new TextDecoder().decode(plainBuf);
  } catch {
    return '[Encrypted message — key mismatch or sent from another device session]';
  }
}

// --- Group Sender-Key Encryption (e2ee-sender-key-v1) ---

export interface RecipientDeviceBundle {
  userId: string;
  deviceId: string;
  identityKeyPub: string;
}

export interface WrappedSenderKeyEnvelope {
  recipientUserId: string;
  recipientDeviceId: string;
  wrappedKey: string;
  wrapIv: string;
}

function senderKeyStoreId(conversationId: string, epoch: number, senderDeviceId: string): string {
  return `${conversationId}:${epoch}:${senderDeviceId}`;
}

export async function getStoredGroupSenderKey(
  conversationId: string,
  epoch: number,
  senderDeviceId: string,
): Promise<CryptoKey | null> {
  if (typeof indexedDB === 'undefined') return null;
  const entry = await idbGet<StoredSenderKey>(STORE_SENDER_KEYS, senderKeyStoreId(conversationId, epoch, senderDeviceId));
  return entry?.key ?? null;
}

/**
 * Generates a fresh CSPRNG 256-bit AES-GCM group sender key for (conversationId, epoch, senderDeviceId),
 * wraps it individually for every authorized active device using ECDH P-256 + HKDF + AES-256-GCM,
 * and stores only a non-extractable CryptoKey locally in IndexedDB.
 */
export async function createAndWrapGroupSenderKey(params: {
  conversationId: string;
  epoch: number;
  senderDeviceId: string;
  recipients: RecipientDeviceBundle[];
}): Promise<{
  senderPublicKeyJwk: string;
  envelopes: WrappedSenderKeyEnvelope[];
  senderKey: CryptoKey;
}> {
  const { publicJwkString } = await getOrCreateIdentityKeyPair();
  const rawSenderKey = crypto.getRandomValues(new Uint8Array(32));

  const envelopes: WrappedSenderKeyEnvelope[] = [];
  for (const r of params.recipients) {
    if (!isValidPublicJwkString(r.identityKeyPub)) continue;
    const wrapKey = await derivePairwiseAesKey(
      r.identityKeyPub,
      `zyro-group-wrap:${params.conversationId}:epoch:${params.epoch}`,
      'zyro-sender-key-wrap-v1',
    );
    const wrapIv = crypto.getRandomValues(new Uint8Array(12));
    const wrappedBuf = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: wrapIv }, wrapKey, rawSenderKey);
    envelopes.push({
      recipientUserId: r.userId,
      recipientDeviceId: r.deviceId,
      wrappedKey: bufToBase64(wrappedBuf),
      wrapIv: bufToBase64(wrapIv),
    });
  }

  // Import into non-extractable CryptoKey & zero raw key buffer immediately
  const senderKey = await crypto.subtle.importKey(
    'raw',
    rawSenderKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
  rawSenderKey.fill(0);

  if (typeof indexedDB !== 'undefined') {
    await idbPut<StoredSenderKey>(STORE_SENDER_KEYS, {
      id: senderKeyStoreId(params.conversationId, params.epoch, params.senderDeviceId),
      key: senderKey,
      createdAt: Date.now(),
    });
  }

  return { senderPublicKeyJwk: publicJwkString, envelopes, senderKey };
}

export async function unwrapAndStoreGroupSenderKey(params: {
  conversationId: string;
  epoch: number;
  senderDeviceId: string;
  senderPublicKeyJwk: string;
  wrappedKey: string;
  wrapIv: string;
}): Promise<CryptoKey> {
  const wrapKey = await derivePairwiseAesKey(
    params.senderPublicKeyJwk,
    `zyro-group-wrap:${params.conversationId}:epoch:${params.epoch}`,
    'zyro-sender-key-wrap-v1',
  );
  const rawBuf = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: base64ToBuf(params.wrapIv) as BufferSource },
    wrapKey,
    base64ToBuf(params.wrappedKey) as BufferSource,
  );
  const rawBytes = new Uint8Array(rawBuf);
  const key = await crypto.subtle.importKey(
    'raw',
    rawBytes,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
  rawBytes.fill(0);

  if (typeof indexedDB !== 'undefined') {
    await idbPut<StoredSenderKey>(STORE_SENDER_KEYS, {
      id: senderKeyStoreId(params.conversationId, params.epoch, params.senderDeviceId),
      key,
      createdAt: Date.now(),
    });
  }
  return key;
}

export async function encryptWithGroupSenderKey(
  plaintext: string,
  senderKey: CryptoKey,
  aadContext: GroupMessageAadContext,
): Promise<{ ciphertext: string; iv: string; protocol: string; envelopeVersion: number }> {
  const ivBytes = crypto.getRandomValues(new Uint8Array(12));
  const aadBytes = new TextEncoder().encode(buildGroupMessageAadV1(aadContext));
  const cipherBuf = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: ivBytes, additionalData: aadBytes },
    senderKey,
    new TextEncoder().encode(plaintext),
  );
  return {
    ciphertext: bufToBase64(cipherBuf),
    iv: bufToBase64(ivBytes),
    protocol: aadContext.protocol || GROUP_E2EE_PROTOCOL,
    envelopeVersion: aadContext.envelopeVersion,
  };
}

/**
 * Decrypts a group sender-key message using canonical V2.3 AAD binding.
 * Legacy no-AAD V2.0 envelopes are REJECTED by default; callers must pass
 * `allowLegacyV20NoAad: true` explicitly to support historical pre-V2.3 messages.
 */
export async function decryptWithGroupSenderKey(
  ciphertext: string,
  iv: string,
  senderKey: CryptoKey,
  aadContext: GroupMessageAadContext,
  options?: { allowLegacyV20NoAad?: boolean },
): Promise<string> {
  const aadBytes = new TextEncoder().encode(buildGroupMessageAadV1(aadContext));
  try {
    const plainBuf = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: base64ToBuf(iv) as BufferSource, additionalData: aadBytes },
      senderKey,
      base64ToBuf(ciphertext) as BufferSource,
    );
    return new TextDecoder().decode(plainBuf);
  } catch (err) {
    if (options?.allowLegacyV20NoAad === true && aadContext.envelopeVersion === 2) {
      const legacyBuf = await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: base64ToBuf(iv) as BufferSource },
        senderKey,
        base64ToBuf(ciphertext) as BufferSource,
      );
      return new TextDecoder().decode(legacyBuf);
    }
    throw err;
  }
}

export async function computeSafetyNumber(
  myPubJwkString: string,
  peerPubJwkString: string,
): Promise<SafetyNumberResult> {
  const sorted = [myPubJwkString, peerPubJwkString].sort().join('|');
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(sorted));
  const hex = Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
  return formatSafetyNumberFromHash(hex);
}
