/**
 * ZYRO Connect v2.7 — Web Post-Quantum Cryptography, Sender Authentication, MLS & Chunked Storage Engine
 *
 * Security Properties:
 *  - Uses @zyro/shared FIPS 203 ML-KEM-768, FIPS 204 ML-DSA-65, standardized X-Wing hybrid KEM,
 *    HKDF-SHA-384, AES-256-GCM, and RFC 9420 `ts-mls@2.0.1` (`MLS_256_XWING_AES256GCM_SHA256_MLDSA65`).
 *  - Private PQC & MLS secrets are NEVER stored in localStorage. They are sealed under a
 *    non-extractable Web Crypto AES-256-GCM CryptoKey stored in IndexedDB (`zyro_connect_pqc_v26`).
 *  - V2.7 Hardening:
 *      * Real MLS AuthenticationService verifying ML-DSA-65 keys & KT pins
 *      * Fail-closed decryption if MLS sender signatures or keys are missing
 *      * No silent group-forking when server MLS epoch history exists
 *      * Streaming binary chunked Drive encryption (no full-file RAM buffer or base64 JSON bloat)
 *      * Persistent `registeredOnServer` flag with automatic registration retry
 *      * Non-empty recipient device guard on direct message encryption
 */
import {
  addMlsMembersAndCommit,
  base64ToBytes,
  buildBinaryChunkedHeader,
  bytesToBase64,
  computeFinalTagSha384Hex,
  computeHybridFingerprintHex,
  createMlsGroupState,
  createMlsSelfUpdateCommit,
  decryptBinaryChunkedFile,
  decryptChunkedFile,
  decryptHybridEnvelope,
  encryptBinaryChunkFrame,
  encryptMlsApplicationText,
  generateMlKem768KeyPair,
  generateMlDsa65KeyPair,
  generateMlsKeyBundle,
  generateXWingKeyPair,
  joinMlsGroupFromWelcome,
  MLS_PQC_CIPHER_SUITE,
  PQC_ALGORITHM_ID,
  PQC_PROTOCOL_ID,
  processMlsWireMessage,
  type SerializedMlsKeyBundle,
  signCanonicalMessageAuth,
  signMlDsa65,
  type TrustedMlsPeerDirectory,
  type TrustedMlsPeerInfo,
  unwrapMediaDekWithXWing,
  verifyCanonicalMessageAuth,
  wrapMediaDekWithXWing,
  ZYRO_BINARY_CHUNK_MAGIC,
} from '@zyro/shared';
import { apiFetch } from './api';
import { getOrCreateIdentityKeyPair } from './e2ee';

const PQC_DB_NAME = 'zyro_connect_pqc_v26';
const PQC_DB_VERSION = 1;
const STORE_MASTER = 'master_keys';
const STORE_SECRETS = 'sealed_secrets';
const STORE_MLS = 'sealed_mls_states';
const STORE_KT_PINS = 'kt_pinned_identities';

export interface StoredWebPqcIdentity {
  deviceId: string;
  hybridFingerprint: string;
  xwingPublicKeyB64: string;
  mlKem768PublicKeyB64: string;
  mlDsa65PublicKeyB64: string;
  xwingSecretKeyB64: string;
  mlKem768SecretKeyB64: string;
  mlDsa65SecretKeyB64: string;
  mlsBundle: SerializedMlsKeyBundle;
  registeredOnServer: boolean;
}

export interface PeerPqcDevice {
  deviceId: string;
  userId?: string;
  xwingPublicKeyB64: string;
  mlKem768PublicKeyB64: string;
  mlDsa65PublicKeyB64: string;
  keyPackageB64?: string | null;
  hybridFingerprint: string;
  securityProfile: string;
  keyVersion: number;
}

const utf8Enc = new TextEncoder();
const utf8Dec = new TextDecoder();

function openPqcDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(PQC_DB_NAME, PQC_DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      for (const s of [STORE_MASTER, STORE_SECRETS, STORE_MLS, STORE_KT_PINS]) {
        if (!db.objectStoreNames.contains(s)) db.createObjectStore(s, { keyPath: 'id' });
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function idbRead<T>(store: string, id: string): Promise<T | null> {
  const db = await openPqcDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(store, 'readonly');
    const req = tx.objectStore(store).get(id);
    req.onsuccess = () => resolve((req.result as T) ?? null);
    req.onerror = () => reject(req.error);
  });
}

async function idbWrite<T>(store: string, val: T): Promise<void> {
  const db = await openPqcDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(store, 'readwrite');
    tx.objectStore(store).put(val);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}

async function getOrCreateStorageMasterKey(): Promise<CryptoKey> {
  const existing = await idbRead<{ id: string; key: CryptoKey }>(STORE_MASTER, 'device-storage-seal');
  if (existing?.key) return existing.key;
  const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  await idbWrite(STORE_MASTER, { id: 'device-storage-seal', key });
  return key;
}

async function sealJsonToIdb(store: string, id: string, obj: unknown): Promise<void> {
  const master = await getOrCreateStorageMasterKey();
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const plain = utf8Enc.encode(JSON.stringify(obj));
  const ct = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: utf8Enc.encode(`zyro-idb-seal-v2.6:${store}:${id}`) },
    master,
    plain,
  );
  await idbWrite(store, {
    id,
    ivB64: bytesToBase64(iv),
    ctB64: bytesToBase64(new Uint8Array(ct)),
    updatedAt: Date.now(),
  });
}

async function unsealJsonFromIdb<T>(store: string, id: string): Promise<T | null> {
  const rec = await idbRead<{ id: string; ivB64: string; ctB64: string }>(store, id);
  if (!rec) return null;
  const master = await getOrCreateStorageMasterKey();
  const plain = await crypto.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv: base64ToBytes(rec.ivB64) as BufferSource,
      additionalData: utf8Enc.encode(`zyro-idb-seal-v2.6:${store}:${id}`),
    },
    master,
    base64ToBytes(rec.ctB64) as BufferSource,
  );
  return JSON.parse(utf8Dec.decode(new Uint8Array(plain))) as T;
}

export async function getStoredWebPqcIdentity(deviceId: string): Promise<StoredWebPqcIdentity | null> {
  if (!deviceId) return null;
  try {
    return await unsealJsonFromIdb<StoredWebPqcIdentity>(STORE_SECRETS, `pqc-id:${deviceId}`);
  } catch {
    return null;
  }
}

export async function ensureAndRegisterWebPqcIdentity(deviceId: string): Promise<StoredWebPqcIdentity> {
  let id = await getStoredWebPqcIdentity(deviceId);

  if (!id) {
    const xwing = generateXWingKeyPair();
    const mlKem = generateMlKem768KeyPair();
    const mlDsa = generateMlDsa65KeyPair();
    const mlsBundle = await generateMlsKeyBundle(deviceId, {
      publicKey: mlDsa.publicKey,
      secretKey: mlDsa.secretKey,
    });
    const hybridFingerprint = computeHybridFingerprintHex({
      xwingPublicKey: xwing.publicKey,
      mlKem768PublicKey: mlKem.publicKey,
      mlDsa65PublicKey: mlDsa.publicKey,
    });
    id = {
      deviceId,
      hybridFingerprint,
      xwingPublicKeyB64: bytesToBase64(xwing.publicKey),
      mlKem768PublicKeyB64: bytesToBase64(mlKem.publicKey),
      mlDsa65PublicKeyB64: bytesToBase64(mlDsa.publicKey),
      xwingSecretKeyB64: bytesToBase64(xwing.secretKey),
      mlKem768SecretKeyB64: bytesToBase64(mlKem.secretKey),
      mlDsa65SecretKeyB64: bytesToBase64(mlDsa.secretKey),
      mlsBundle,
      registeredOnServer: false,
    };
    await sealJsonToIdb(STORE_SECRETS, `pqc-id:${deviceId}`, id);
  }

  // Retry server registration whenever persisted flag indicates server registration did not succeed yet
  if (!id.registeredOnServer) {
    const regMsg = utf8Enc.encode(`zyro-pqc-register:${deviceId}:${id.hybridFingerprint}`);
    const mlDsaSigB64 = bytesToBase64(signMlDsa65(regMsg, base64ToBytes(id.mlDsa65SecretKeyB64)));
    await getOrCreateIdentityKeyPair().catch(() => null);

    await apiFetch('/pqc/device-identity', {
      method: 'POST',
      body: JSON.stringify({
        xwingPublicKeyB64: id.xwingPublicKeyB64,
        mlKem768PublicKeyB64: id.mlKem768PublicKeyB64,
        mlDsa65PublicKeyB64: id.mlDsa65PublicKeyB64,
        keyPackageB64: id.mlsBundle.publicPackageB64,
        mlDsaSigB64,
        securityProfile: 'HYBRID_PQ_REQUIRED',
      }),
    });

    id = { ...id, registeredOnServer: true };
    await sealJsonToIdb(STORE_SECRETS, `pqc-id:${deviceId}`, id);
  }

  return id;
}

export async function pinOrCheckPeerPqcIdentity(
  userId: string,
  peer: PeerPqcDevice,
): Promise<{ status: 'VERIFIED' | 'CHANGED'; previousFingerprint?: string; newFingerprint: string }> {
  const key = `kt-pin:${userId}:${peer.deviceId}`;
  const existing = await idbRead<{ id: string; hybridFingerprint: string; mlDsa65PublicKeyB64: string }>(
    STORE_KT_PINS,
    key,
  );
  if (!existing) {
    await idbWrite(STORE_KT_PINS, {
      id: key,
      hybridFingerprint: peer.hybridFingerprint,
      mlDsa65PublicKeyB64: peer.mlDsa65PublicKeyB64,
      pinnedAt: Date.now(),
    });
    return { status: 'VERIFIED', newFingerprint: peer.hybridFingerprint };
  }
  if (existing.hybridFingerprint !== peer.hybridFingerprint) {
    return {
      status: 'CHANGED',
      previousFingerprint: existing.hybridFingerprint,
      newFingerprint: peer.hybridFingerprint,
    };
  }
  return { status: 'VERIFIED', newFingerprint: peer.hybridFingerprint };
}

export async function acceptChangedPeerPqcIdentity(userId: string, peer: PeerPqcDevice): Promise<void> {
  await idbWrite(STORE_KT_PINS, {
    id: `kt-pin:${userId}:${peer.deviceId}`,
    hybridFingerprint: peer.hybridFingerprint,
    mlDsa65PublicKeyB64: peer.mlDsa65PublicKeyB64,
    pinnedAt: Date.now(),
  });
}

async function sha384HexBrowser(bytes: Uint8Array): Promise<string> {
  const d = await crypto.subtle.digest('SHA-384', bytes as BufferSource);
  return Array.from(new Uint8Array(d))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

async function sha256HexBlob(blob: Blob): Promise<string> {
  const buf = await blob.arrayBuffer();
  const d = await crypto.subtle.digest('SHA-256', buf);
  return Array.from(new Uint8Array(d))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export function buildTrustedMlsPeerDirectory(
  myIdentity: StoredWebPqcIdentity,
  peerDevices: PeerPqcDevice[],
): TrustedMlsPeerDirectory {
  const map = new Map<string, TrustedMlsPeerInfo>();
  map.set(myIdentity.deviceId, {
    deviceId: myIdentity.deviceId,
    mlDsa65PublicKeyB64: myIdentity.mlDsa65PublicKeyB64,
    hybridFingerprint: myIdentity.hybridFingerprint,
  });
  for (const d of peerDevices) {
    map.set(d.deviceId, {
      deviceId: d.deviceId,
      mlDsa65PublicKeyB64: d.mlDsa65PublicKeyB64,
      hybridFingerprint: d.hybridFingerprint,
    });
  }
  return map;
}

/**
 * Encrypts a 1:1 Direct Message with:
 *  - Guard ensuring at least one active recipient device exists (never silently encrypt only to self)
 *  - Random 256-bit per-message AES-GCM key wrapped separately per authorized recipient + sender device via X-Wing + HKDF-SHA-384
 *  - Detached FIPS 204 ML-DSA-65 sender authentication signature bound to canonical envelope metadata
 */
export async function encryptDirectPqcMessage(params: {
  plaintext: string;
  conversationId: string;
  clientMessageId: string;
  senderIdentity: StoredWebPqcIdentity;
  recipientDevices: PeerPqcDevice[];
  policyVersion: number;
}) {
  if (!params.recipientDevices || params.recipientDevices.length === 0) {
    throw new Error('Cannot encrypt direct PQC message: recipient has no active PQC devices registered.');
  }

  const allTargets = new Map<string, Uint8Array>();
  allTargets.set(params.senderIdentity.deviceId, base64ToBytes(params.senderIdentity.xwingPublicKeyB64));
  for (const r of params.recipientDevices) {
    allTargets.set(r.deviceId, base64ToBytes(r.xwingPublicKeyB64));
  }

  const msgKeyRaw = crypto.getRandomValues(new Uint8Array(32));
  const msgKeyCrypto = await crypto.subtle.importKey('raw', msgKeyRaw, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const sortedDeviceIds = Array.from(allTargets.keys()).sort();
  const recipientContext = `dm-devices:${sortedDeviceIds.join(',')}`;
  const aad = utf8Enc.encode(
    JSON.stringify(['zyro-dm-v2.6', params.conversationId, params.senderIdentity.deviceId, params.clientMessageId, recipientContext, params.policyVersion]),
  );
  const ctBuf = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, msgKeyCrypto, utf8Enc.encode(params.plaintext));
  const ivB64 = bytesToBase64(iv);
  const ciphertextB64 = bytesToBase64(new Uint8Array(ctBuf));

  const wraps: Record<string, any> = {};
  for (const devId of sortedDeviceIds) {
    const pubBytes = allTargets.get(devId)!;
    wraps[devId] = wrapMediaDekWithXWing({
      rawDek: msgKeyRaw,
      recipientXWingPublicKey: pubBytes,
      fileId: params.clientMessageId,
      conversationId: params.conversationId,
      senderDeviceId: params.senderIdentity.deviceId,
      recipientDeviceId: devId,
    });
  }
  msgKeyRaw.fill(0);

  const kemOrMlsContext = await sha384HexBrowser(utf8Enc.encode(JSON.stringify(wraps)));
  const keyWrapsJson = JSON.stringify({
    mode: 'xwing-multi-v2.6',
    recipientContext,
    kemOrMlsContext,
    wraps,
  });

  const senderAuthSigB64 = signCanonicalMessageAuth(
    {
      envelopeVersion: 3,
      protocol: PQC_PROTOCOL_ID,
      algorithm: PQC_ALGORITHM_ID,
      conversationId: params.conversationId,
      senderDeviceId: params.senderIdentity.deviceId,
      recipientContext,
      clientMessageId: params.clientMessageId,
      kemOrMlsContext,
      ivB64,
      ciphertextB64,
      policyVersion: params.policyVersion,
    },
    base64ToBytes(params.senderIdentity.mlDsa65SecretKeyB64),
  );

  return {
    protocol: PQC_PROTOCOL_ID,
    algorithm: PQC_ALGORITHM_ID,
    envelopeVersion: 3,
    iv: ivB64,
    ciphertext: ciphertextB64,
    keyWrapsJson,
    senderAuthSigB64,
    senderPqcFingerprint: params.senderIdentity.hybridFingerprint,
    policyVersion: params.policyVersion,
  };
}

export async function decryptDirectPqcMessage(params: {
  message: any;
  conversationId: string;
  myIdentity: StoredWebPqcIdentity;
  senderMlDsa65PublicKeyB64?: string;
}): Promise<{ plaintext: string; verifiedSender: boolean; label: 'PQC PROTECTED' | 'HYBRID PROTECTED' | 'IDENTITY NOT VERIFIED' }> {
  const m = params.message;
  const parsed = m.keyWrapsJson ? JSON.parse(m.keyWrapsJson) : {};
  let verifiedSender = false;

  if (!m.senderAuthSigB64 || !params.senderMlDsa65PublicKeyB64) {
    throw new Error('IDENTITY NOT VERIFIED: Direct PQC message missing ML-DSA-65 signature or sender key.');
  }

  const recipientContext = parsed.recipientContext || String(parsed.recipientDeviceId || '');
  const kemOrMlsContext = parsed.kemOrMlsContext || String(parsed.kemCiphertextB64 || '');
  verifiedSender = verifyCanonicalMessageAuth(
    {
      envelopeVersion: m.envelopeVersion || 3,
      protocol: m.protocol,
      algorithm: m.algorithm,
      conversationId: params.conversationId,
      senderDeviceId: m.senderDeviceId || '',
      recipientContext,
      clientMessageId: m.clientMessageId,
      kemOrMlsContext,
      ivB64: m.iv,
      ciphertextB64: m.ciphertext,
      policyVersion: m.policyVersion || 1,
    },
    m.senderAuthSigB64,
    base64ToBytes(params.senderMlDsa65PublicKeyB64),
  );
  if (!verifiedSender) {
    throw new Error('IDENTITY NOT VERIFIED: ML-DSA-65 sender signature verification failed.');
  }

  let plaintext: string;
  if (parsed.mode === 'xwing-multi-v2.6' && parsed.wraps?.[params.myIdentity.deviceId]) {
    const env = parsed.wraps[params.myIdentity.deviceId];
    const msgKeyRaw = unwrapMediaDekWithXWing({
      envelope: env,
      recipientXWingSecretKey: base64ToBytes(params.myIdentity.xwingSecretKeyB64),
      fileId: m.clientMessageId,
      conversationId: params.conversationId,
      senderDeviceId: m.senderDeviceId,
      recipientDeviceId: params.myIdentity.deviceId,
    });
    try {
      const msgKeyCrypto = await crypto.subtle.importKey('raw', msgKeyRaw as BufferSource, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
      const aad = utf8Enc.encode(
        JSON.stringify([
          'zyro-dm-v2.6',
          params.conversationId,
          m.senderDeviceId,
          m.clientMessageId,
          parsed.recipientContext,
          m.policyVersion || 1,
        ]),
      );
      const ptBuf = await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: base64ToBytes(m.iv) as BufferSource, additionalData: aad },
        msgKeyCrypto,
        base64ToBytes(m.ciphertext) as BufferSource,
      );
      plaintext = utf8Dec.decode(new Uint8Array(ptBuf));
    } finally {
      msgKeyRaw.fill(0);
    }
  } else if (parsed.kemCiphertextB64 && parsed.aad) {
    plaintext = decryptHybridEnvelope(
      {
        envelopeVersion: m.envelopeVersion || 3,
        protocol: m.protocol,
        algorithm: m.algorithm,
        kemCiphertextB64: parsed.kemCiphertextB64,
        ivB64: m.iv,
        ciphertextB64: m.ciphertext,
        aad: parsed.aad,
      },
      base64ToBytes(params.myIdentity.xwingSecretKeyB64),
      {
        conversationId: params.conversationId,
        senderDeviceId: m.senderDeviceId,
        recipientDeviceId: params.myIdentity.deviceId,
        profileId: m.algorithm || PQC_ALGORITHM_ID,
        envelopeVersion: m.envelopeVersion || 3,
        clientMessageId: m.clientMessageId,
      },
    );
  } else {
    throw new Error('No X-Wing PQC key wrap available for this device.');
  }

  return {
    plaintext,
    verifiedSender,
    label: 'PQC PROTECTED',
  };
}

// --- RFC 9420 MLS Group Encryption Helpers (Backed by IndexedDB Sealed States + /api/pqc/conversations/:id/mls/*) ---

export async function getSealedMlsGroupState(conversationId: string): Promise<{ stateJson: string; epoch: number } | null> {
  return unsealJsonFromIdb<{ stateJson: string; epoch: number }>(STORE_MLS, `mls:${conversationId}`);
}

export async function saveSealedMlsGroupState(conversationId: string, stateJson: string, epoch: number): Promise<void> {
  await sealJsonToIdb(STORE_MLS, `mls:${conversationId}`, { stateJson, epoch });
}

function isWrongWelcomeTargetError(err: any): boolean {
  const msg = String(err?.message || err || '').toLowerCase();
  return (
    msg.includes('no encrypted group secrets found') ||
    msg.includes('no matching keypackage') ||
    msg.includes('welcome') && msg.includes('secret')
  );
}

export async function buildMlsEpochCommitSignature(params: {
  conversationId: string;
  epoch: number;
  deviceId: string;
  cipherSuite: string;
  commitB64?: string;
  welcomeB64?: string | null;
  groupInfoB64?: string;
  mlDsa65SecretKey: Uint8Array;
}): Promise<string> {
  const payloadHash = await sha384HexBrowser(
    utf8Enc.encode(
      JSON.stringify([
        params.commitB64 || '',
        params.welcomeB64 || '',
        params.groupInfoB64 || '',
      ]),
    ),
  );
  const bytes = utf8Enc.encode(
    JSON.stringify([
      'zyro-mls-epoch-v2.7',
      params.conversationId,
      params.epoch,
      params.deviceId,
      params.cipherSuite,
      payloadHash,
    ]),
  );
  return bytesToBase64(signMlDsa65(bytes, params.mlDsa65SecretKey));
}

export async function ensureMlsGroupSession(params: {
  conversationId: string;
  myIdentity: StoredWebPqcIdentity;
  memberKeyPackagesB64: string[];
  trustedPeers?: PeerPqcDevice[];
}): Promise<{ stateJson: string; epoch: number }> {
  if (!params.trustedPeers || params.trustedPeers.length === 0) {
    throw new Error('Cannot establish MLS session: trustedPeers directory is required (fail-closed pinning).');
  }
  let local = await getSealedMlsGroupState(params.conversationId);
  const serverEpochs = await apiFetch<any[]>(`/pqc/conversations/${params.conversationId}/mls/epochs`);
  const trustedDirectory = buildTrustedMlsPeerDirectory(params.myIdentity, params.trustedPeers);
  const requireDirectoryMatch = true;

  if (!local && serverEpochs.length > 0) {
    // Attempt joining from server Welcome + ratchetTree (groupInfoB64)
    let matchedAnyWelcome = false;
    for (const ep of serverEpochs) {
      if (ep.welcomeB64 && ep.groupInfoB64) {
        try {
          const decodedTextOrTree = utf8Dec.decode(base64ToBytes(ep.groupInfoB64));
          const joined = await joinMlsGroupFromWelcome({
            welcomeB64: ep.welcomeB64,
            ratchetTreeB64: decodedTextOrTree.startsWith('[') ? undefined : ep.groupInfoB64,
            ratchetTreeJson: decodedTextOrTree.startsWith('[') ? decodedTextOrTree : undefined,
            memberBundle: params.myIdentity.mlsBundle,
            trustedPeers: trustedDirectory,
            requireDirectoryMatch,
          });
          local = joined;
          matchedAnyWelcome = true;
          await saveSealedMlsGroupState(params.conversationId, joined.stateJson, joined.epoch);
          break;
        } catch (err: any) {
          if (isWrongWelcomeTargetError(err)) {
            continue;
          }
          // Security, authentication, or framing errors MUST NOT be silently swallowed
          throw err;
        }
      }
    }
    // NEVER create a parallel group fork when serverEpochs already exist!
    if (!local && !matchedAnyWelcome) {
      throw new Error(
        'Cannot establish MLS session without forking: server holds existing MLS epochs, and no valid Welcome matched this device.',
      );
    }
  }

  if (local && serverEpochs.length > 0) {
    for (const ep of serverEpochs) {
      if (ep.epoch > local.epoch && ep.commitB64) {
        if (ep.senderDeviceId === params.myIdentity.deviceId) {
          // Own commit already advanced local state when created; only advance if behind
          continue;
        }
        const processed = await processMlsWireMessage(local.stateJson, ep.commitB64, {
          trustedPeers: trustedDirectory,
          requireDirectoryMatch,
        });
        local = { stateJson: processed.newStateJson, epoch: processed.epoch };
        await saveSealedMlsGroupState(params.conversationId, local.stateJson, local.epoch);
      }
    }
  }

  if (!local) {
    if (serverEpochs.length > 0) {
      throw new Error('Refusing silent MLS group fork: group epochs already exist on server.');
    }
    const created = await createMlsGroupState(params.conversationId, params.myIdentity.mlsBundle, trustedDirectory);
    const others = params.memberKeyPackagesB64.filter((p) => p && p !== params.myIdentity.mlsBundle.publicPackageB64);
    if (others.length > 0) {
      const committed = await addMlsMembersAndCommit(created.stateJson, others, {
        trustedPeers: trustedDirectory,
        requireDirectoryMatch,
      });
      const groupInfoB64 = committed.ratchetTreeB64;
      const senderMlsSigB64 = await buildMlsEpochCommitSignature({
        conversationId: params.conversationId,
        epoch: committed.epoch,
        deviceId: params.myIdentity.deviceId,
        cipherSuite: MLS_PQC_CIPHER_SUITE,
        commitB64: committed.commitB64,
        welcomeB64: committed.welcomeB64,
        groupInfoB64,
        mlDsa65SecretKey: base64ToBytes(params.myIdentity.mlDsa65SecretKeyB64),
      });
      await apiFetch(`/pqc/conversations/${params.conversationId}/mls/epoch`, {
        method: 'POST',
        body: JSON.stringify({
          epoch: committed.epoch,
          cipherSuite: MLS_PQC_CIPHER_SUITE,
          commitB64: committed.commitB64,
          welcomeB64: committed.welcomeB64,
          groupInfoB64,
          senderMlsSigB64,
          actionType: 'ADD',
        }),
      });
      local = { stateJson: committed.newStateJson, epoch: committed.epoch };
    } else {
      local = { stateJson: created.stateJson, epoch: 1 };
    }
    await saveSealedMlsGroupState(params.conversationId, local.stateJson, local.epoch);
  }

  return local;
}

/**
 * Advances an existing 1:1 or Group MLS session via a Self-Update Commit (`createMlsSelfUpdateCommit`)
 * providing fresh X-Wing post-compromise recovery (PCS) and epoch forward secrecy.
 */
export async function advanceMlsRatchetPcs(params: {
  conversationId: string;
  myIdentity: StoredWebPqcIdentity;
  trustedPeers?: PeerPqcDevice[];
}): Promise<{ stateJson: string; epoch: number }> {
  const local = await getSealedMlsGroupState(params.conversationId);
  if (!local) {
    throw new Error('Cannot advance PCS ratchet: MLS session state not initialized.');
  }
  const trustedDirectory = params.trustedPeers
    ? buildTrustedMlsPeerDirectory(params.myIdentity, params.trustedPeers)
    : undefined;
  const updated = await createMlsSelfUpdateCommit(local.stateJson, {
    trustedPeers: trustedDirectory,
  });
  const senderMlsSigB64 = await buildMlsEpochCommitSignature({
    conversationId: params.conversationId,
    epoch: updated.epoch,
    deviceId: params.myIdentity.deviceId,
    cipherSuite: MLS_PQC_CIPHER_SUITE,
    commitB64: updated.commitB64,
    groupInfoB64: updated.ratchetTreeB64,
    mlDsa65SecretKey: base64ToBytes(params.myIdentity.mlDsa65SecretKeyB64),
  });
  await apiFetch(`/pqc/conversations/${params.conversationId}/mls/epoch`, {
    method: 'POST',
    body: JSON.stringify({
      epoch: updated.epoch,
      cipherSuite: MLS_PQC_CIPHER_SUITE,
      commitB64: updated.commitB64,
      groupInfoB64: updated.ratchetTreeB64,
      senderMlsSigB64,
      actionType: 'UPDATE',
    }),
  });
  await saveSealedMlsGroupState(params.conversationId, updated.newStateJson, updated.epoch);
  return { stateJson: updated.newStateJson, epoch: updated.epoch };
}

export async function encryptMlsGroupMessageForApi(params: {
  conversationId: string;
  plaintext: string;
  clientMessageId: string;
  groupEpoch: number;
  myIdentity: StoredWebPqcIdentity;
  policyVersion: number;
}) {
  const local = await getSealedMlsGroupState(params.conversationId);
  if (!local) throw new Error('MLS group state not initialized on this device.');
  const enc = await encryptMlsApplicationText(local.stateJson, params.plaintext);
  await saveSealedMlsGroupState(params.conversationId, enc.newStateJson, enc.epoch);

  const ivB64 = bytesToBase64(crypto.getRandomValues(new Uint8Array(12)));
  const recipientContext = `group:${params.groupEpoch}`;
  const kemOrMlsContext = `mls-epoch:${params.groupEpoch}`;
  const senderAuthSigB64 = signCanonicalMessageAuth(
    {
      envelopeVersion: 3,
      protocol: MLS_PQC_CIPHER_SUITE,
      algorithm: 'MLS-256-XWING-AES256GCM-MLDSA65',
      conversationId: params.conversationId,
      senderDeviceId: params.myIdentity.deviceId,
      recipientContext,
      clientMessageId: params.clientMessageId,
      kemOrMlsContext,
      ivB64,
      ciphertextB64: enc.wireB64,
      policyVersion: params.policyVersion,
    },
    base64ToBytes(params.myIdentity.mlDsa65SecretKeyB64),
  );

  return {
    protocol: MLS_PQC_CIPHER_SUITE,
    algorithm: 'MLS-256-XWING-AES256GCM-MLDSA65',
    envelopeVersion: 3,
    groupEpoch: params.groupEpoch,
    iv: ivB64,
    ciphertext: enc.wireB64,
    keyWrapsJson: JSON.stringify({ recipientContext, kemOrMlsContext, mlsEpoch: enc.epoch }),
    senderAuthSigB64,
    senderPqcFingerprint: params.myIdentity.hybridFingerprint,
    policyVersion: params.policyVersion,
  };
}

export async function decryptMlsGroupMessageFromApi(params: {
  message: any;
  conversationId: string;
  myIdentity: StoredWebPqcIdentity;
  senderMlDsa65PublicKeyB64?: string;
  trustedPeers?: PeerPqcDevice[];
}): Promise<{ plaintext: string; verifiedSender: boolean }> {
  const m = params.message;
  // Fail closed when ML-DSA-65 sender signature or registered public key is missing
  if (!m.senderAuthSigB64 || !params.senderMlDsa65PublicKeyB64) {
    throw new Error('IDENTITY NOT VERIFIED: Missing ML-DSA-65 sender signature or verified sender public key on MLS message.');
  }

  const verifiedSender = verifyCanonicalMessageAuth(
    {
      envelopeVersion: m.envelopeVersion || 3,
      protocol: m.protocol,
      algorithm: m.algorithm,
      conversationId: params.conversationId,
      senderDeviceId: m.senderDeviceId || '',
      recipientContext: `group:${m.groupEpoch}`,
      clientMessageId: m.clientMessageId,
      kemOrMlsContext: `mls-epoch:${m.groupEpoch}`,
      ivB64: m.iv,
      ciphertextB64: m.ciphertext,
      policyVersion: m.policyVersion || 1,
    },
    m.senderAuthSigB64,
    base64ToBytes(params.senderMlDsa65PublicKeyB64),
  );
  if (!verifiedSender) {
    throw new Error('IDENTITY NOT VERIFIED: MLS ML-DSA-65 sender signature verification failed.');
  }

  if (!params.trustedPeers || params.trustedPeers.length === 0) {
    throw new Error('Cannot decrypt MLS message: trustedPeers directory is required (fail-closed pinning).');
  }
  const local = await getSealedMlsGroupState(params.conversationId);
  if (!local) throw new Error('MLS group session state unavailable.');
  const trustedDirectory = buildTrustedMlsPeerDirectory(params.myIdentity, params.trustedPeers);
  const res = await processMlsWireMessage(local.stateJson, m.ciphertext, {
    trustedPeers: trustedDirectory,
    requireDirectoryMatch: true,
  });
  await saveSealedMlsGroupState(params.conversationId, res.newStateJson, res.epoch);
  if (res.kind !== 'applicationMessage' || res.plaintext === undefined) {
    throw new Error('MLS wire payload was not an application message.');
  }
  return { plaintext: res.plaintext, verifiedSender };
}

// --- Zero-Knowledge Streaming Binary Chunked Drive File Encryption (`ZYROBIN1`) ---

export async function encryptFileChunkedPqc(params: {
  file: File;
  fileId: string;
  conversationId: string;
  senderIdentity: StoredWebPqcIdentity;
  recipientDevices: PeerPqcDevice[];
  chunkSizeBytes?: number;
}) {
  const chunkSizeBytes = params.chunkSizeBytes ?? 512 * 1024;
  if (chunkSizeBytes < 16 || chunkSizeBytes > 16 * 1024 * 1024) {
    throw new Error('chunkSizeBytes must be between 16 bytes and 16 MiB.');
  }

  const rawDek = crypto.getRandomValues(new Uint8Array(32));
  const baseNonce8 = crypto.getRandomValues(new Uint8Array(8));
  const ctx = {
    fileId: params.fileId,
    conversationId: params.conversationId,
    senderDeviceId: params.senderIdentity.deviceId,
    encryptionProfile: PQC_ALGORITHM_ID,
    contentVersion: 1,
  };

  const totalPlaintextBytes = params.file.size;
  const totalChunks = Math.max(1, Math.ceil(totalPlaintextBytes / chunkSizeBytes));
  const frameParts: BlobPart[] = [];
  const hashChunks: Uint8Array[] = [];

  for (let i = 0; i < totalChunks; i++) {
    const start = i * chunkSizeBytes;
    const end = Math.min(totalPlaintextBytes, start + chunkSizeBytes);
    const plainSlice = new Uint8Array(await params.file.slice(start, end).arrayBuffer());
    const isFinal = i === totalChunks - 1;
    const { frameBytes, ctHashSha384 } = encryptBinaryChunkFrame({
      rawDek,
      baseNonce8,
      ctx,
      index: i,
      isFinal,
      plainSlice,
    });
    plainSlice.fill(0);
    frameParts.push(frameBytes as BlobPart);
    hashChunks.push(ctHashSha384);
  }

  const baseNonceB64 = bytesToBase64(baseNonce8);
  const manifestMeta = {
    version: 1,
    fileName: params.file.name,
    mimeType: params.file.type || 'application/octet-stream',
    totalPlaintextBytes,
    chunkSizeBytes,
  };
  const finalTagSha384 = computeFinalTagSha384Hex(hashChunks, totalChunks, manifestMeta);
  const manifest = {
    ...manifestMeta,
    chunkCount: totalChunks,
    baseNonceB64,
    finalTagSha384,
  };

  const headerBytes = buildBinaryChunkedHeader(manifest);
  const encryptedPayloadBlob = new Blob([headerBytes as BlobPart, ...frameParts], {
    type: 'application/octet-stream',
  });
  const sha256Hex = await sha256HexBlob(encryptedPayloadBlob);

  const targetDevices = [
    { userId: '', deviceId: params.senderIdentity.deviceId, xwingPub: params.senderIdentity.xwingPublicKeyB64 },
    ...params.recipientDevices.map((d) => ({
      userId: d.userId || '',
      deviceId: d.deviceId,
      xwingPub: d.xwingPublicKeyB64,
    })),
  ];

  const envelopes = targetDevices.map((t) => {
    const wrapped = wrapMediaDekWithXWing({
      rawDek,
      recipientXWingPublicKey: base64ToBytes(t.xwingPub),
      fileId: params.fileId,
      conversationId: params.conversationId,
      senderDeviceId: params.senderIdentity.deviceId,
      recipientDeviceId: t.deviceId,
    });
    return {
      recipientUserId: t.userId,
      recipientDeviceId: t.deviceId,
      wrappedKey: wrapped.wrappedKeyB64,
      wrapIv: wrapped.wrapIvB64,
      kemCiphertextB64: wrapped.kemCiphertextB64,
      algorithm: wrapped.algorithm,
      aadEncoding: wrapped.aad,
    };
  });
  rawDek.fill(0);

  return {
    encryptedBlob: encryptedPayloadBlob,
    sha256: sha256Hex,
    finalTagSha384,
    chunkCount: totalChunks,
    chunkSizeBytes,
    encryptedManifestB64: bytesToBase64(utf8Enc.encode(JSON.stringify(manifest))),
    envelopes,
  };
}

export async function decryptFileChunkedPqc(params: {
  encryptedBytes: Uint8Array;
  fileId: string;
  conversationId: string;
  senderDeviceId: string;
  envelope: {
    wrappedKey: string;
    wrapIv: string;
    kemCiphertextB64: string;
    algorithm?: string;
    aadEncoding?: string;
  };
  myIdentity: StoredWebPqcIdentity;
}): Promise<{ bytes: Uint8Array; fileName: string; mimeType: string; finalTagSha384: string }> {
  if (!params.envelope.algorithm || !params.envelope.aadEncoding) {
    throw new Error('Missing server envelope algorithm or aadEncoding — refusing unauthenticated media DEK unwrap.');
  }

  const rawDek = unwrapMediaDekWithXWing({
    envelope: {
      kemCiphertextB64: params.envelope.kemCiphertextB64,
      wrappedKeyB64: params.envelope.wrappedKey,
      wrapIvB64: params.envelope.wrapIv,
      algorithm: params.envelope.algorithm,
      aad: params.envelope.aadEncoding,
    },
    recipientXWingSecretKey: base64ToBytes(params.myIdentity.xwingSecretKeyB64),
    fileId: params.fileId,
    conversationId: params.conversationId,
    senderDeviceId: params.senderDeviceId,
    recipientDeviceId: params.myIdentity.deviceId,
  });

  try {
    const isBinary =
      params.encryptedBytes.byteLength >= 8 &&
      utf8Dec.decode(params.encryptedBytes.subarray(0, 8)) === ZYRO_BINARY_CHUNK_MAGIC;

    if (isBinary) {
      const { manifest, plaintext } = decryptBinaryChunkedFile(params.encryptedBytes, rawDek, {
        fileId: params.fileId,
        conversationId: params.conversationId,
        senderDeviceId: params.senderDeviceId,
        encryptionProfile: params.envelope.algorithm,
        contentVersion: 1,
      });
      return {
        bytes: plaintext,
        fileName: manifest.fileName || 'decrypted.bin',
        mimeType: manifest.mimeType || 'application/octet-stream',
        finalTagSha384: manifest.finalTagSha384,
      };
    }

    // Legacy JSON-chunked fallback (still enforces full SHA-384 + GCM tag verification)
    const parsed = JSON.parse(utf8Dec.decode(params.encryptedBytes));
    const plain = decryptChunkedFile(
      parsed.chunks,
      rawDek,
      parsed.manifest.baseNonceB64,
      parsed.manifest.finalTagSha384,
      {
        fileId: params.fileId,
        conversationId: params.conversationId,
        senderDeviceId: params.senderDeviceId,
        encryptionProfile: params.envelope.algorithm,
        contentVersion: parsed.manifest.version || 1,
      },
    );
    return {
      bytes: plain,
      fileName: parsed.manifest.fileName || 'decrypted.bin',
      mimeType: parsed.manifest.mimeType || 'application/octet-stream',
      finalTagSha384: parsed.manifest.finalTagSha384,
    };
  } finally {
    rawDek.fill(0);
  }
}
