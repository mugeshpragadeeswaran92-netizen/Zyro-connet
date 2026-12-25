/**
 * IndexedDB offline cache & peer identity key pinning store for ZYRO Connect V2.1.
 * Includes automatic recovery on VersionError / corrupt store state.
 */

const DB_NAME = 'zyro_connect_cache_v2';
const DB_VERSION = 2;

function openDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains('messages')) db.createObjectStore('messages', { keyPath: 'conversationId' });
      if (!db.objectStoreNames.contains('drafts')) db.createObjectStore('drafts', { keyPath: 'conversationId' });
      if (!db.objectStoreNames.contains('outbox')) db.createObjectStore('outbox', { keyPath: 'clientMessageId' });
      if (!db.objectStoreNames.contains('pinned_peer_keys')) db.createObjectStore('pinned_peer_keys', { keyPath: 'peerKey' });
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => {
      // Attempt safe cache recovery on version mismatch (never deletes keystore DB!)
      if (req.error?.name === 'VersionError') {
        const del = indexedDB.deleteDatabase(DB_NAME);
        del.onsuccess = () => openDb().then(resolve, reject);
        del.onerror = () => reject(req.error);
      } else {
        reject(req.error);
      }
    };
  });
}

export async function cacheMessages(conversationId: string, messages: any[]) {
  if (typeof indexedDB === 'undefined') return;
  try {
    const db = await openDb();
    const tx = db.transaction('messages', 'readwrite');
    tx.objectStore('messages').put({ conversationId, messages, updatedAt: Date.now() });
  } catch {
    // Non-fatal
  }
}

export async function getCachedMessages(conversationId: string): Promise<any[]> {
  if (typeof indexedDB === 'undefined') return [];
  try {
    const db = await openDb();
    return await new Promise((resolve) => {
      const req = db.transaction('messages', 'readonly').objectStore('messages').get(conversationId);
      req.onsuccess = () => resolve(Array.isArray(req.result?.messages) ? req.result.messages : []);
      req.onerror = () => resolve([]);
    });
  } catch {
    return [];
  }
}

export async function saveDraft(conversationId: string, text: string) {
  if (typeof indexedDB === 'undefined') return;
  try {
    const db = await openDb();
    const tx = db.transaction('drafts', 'readwrite');
    if (text) tx.objectStore('drafts').put({ conversationId, text, updatedAt: Date.now() });
    else tx.objectStore('drafts').delete(conversationId);
  } catch {}
}

export async function getDraft(conversationId: string): Promise<string> {
  if (typeof indexedDB === 'undefined') return '';
  try {
    const db = await openDb();
    return await new Promise((resolve) => {
      const req = db.transaction('drafts', 'readonly').objectStore('drafts').get(conversationId);
      req.onsuccess = () => resolve(typeof req.result?.text === 'string' ? req.result.text : '');
      req.onerror = () => resolve('');
    });
  } catch {
    return '';
  }
}

export interface QueuedMessage {
  clientMessageId: string;
  conversationId: string;
  ciphertext: string;
  iv: string;
  protocol: string;
  envelopeVersion?: number;
  groupEpoch?: number;
  type?: string;
  createdAt: number;
}

export async function enqueueOutbox(msg: QueuedMessage) {
  if (typeof indexedDB === 'undefined') return;
  try {
    const db = await openDb();
    db.transaction('outbox', 'readwrite').objectStore('outbox').put(msg);
  } catch {}
}

export async function listOutbox(): Promise<QueuedMessage[]> {
  if (typeof indexedDB === 'undefined') return [];
  try {
    const db = await openDb();
    return await new Promise((resolve) => {
      const req = db.transaction('outbox', 'readonly').objectStore('outbox').getAll();
      req.onsuccess = () => resolve(Array.isArray(req.result) ? req.result : []);
      req.onerror = () => resolve([]);
    });
  } catch {
    return [];
  }
}

export async function removeFromOutbox(clientMessageId: string) {
  if (typeof indexedDB === 'undefined') return;
  try {
    const db = await openDb();
    db.transaction('outbox', 'readwrite').objectStore('outbox').delete(clientMessageId);
  } catch {}
}

/**
 * Trust-On-First-Use (TOFU) peer identity key pinning with explicit key-change detection.
 */
export async function checkOrPinPeerKey(
  peerUserId: string,
  deviceId: string,
  fingerprintHex: string,
): Promise<{ status: 'PINNED_NEW' | 'MATCH' | 'CHANGED'; previousFingerprint?: string }> {
  if (typeof indexedDB === 'undefined' || !fingerprintHex) return { status: 'PINNED_NEW' };
  const peerKey = `${peerUserId}:${deviceId}`;
  try {
    const db = await openDb();
    const existing: any = await new Promise((resolve) => {
      const req = db.transaction('pinned_peer_keys', 'readonly').objectStore('pinned_peer_keys').get(peerKey);
      req.onsuccess = () => resolve(req.result ?? null);
      req.onerror = () => resolve(null);
    });
    if (!existing) {
      db.transaction('pinned_peer_keys', 'readwrite').objectStore('pinned_peer_keys').put({
        peerKey,
        fingerprintHex,
        pinnedAt: Date.now(),
      });
      return { status: 'PINNED_NEW' };
    }
    if (existing.fingerprintHex === fingerprintHex) {
      return { status: 'MATCH' };
    }
    return { status: 'CHANGED', previousFingerprint: existing.fingerprintHex };
  } catch {
    return { status: 'PINNED_NEW' };
  }
}

export async function acceptChangedPeerKey(peerUserId: string, deviceId: string, newFingerprintHex: string) {
  if (typeof indexedDB === 'undefined') return;
  try {
    const db = await openDb();
    db.transaction('pinned_peer_keys', 'readwrite').objectStore('pinned_peer_keys').put({
      peerKey: `${peerUserId}:${deviceId}`,
      fingerprintHex: newFingerprintHex,
      pinnedAt: Date.now(),
      reverifiedAt: Date.now(),
    });
  } catch {}
}
