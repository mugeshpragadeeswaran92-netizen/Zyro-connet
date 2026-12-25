/**
 * IndexedDB offline cache for ZYRO Connect (messages, drafts, and offline send queue).
 */

const DB_NAME = 'zyro_connect_cache_v1';
const DB_VERSION = 1;

function openDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains('messages')) db.createObjectStore('messages', { keyPath: 'conversationId' });
      if (!db.objectStoreNames.contains('drafts')) db.createObjectStore('drafts', { keyPath: 'conversationId' });
      if (!db.objectStoreNames.contains('outbox')) db.createObjectStore('outbox', { keyPath: 'clientMessageId' });
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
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
      req.onsuccess = () => resolve(req.result?.messages ?? []);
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
      req.onsuccess = () => resolve(req.result?.text ?? '');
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
      req.onsuccess = () => resolve(req.result ?? []);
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
