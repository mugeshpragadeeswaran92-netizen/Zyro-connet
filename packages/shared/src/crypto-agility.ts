/**
 * ZYRO Connect V2 — Crypto-Agile Envelope & V3 Post-Quantum Migration Specification
 *
 * IMPORTANT DISCLOSURE:
 * - Active V2 algorithms use classical Web Crypto primitives (ECDH P-256, HKDF-SHA-256, AES-256-GCM).
 * - Post-quantum algorithms (ML-KEM-768, ML-DSA-65, HKDF-SHA-384) are REGISTERED as
 *   future V3 profiles (`implemented: false`) to enable clean schema/envelope negotiation
 *   without rebuilding messaging infrastructure.
 * - V2 is NOT post-quantum secure and does NOT claim Signal Protocol / RFC 9420 MLS certification.
 */

export type CryptoAlgorithmId =
  | 'ECDH-P256+HKDF-SHA256+AES-256-GCM'
  | 'SENDER-KEY-P256+HKDF-SHA256+AES-256-GCM'
  | 'MEDIA-AES-256-GCM+ECDH-P256-WRAP'
  | 'HYBRID-X25519-MLKEM768+HKDF-SHA384+AES-256-GCM'
  | 'ML-DSA-65-DETACHED-SIGNATURE'
  | 'MLS-256-XWING-AES256GCM-MLDSA65';

export interface CryptoProfileDescriptor {
  id: CryptoAlgorithmId;
  protocolName: string;
  envelopeVersion: number;
  status: 'ACTIVE_V2' | 'IMPLEMENTED_V25_UNAUDITED' | 'PLANNED_V3_PQC';
  implemented: boolean;
  audited: boolean;
  securityRank: number;
  kem?: string;
  signature?: string;
  kdf?: string;
  aead?: string;
}

export const CRYPTO_PROFILE_REGISTRY: Record<CryptoAlgorithmId, CryptoProfileDescriptor> = {
  'ECDH-P256+HKDF-SHA256+AES-256-GCM': {
    id: 'ECDH-P256+HKDF-SHA256+AES-256-GCM',
    protocolName: 'e2ee-ecdh-p256-aes256gcm-v1',
    envelopeVersion: 2,
    status: 'ACTIVE_V2',
    implemented: true,
    audited: false,
    securityRank: 200,
    kem: 'ECDH-P256',
    kdf: 'HKDF-SHA-256',
    aead: 'AES-256-GCM',
  },
  'SENDER-KEY-P256+HKDF-SHA256+AES-256-GCM': {
    id: 'SENDER-KEY-P256+HKDF-SHA256+AES-256-GCM',
    protocolName: 'e2ee-sender-key-v1',
    envelopeVersion: 2,
    status: 'ACTIVE_V2',
    implemented: true,
    audited: false,
    securityRank: 200,
    kem: 'ECDH-P256-WRAP',
    kdf: 'HKDF-SHA-256',
    aead: 'AES-256-GCM',
  },
  'MEDIA-AES-256-GCM+ECDH-P256-WRAP': {
    id: 'MEDIA-AES-256-GCM+ECDH-P256-WRAP',
    protocolName: 'zyro-media-e2ee-v2',
    envelopeVersion: 2,
    status: 'ACTIVE_V2',
    implemented: true,
    audited: false,
    securityRank: 200,
    kem: 'ECDH-P256-WRAP',
    kdf: 'HKDF-SHA-256',
    aead: 'AES-256-GCM',
  },
  'HYBRID-X25519-MLKEM768+HKDF-SHA384+AES-256-GCM': {
    id: 'HYBRID-X25519-MLKEM768+HKDF-SHA384+AES-256-GCM',
    protocolName: 'zyro-hybrid-xwing-hkdf384-aes256gcm-v2.5',
    envelopeVersion: 3,
    status: 'IMPLEMENTED_V25_UNAUDITED',
    implemented: true,
    audited: false,
    securityRank: 300,
    kem: 'X-Wing (X25519+ML-KEM-768)',
    kdf: 'HKDF-SHA-384',
    aead: 'AES-256-GCM',
  },
  'ML-DSA-65-DETACHED-SIGNATURE': {
    id: 'ML-DSA-65-DETACHED-SIGNATURE',
    protocolName: 'zyro-mldsa65-sig-v2.5',
    envelopeVersion: 3,
    status: 'IMPLEMENTED_V25_UNAUDITED',
    implemented: true,
    audited: false,
    securityRank: 300,
    signature: 'ML-DSA-65 (FIPS 204)',
  },
  'MLS-256-XWING-AES256GCM-MLDSA65': {
    id: 'MLS-256-XWING-AES256GCM-MLDSA65',
    protocolName: 'MLS_256_XWING_AES256GCM_SHA256_MLDSA65',
    envelopeVersion: 3,
    status: 'IMPLEMENTED_V25_UNAUDITED',
    implemented: true,
    audited: false,
    securityRank: 350,
    kem: 'X-Wing (X25519+ML-KEM-768)',
    signature: 'ML-DSA-65 (FIPS 204)',
    kdf: 'MLS-HKDF-SHA256',
    aead: 'AES-256-GCM',
  },
};

export const DEPRECATED_PROTOCOLS = new Set([
  'zyro-group-envelope-v1',
  'plaintext',
  'none',
  'rc4',
  'aes-128-ecb',
]);

export interface VersionedCryptoEnvelope {
  envelopeVersion: number;
  algorithm: CryptoAlgorithmId;
  protocol: string;
  keyId?: string;
  groupEpoch?: number;
  iv: string;
  ciphertext: string;
}

/**
 * Prevents silent downgrade to weaker or deprecated algorithms during V2/V3 negotiation.
 */
export function validateEnvelopeNoDowngrade(params: {
  protocol: string;
  algorithm?: string;
  envelopeVersion?: number;
  minSecurityRank?: number;
}): { allowed: boolean; reason?: string } {
  const minRank = params.minSecurityRank ?? 200;
  const protoLower = (params.protocol || '').toLowerCase();

  if (DEPRECATED_PROTOCOLS.has(protoLower)) {
    return { allowed: false, reason: `Deprecated/insecure protocol rejected: ${params.protocol}` };
  }

  if (params.envelopeVersion !== undefined && params.envelopeVersion < 2) {
    return { allowed: false, reason: `Envelope version ${params.envelopeVersion} is below minimum allowed version 2.` };
  }

  const allProfiles = Object.values(CRYPTO_PROFILE_REGISTRY);
  const protoProfile = allProfiles.find((p) => p.protocolName === params.protocol);

  if (minRank >= 300 && !protoProfile) {
    return { allowed: false, reason: `Unknown or unapproved PQC protocol identifier: ${params.protocol}` };
  }

  if (params.algorithm) {
    const profile = CRYPTO_PROFILE_REGISTRY[params.algorithm as CryptoAlgorithmId];
    if (!profile) {
      return { allowed: false, reason: `Unknown cryptographic algorithm identifier: ${params.algorithm}` };
    }
    if (!profile.implemented) {
      return {
        allowed: false,
        reason: `Algorithm ${params.algorithm} is reserved for V3 PQC and is not yet active in this build.`,
      };
    }
    if (profile.protocolName !== params.protocol) {
      return {
        allowed: false,
        reason: `Spoofed protocol/algorithm mismatch: protocol "${params.protocol}" does not match algorithm "${params.algorithm}" (expected "${profile.protocolName}").`,
      };
    }
    if (profile.securityRank < minRank) {
      return { allowed: false, reason: `Algorithm downgrade rejected (${params.algorithm} rank ${profile.securityRank} < ${minRank}).` };
    }
  } else if (protoProfile && protoProfile.securityRank < minRank) {
    return { allowed: false, reason: `Protocol downgrade rejected (${params.protocol} rank ${protoProfile.securityRank} < ${minRank}).` };
  }

  return { allowed: true };
}

/**
 * Negotiates the highest mutually supported *implemented* algorithm without silent downgrade.
 */
export function negotiateHighestAlgorithm(
  clientAlgorithms: string[],
  serverAlgorithms: string[],
  minSecurityRank = 200,
): CryptoProfileDescriptor | null {
  const serverSet = new Set(serverAlgorithms);
  const candidates = clientAlgorithms
    .filter((id) => serverSet.has(id))
    .map((id) => CRYPTO_PROFILE_REGISTRY[id as CryptoAlgorithmId])
    .filter((p): p is CryptoProfileDescriptor => Boolean(p && p.implemented && p.securityRank >= minSecurityRank))
    .sort((a, b) => b.securityRank - a.securityRank);
  return candidates[0] ?? null;
}

/**
 * V2.3 Canonical Group Message AAD Context (shared byte-for-byte across Web, Android, iOS).
 * Encoded as a compact JSON array with zero whitespace to prevent delimiter-injection attacks.
 */
export const GROUP_MESSAGE_AAD_DOMAIN = 'zyro-group-msg-aad-v1';

export interface GroupMessageAadContext {
  conversationId: string;
  senderDeviceId: string;
  groupEpoch: number;
  clientMessageId: string;
  protocol: string;
  envelopeVersion: number;
}

export function buildGroupMessageAadV1(ctx: GroupMessageAadContext): string {
  if (!ctx.conversationId || !ctx.senderDeviceId || !ctx.clientMessageId || !ctx.protocol) {
    throw new Error('Group message AAD requires non-empty conversationId, senderDeviceId, clientMessageId, and protocol.');
  }
  if (!Number.isInteger(ctx.groupEpoch) || ctx.groupEpoch < 1) {
    throw new Error('Group message AAD requires integer groupEpoch >= 1.');
  }
  if (!Number.isInteger(ctx.envelopeVersion) || ctx.envelopeVersion < 2) {
    throw new Error('Group message AAD requires integer envelopeVersion >= 2.');
  }
  return JSON.stringify([
    GROUP_MESSAGE_AAD_DOMAIN,
    ctx.conversationId,
    ctx.senderDeviceId,
    ctx.groupEpoch,
    ctx.clientMessageId,
    ctx.protocol,
    ctx.envelopeVersion,
  ]);
}

/**
 * V2.2/V2.3 Media AES-GCM AAD builders preserving V2.2 compatibility while optionally binding metadata.
 */
export function buildMediaCiphertextAad(
  conversationId: string,
  senderDeviceId: string,
  metadata?: { mimeType?: string; sizeBytes?: number },
): string {
  if (metadata && (metadata.mimeType || metadata.sizeBytes !== undefined)) {
    return JSON.stringify([
      'zyro-media-v2.3',
      conversationId,
      senderDeviceId,
      metadata.mimeType || 'application/octet-stream',
      metadata.sizeBytes ?? 0,
    ]);
  }
  return `zyro-media-v2.2:${conversationId}:${senderDeviceId}`;
}

export function buildMediaWrapAad(
  conversationId: string,
  senderDeviceId: string,
  recipientDeviceId: string,
): string {
  return `zyro-media-wrap-aad:${conversationId}:${senderDeviceId}:${recipientDeviceId}`;
}

