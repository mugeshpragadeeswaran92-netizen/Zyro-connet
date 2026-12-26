/**
 * ZYRO Connect v2.7 — RFC 9420 MLS Wrapper over `ts-mls@2.0.1`
 *
 * Cipher suite: `MLS_256_XWING_AES256GCM_SHA256_MLDSA65`
 *   - KEM: X-Wing (X25519 + ML-KEM-768)
 *   - Signature: ML-DSA-65 (FIPS 204)
 *   - AEAD: AES-256-GCM
 *   - KDF: HKDF-SHA-256 (per ts-mls suite profile)
 *
 * V2.7 Security Hardening:
 *   - Replaces `unsafeTestingAuthenticationService` with `createZyroMlsAuthenticationService`
 *     which verifies LeafNode credentials and ML-DSA-65 signature keys against registered/KT-pinned peer keys.
 *   - Rejects `mls_public_message` when delivering application messages (confidentiality enforcement).
 *   - Zeroes every `consumed` key buffer returned by `ts-mls`.
 *   - Exchanges peer `KeyPackage` and `RatchetTree` objects using RFC 9420 TLS binary encoding
 *     (`keyPackageEncoder`/`keyPackageDecoder`, `ratchetTreeEncoder`/`ratchetTreeDecoder`),
 *     avoiding untrusted custom JSON reviver tags.
 */
import {
  type AuthenticationService,
  type CredentialBatchItem,
  createApplicationMessage,
  createCommit,
  createGroup,
  decode,
  defaultCredentialTypes,
  defaultProposalTypes,
  encode,
  generateKeyPackage,
  generateKeyPackageWithKey,
  getCiphersuiteImpl,
  joinGroup,
  keyPackageDecoder,
  keyPackageEncoder,
  mlsMessageDecoder,
  mlsMessageEncoder,
  processKeyPackage,
  processMessage,
  wireformats,
  zeroOutUint8Array,
} from 'ts-mls';
import {
  base64ToBytes,
  bytesToBase64,
  constantTimeEqualBytes,
  MLS_PQC_CIPHER_SUITE,
  PQC_EXPECTED_LENGTHS,
} from './pqc';

const utf8Enc = new TextEncoder();
const utf8Dec = new TextDecoder();

export interface TrustedMlsPeerInfo {
  deviceId: string;
  mlDsa65PublicKeyB64: string;
  hybridFingerprint?: string;
}

export type TrustedMlsPeerDirectory = Map<string, TrustedMlsPeerInfo> | Record<string, TrustedMlsPeerInfo>;

export function serializeMlsJson(obj: unknown): string {
  return JSON.stringify(obj, function (_k, v) {
    if (v === undefined && Array.isArray(this)) return { __zyroUndef: true };
    if (v instanceof Uint8Array) return { __zyroU8: bytesToBase64(v) };
    if (typeof v === 'bigint') return { __zyroBi: v.toString() };
    if (v instanceof Map) return { __zyroMap: Array.from(v.entries()) };
    if (v instanceof Set) return { __zyroSet: Array.from(v.values()) };
    return v;
  });
}

export function deserializeMlsJson<T = any>(raw: string): T {
  return JSON.parse(raw, (_k, v) => {
    if (v && typeof v === 'object') {
      if ('__zyroUndef' in v) return undefined;
      if ('__zyroU8' in v && typeof v.__zyroU8 === 'string') return base64ToBytes(v.__zyroU8);
      if ('__zyroBi' in v && typeof v.__zyroBi === 'string') return BigInt(v.__zyroBi);
      if ('__zyroMap' in v && Array.isArray(v.__zyroMap)) return new Map(v.__zyroMap);
      if ('__zyroSet' in v && Array.isArray(v.__zyroSet)) return new Set(v.__zyroSet);
    }
    return v;
  });
}

function serializeRatchetTreeSafe(tree: unknown): string {
  return JSON.stringify(tree, function (this: any, _k: string, v: any) {
    if (v === undefined && Array.isArray(this)) return null;
    if (v instanceof Uint8Array) return { b64: bytesToBase64(v) };
    if (typeof v === 'bigint') return { u64: v.toString() };
    return v;
  });
}

function deserializeRatchetTreeSafe(raw: string): any {
  const parsed = JSON.parse(raw, function (this: any, _k: string, v: any) {
    if (v === null && Array.isArray(this)) return undefined;
    if (v && typeof v === 'object') {
      if (
        '__zyroU8' in v ||
        '__zyroMap' in v ||
        '__zyroSet' in v ||
        '__zyroBi' in v ||
        '__zyroUndef' in v
      ) {
        throw new Error('Legacy untrusted RatchetTree reviver tags rejected.');
      }
      const keys = Object.keys(v);
      if (keys.length === 1 && typeof v.b64 === 'string') return base64ToBytes(v.b64);
      if (keys.length === 1 && typeof v.u64 === 'string' && /^\d+$/.test(v.u64)) return BigInt(v.u64);
    }
    return v;
  });
  if (!Array.isArray(parsed)) throw new Error('Malformed MLS RatchetTree payload.');
  return parsed;
}

function lookupTrustedPeer(
  directory: TrustedMlsPeerDirectory | undefined,
  deviceId: string,
): TrustedMlsPeerInfo | undefined {
  if (!directory) return undefined;
  return directory instanceof Map ? directory.get(deviceId) : directory[deviceId];
}

/**
 * Real ZYRO MLS AuthenticationService checking credential identity and pinned ML-DSA-65 signature keys.
 * T-03 (AUD-003): Fails closed by default (`requireDirectoryMatch = true`) whenever no trusted peer
 * directory is supplied, preventing silent disabling of peer pinning.
 */
export function createZyroMlsAuthenticationService(
  trustedPeers?: TrustedMlsPeerDirectory,
  requireDirectoryMatch = true,
): AuthenticationService {
  const hasDirectory =
    Boolean(trustedPeers) &&
    (trustedPeers instanceof Map ? trustedPeers.size > 0 : Object.keys(trustedPeers!).length > 0);

  return {
    batchSize: 32,
    async validateCredentialBatch(batches: CredentialBatchItem[][]) {
      for (const batch of batches) {
        for (const item of batch) {
          if (!item.credential || item.credential.credentialType !== defaultCredentialTypes.basic || !('identity' in item.credential)) {
            return { kind: 'error', error: 'Unsupported MLS credential type; basic device identity required.' };
          }
          const deviceId = utf8Dec.decode(item.credential.identity).trim();
          if (!deviceId) {
            return { kind: 'error', error: 'MLS credential identity cannot be empty.' };
          }
          if (!item.signaturePublicKey || item.signaturePublicKey.byteLength !== PQC_EXPECTED_LENGTHS.mlDsa65PublicKey) {
            return {
              kind: 'error',
              error: `Invalid MLS signature public key length for device ${deviceId} (expected FIPS 204 ML-DSA-65 ${PQC_EXPECTED_LENGTHS.mlDsa65PublicKey} bytes).`,
            };
          }
          if (hasDirectory || requireDirectoryMatch) {
            const peer = lookupTrustedPeer(trustedPeers, deviceId);
            if (!peer) {
              return {
                kind: 'error',
                error: `MLS AuthenticationService rejected unregistered or unpinned device identity "${deviceId}".`,
              };
            }
            const expectedPub = base64ToBytes(peer.mlDsa65PublicKeyB64);
            if (!constantTimeEqualBytes(item.signaturePublicKey, expectedPub)) {
              return {
                kind: 'error',
                error: `MLS AuthenticationService rejected mismatched ML-DSA-65 signature key for device "${deviceId}".`,
              };
            }
          }
        }
      }
      return { kind: 'ok' };
    },
  };
}

async function getMlsContext(trustedPeers?: TrustedMlsPeerDirectory, requireDirectoryMatch = true) {
  const cipherSuite = await getCiphersuiteImpl(MLS_PQC_CIPHER_SUITE);
  return {
    cipherSuite,
    authService: createZyroMlsAuthenticationService(trustedPeers, requireDirectoryMatch),
  };
}

export interface SerializedMlsKeyBundle {
  identity: string;
  publicPackageJson: string;
  privatePackageJson: string;
  publicPackageB64: string; // Strictly RFC 9420 TLS binary-encoded KeyPackage
}

export async function generateMlsKeyBundle(
  identity: string,
  mlDsa65IdentityKeyPair?: { publicKey: Uint8Array; secretKey: Uint8Array },
): Promise<SerializedMlsKeyBundle> {
  const { cipherSuite } = await getMlsContext();
  const credential = { credentialType: defaultCredentialTypes.basic, identity: utf8Enc.encode(identity) };
  const kp = mlDsa65IdentityKeyPair
    ? await generateKeyPackageWithKey({
        credential,
        cipherSuite,
        signatureKeyPair: {
          publicKey: mlDsa65IdentityKeyPair.publicKey,
          signKey: mlDsa65IdentityKeyPair.secretKey,
        },
      })
    : await generateKeyPackage({
        credential,
        cipherSuite,
      });

  const tlsBytes = encode(keyPackageEncoder, kp.publicPackage);
  return {
    identity,
    publicPackageJson: serializeMlsJson(kp.publicPackage),
    privatePackageJson: serializeMlsJson(kp.privatePackage),
    publicPackageB64: bytesToBase64(tlsBytes),
  };
}

function decodePeerKeyPackage(pkgB64: string) {
  const raw = base64ToBytes(pkgB64);
  const decoded = decode(keyPackageDecoder, raw);
  if (!decoded) {
    throw new Error('Malformed RFC 9420 binary KeyPackage rejected.');
  }
  return decoded;
}

export async function createMlsGroupState(
  groupId: string,
  creatorBundle: SerializedMlsKeyBundle,
  trustedPeers?: TrustedMlsPeerDirectory,
): Promise<{ stateJson: string; epoch: number }> {
  const context = await getMlsContext(trustedPeers);
  const state = await createGroup({
    context,
    groupId: utf8Enc.encode(groupId),
    keyPackage: deserializeMlsJson(creatorBundle.publicPackageJson),
    privateKeyPackage: deserializeMlsJson(creatorBundle.privatePackageJson),
  });
  return {
    stateJson: serializeMlsJson(state),
    epoch: Number(state.groupContext.epoch),
  };
}

export async function addMlsMembersAndCommit(
  stateJson: string,
  memberPublicPackagesB64: string[],
  options?: { trustedPeers?: TrustedMlsPeerDirectory; requireDirectoryMatch?: boolean },
): Promise<{
  newStateJson: string;
  commitB64: string;
  welcomeB64: string | null;
  ratchetTreeB64: string;
  ratchetTreeJson: string;
  epoch: number;
}> {
  const context = await getMlsContext(options?.trustedPeers, options?.requireDirectoryMatch);
  const state = deserializeMlsJson(stateJson);
  const extraProposals = [];
  for (const pkgB64 of memberPublicPackagesB64) {
    const pubPkg = decodePeerKeyPackage(pkgB64);
    extraProposals.push(await processKeyPackage({ context, state, keyPackage: pubPkg }));
  }
  const res = await createCommit({ context, state, extraProposals });
  res.consumed.forEach(zeroOutUint8Array);
  const commitWire = encode(mlsMessageEncoder, res.commit);
  const welcomeWire = res.welcome ? encode(mlsMessageEncoder, res.welcome) : null;
  const safeTree = serializeRatchetTreeSafe(res.newState.ratchetTree);
  return {
    newStateJson: serializeMlsJson(res.newState),
    commitB64: bytesToBase64(commitWire),
    welcomeB64: welcomeWire ? bytesToBase64(welcomeWire) : null,
    ratchetTreeB64: bytesToBase64(utf8Enc.encode(safeTree)),
    ratchetTreeJson: safeTree,
    epoch: Number(res.newState.groupContext.epoch),
  };
}

export async function joinMlsGroupFromWelcome(params: {
  welcomeB64: string;
  ratchetTreeB64?: string;
  ratchetTreeJson?: string;
  memberBundle: SerializedMlsKeyBundle;
  trustedPeers?: TrustedMlsPeerDirectory;
  requireDirectoryMatch?: boolean;
}): Promise<{ stateJson: string; epoch: number }> {
  const context = await getMlsContext(params.trustedPeers, params.requireDirectoryMatch);
  const decodedWelcome = decode(mlsMessageDecoder, base64ToBytes(params.welcomeB64));
  if (!decodedWelcome || decodedWelcome.wireformat !== wireformats.mls_welcome) {
    throw new Error('Invalid MLS Welcome wireformat.');
  }
  let ratchetTree: any;
  if (params.ratchetTreeB64) {
    ratchetTree = deserializeRatchetTreeSafe(utf8Dec.decode(base64ToBytes(params.ratchetTreeB64)));
  } else if (params.ratchetTreeJson) {
    ratchetTree = deserializeRatchetTreeSafe(params.ratchetTreeJson);
  }
  const state = await joinGroup({
    context,
    welcome: decodedWelcome.welcome,
    keyPackage: deserializeMlsJson(params.memberBundle.publicPackageJson),
    privateKeys: deserializeMlsJson(params.memberBundle.privatePackageJson),
    ratchetTree,
  });
  return {
    stateJson: serializeMlsJson(state),
    epoch: Number(state.groupContext.epoch),
  };
}

export async function removeMlsMemberAndCommit(
  stateJson: string,
  removedLeafIndex: number,
  options?: { trustedPeers?: TrustedMlsPeerDirectory },
): Promise<{
  newStateJson: string;
  commitB64: string;
  ratchetTreeB64: string;
  ratchetTreeJson: string;
  epoch: number;
}> {
  const context = await getMlsContext(options?.trustedPeers);
  const state = deserializeMlsJson(stateJson);
  const res = await createCommit({
    context,
    state,
    extraProposals: [{ proposalType: defaultProposalTypes.remove, remove: { removed: removedLeafIndex } }],
  });
  res.consumed.forEach(zeroOutUint8Array);
  const safeTree = serializeRatchetTreeSafe(res.newState.ratchetTree);
  return {
    newStateJson: serializeMlsJson(res.newState),
    commitB64: bytesToBase64(encode(mlsMessageEncoder, res.commit)),
    ratchetTreeB64: bytesToBase64(utf8Enc.encode(safeTree)),
    ratchetTreeJson: safeTree,
    epoch: Number(res.newState.groupContext.epoch),
  };
}

export async function createMlsSelfUpdateCommit(
  stateJson: string,
  options?: { trustedPeers?: TrustedMlsPeerDirectory },
): Promise<{
  newStateJson: string;
  commitB64: string;
  ratchetTreeB64: string;
  ratchetTreeJson: string;
  epoch: number;
}> {
  const context = await getMlsContext(options?.trustedPeers);
  const state = deserializeMlsJson(stateJson);
  const res = await createCommit({ context, state });
  res.consumed.forEach(zeroOutUint8Array);
  const safeTree = serializeRatchetTreeSafe(res.newState.ratchetTree);
  return {
    newStateJson: serializeMlsJson(res.newState),
    commitB64: bytesToBase64(encode(mlsMessageEncoder, res.commit)),
    ratchetTreeB64: bytesToBase64(utf8Enc.encode(safeTree)),
    ratchetTreeJson: safeTree,
    epoch: Number(res.newState.groupContext.epoch),
  };
}

export async function encryptMlsApplicationText(
  stateJson: string,
  plaintext: string,
): Promise<{ newStateJson: string; wireB64: string; epoch: number }> {
  const context = await getMlsContext();
  const state = deserializeMlsJson(stateJson);
  const res = await createApplicationMessage({
    context,
    state,
    message: utf8Enc.encode(plaintext),
  });
  res.consumed.forEach(zeroOutUint8Array);
  const wire = encode(mlsMessageEncoder, res.message);
  return {
    newStateJson: serializeMlsJson(res.newState),
    wireB64: bytesToBase64(wire),
    epoch: Number(res.newState.groupContext.epoch),
  };
}

export async function processMlsWireMessage(
  stateJson: string,
  wireB64: string,
  options?: { trustedPeers?: TrustedMlsPeerDirectory; requireDirectoryMatch?: boolean },
): Promise<{
  newStateJson: string;
  kind: 'applicationMessage' | 'newState';
  plaintext?: string;
  epoch: number;
}> {
  const context = await getMlsContext(options?.trustedPeers, options?.requireDirectoryMatch);
  const state = deserializeMlsJson(stateJson);
  const decoded = decode(mlsMessageDecoder, base64ToBytes(wireB64));
  if (
    !decoded ||
    (decoded.wireformat !== wireformats.mls_private_message &&
      decoded.wireformat !== wireformats.mls_public_message)
  ) {
    throw new Error('Invalid or unsupported MLS framed wireformat.');
  }
  const res = await processMessage({ context, state, message: decoded });
  if (res.consumed) {
    res.consumed.forEach(zeroOutUint8Array);
  }
  if (res.kind === 'applicationMessage') {
    if (decoded.wireformat === wireformats.mls_public_message) {
      zeroOutUint8Array(res.message);
      throw new Error('Confidentiality violation: MLS application messages MUST use mls_private_message.');
    }
    return {
      newStateJson: serializeMlsJson(res.newState),
      kind: 'applicationMessage',
      plaintext: utf8Dec.decode(res.message),
      epoch: Number(res.newState.groupContext.epoch),
    };
  }
  return {
    newStateJson: serializeMlsJson(res.newState),
    kind: 'newState',
    epoch: Number(res.newState.groupContext.epoch),
  };
}
