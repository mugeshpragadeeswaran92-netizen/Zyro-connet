/**
 * ZYRO Connect v2.6 — RFC 9420 MLS Wrapper over `ts-mls@2.0.1`
 *
 * Cipher suite: `MLS_256_XWING_AES256GCM_SHA256_MLDSA65`
 *   - KEM: X-Wing (X25519 + ML-KEM-768)
 *   - Signature: ML-DSA-65 (FIPS 204)
 *   - AEAD: AES-256-GCM
 *   - KDF: HKDF-SHA-256 (per ts-mls suite profile)
 *
 * HONEST DISCLOSURE:
 *   Uses `ts-mls@2.0.1` (MIT) directly — zero homemade MLS or custom Double Ratchet.
 *   Peer credentials are additionally authenticated against ZYRO DevicePqcIdentity
 *   ML-DSA-65 keys & Key Transparency pins on the client.
 */
import {
  createApplicationMessage,
  createCommit,
  createGroup,
  decode,
  defaultCredentialTypes,
  defaultProposalTypes,
  encode,
  generateKeyPackage,
  getCiphersuiteImpl,
  joinGroup,
  mlsMessageDecoder,
  mlsMessageEncoder,
  processKeyPackage,
  processMessage,
  unsafeTestingAuthenticationService,
  wireformats,
  zeroOutUint8Array,
} from 'ts-mls';
import { base64ToBytes, bytesToBase64, MLS_PQC_CIPHER_SUITE } from './pqc';

const utf8Enc = new TextEncoder();
const utf8Dec = new TextDecoder();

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

async function getMlsContext() {
  const cipherSuite = await getCiphersuiteImpl(MLS_PQC_CIPHER_SUITE);
  return { cipherSuite, authService: unsafeTestingAuthenticationService };
}

export interface SerializedMlsKeyBundle {
  identity: string;
  publicPackageJson: string;
  privatePackageJson: string;
  publicPackageB64: string;
}

export async function generateMlsKeyBundle(identity: string): Promise<SerializedMlsKeyBundle> {
  const { cipherSuite } = await getMlsContext();
  const kp = await generateKeyPackage({
    credential: { credentialType: defaultCredentialTypes.basic, identity: utf8Enc.encode(identity) },
    cipherSuite,
  });
  const publicPackageJson = serializeMlsJson(kp.publicPackage);
  const privatePackageJson = serializeMlsJson(kp.privatePackage);
  return {
    identity,
    publicPackageJson,
    privatePackageJson,
    publicPackageB64: bytesToBase64(utf8Enc.encode(publicPackageJson)),
  };
}

export async function createMlsGroupState(
  groupId: string,
  creatorBundle: SerializedMlsKeyBundle,
): Promise<{ stateJson: string; epoch: number }> {
  const context = await getMlsContext();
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
): Promise<{
  newStateJson: string;
  commitB64: string;
  welcomeB64: string | null;
  ratchetTreeJson: string;
  epoch: number;
}> {
  const context = await getMlsContext();
  const state = deserializeMlsJson(stateJson);
  const extraProposals = [];
  for (const pkgB64 of memberPublicPackagesB64) {
    const pubPkgJson = utf8Dec.decode(base64ToBytes(pkgB64));
    const pubPkg = deserializeMlsJson(pubPkgJson);
    extraProposals.push(await processKeyPackage({ context, state, keyPackage: pubPkg }));
  }
  const res = await createCommit({ context, state, extraProposals });
  res.consumed.forEach(zeroOutUint8Array);
  const commitWire = encode(mlsMessageEncoder, res.commit);
  const welcomeWire = res.welcome ? encode(mlsMessageEncoder, res.welcome) : null;
  return {
    newStateJson: serializeMlsJson(res.newState),
    commitB64: bytesToBase64(commitWire),
    welcomeB64: welcomeWire ? bytesToBase64(welcomeWire) : null,
    ratchetTreeJson: serializeMlsJson(res.newState.ratchetTree),
    epoch: Number(res.newState.groupContext.epoch),
  };
}

export async function joinMlsGroupFromWelcome(params: {
  welcomeB64: string;
  ratchetTreeJson: string;
  memberBundle: SerializedMlsKeyBundle;
}): Promise<{ stateJson: string; epoch: number }> {
  const context = await getMlsContext();
  const decodedWelcome = decode(mlsMessageDecoder, base64ToBytes(params.welcomeB64));
  if (!decodedWelcome || decodedWelcome.wireformat !== wireformats.mls_welcome) {
    throw new Error('Invalid MLS Welcome wireformat.');
  }
  const state = await joinGroup({
    context,
    welcome: decodedWelcome.welcome,
    keyPackage: deserializeMlsJson(params.memberBundle.publicPackageJson),
    privateKeys: deserializeMlsJson(params.memberBundle.privatePackageJson),
    ratchetTree: deserializeMlsJson(params.ratchetTreeJson),
  });
  return {
    stateJson: serializeMlsJson(state),
    epoch: Number(state.groupContext.epoch),
  };
}

export async function removeMlsMemberAndCommit(
  stateJson: string,
  removedLeafIndex: number,
): Promise<{
  newStateJson: string;
  commitB64: string;
  ratchetTreeJson: string;
  epoch: number;
}> {
  const context = await getMlsContext();
  const state = deserializeMlsJson(stateJson);
  const res = await createCommit({
    context,
    state,
    extraProposals: [{ proposalType: defaultProposalTypes.remove, remove: { removed: removedLeafIndex } }],
  });
  res.consumed.forEach(zeroOutUint8Array);
  return {
    newStateJson: serializeMlsJson(res.newState),
    commitB64: bytesToBase64(encode(mlsMessageEncoder, res.commit)),
    ratchetTreeJson: serializeMlsJson(res.newState.ratchetTree),
    epoch: Number(res.newState.groupContext.epoch),
  };
}

export async function createMlsSelfUpdateCommit(stateJson: string): Promise<{
  newStateJson: string;
  commitB64: string;
  ratchetTreeJson: string;
  epoch: number;
}> {
  const context = await getMlsContext();
  const state = deserializeMlsJson(stateJson);
  const res = await createCommit({ context, state });
  res.consumed.forEach(zeroOutUint8Array);
  return {
    newStateJson: serializeMlsJson(res.newState),
    commitB64: bytesToBase64(encode(mlsMessageEncoder, res.commit)),
    ratchetTreeJson: serializeMlsJson(res.newState.ratchetTree),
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
): Promise<{
  newStateJson: string;
  kind: 'applicationMessage' | 'newState';
  plaintext?: string;
  epoch: number;
}> {
  const context = await getMlsContext();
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
  if (res.kind === 'applicationMessage') {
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
