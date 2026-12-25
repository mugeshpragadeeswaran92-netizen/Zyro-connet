/**
 * ZYRO Connect v2.5 — Real RFC 9420 MLS + X-Wing (X25519 + ML-KEM-768) + ML-DSA-65 Verification
 *
 * Uses `ts-mls@2.0.1` (MIT) directly — ZERO homemade Double Ratchet or MLS!
 * Demonstrates:
 * 1. 3-party group creation & Welcome onboarding (Alice, Bob, Charlie) using MLS_256_XWING_AES256GCM_SHA256_MLDSA65.
 * 2. Bidirectional encrypted application messaging across all 3 members.
 * 3. Replay attack rejection (re-processing the same PrivateMessage fails).
 * 4. Member removal (Charlie removed -> epoch advances -> Charlie CANNOT decrypt post-removal messages).
 * 5. Post-compromise recovery (PCS) via Alice self-update commit advancing epoch.
 * 6. Real measured latency benchmarks (ms).
 */
import assert from 'node:assert/strict';
import { performance } from 'node:perf_hooks';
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
  protocolVersions,
  unsafeTestingAuthenticationService,
  wireformats,
  zeroOutUint8Array,
} from '../packages/shared/node_modules/ts-mls/dist/src/index.js';

const SUITE = 'MLS_256_XWING_AES256GCM_SHA256_MLDSA65';
const enc = new TextEncoder();
const dec = new TextDecoder();

async function run() {
  console.log(`\nRunning ZYRO Connect v2.5 Real RFC 9420 MLS (${SUITE}) Suite...\n`);
  const t0 = performance.now();
  const impl = await getCiphersuiteImpl(SUITE);
  const context = { cipherSuite: impl, authService: unsafeTestingAuthenticationService };

  // 1. KeyPackages for Alice, Bob, Charlie
  const alice = await generateKeyPackage({
    credential: { credentialType: defaultCredentialTypes.basic, identity: enc.encode('alice-dev-1') },
    cipherSuite: impl,
  });
  const bob = await generateKeyPackage({
    credential: { credentialType: defaultCredentialTypes.basic, identity: enc.encode('bob-dev-1') },
    cipherSuite: impl,
  });
  const charlie = await generateKeyPackage({
    credential: { credentialType: defaultCredentialTypes.basic, identity: enc.encode('charlie-dev-1') },
    cipherSuite: impl,
  });
  console.log(`  ✅ Generated 3 MLS X-Wing + ML-DSA-65 KeyPackages (${(performance.now() - t0).toFixed(1)} ms)`);

  // 2. Alice creates group & adds Bob + Charlie
  let aliceState = await createGroup({
    context,
    groupId: enc.encode('zyro-mls-group-v2.5'),
    keyPackage: alice.publicPackage,
    privateKeyPackage: alice.privatePackage,
  });

  const addBob = await processKeyPackage({ context, state: aliceState, keyPackage: bob.publicPackage });
  const addCharlie = await processKeyPackage({ context, state: aliceState, keyPackage: charlie.publicPackage });

  const commitAdd = await createCommit({
    context,
    state: aliceState,
    extraProposals: [addBob, addCharlie],
  });
  aliceState = commitAdd.newState;
  commitAdd.consumed.forEach(zeroOutUint8Array);
  assert.equal(aliceState.groupContext.epoch, 1n);

  const welcomeWire = encode(mlsMessageEncoder, commitAdd.welcome);
  const decodedWelcome = decode(mlsMessageDecoder, welcomeWire);
  assert.equal(decodedWelcome.wireformat, wireformats.mls_welcome);

  let bobState = await joinGroup({
    context,
    welcome: decodedWelcome.welcome,
    keyPackage: bob.publicPackage,
    privateKeys: bob.privatePackage,
    ratchetTree: aliceState.ratchetTree,
  });
  let charlieState = await joinGroup({
    context,
    welcome: decodedWelcome.welcome,
    keyPackage: charlie.publicPackage,
    privateKeys: charlie.privatePackage,
    ratchetTree: aliceState.ratchetTree,
  });
  console.log(`  ✅ 3-party MLS group established at epoch ${aliceState.groupContext.epoch} (Welcome + TreeKEM)`);

  // 3. Alice sends encrypted message -> Bob & Charlie decrypt exact plaintext
  const tMsg = performance.now();
  const aliceMsg = await createApplicationMessage({
    context,
    state: aliceState,
    message: enc.encode('Hello Bob & Charlie via RFC 9420 MLS + X-Wing + ML-DSA-65!'),
  });
  aliceState = aliceMsg.newState;
  aliceMsg.consumed.forEach(zeroOutUint8Array);
  const msgBytes = encode(mlsMessageEncoder, aliceMsg.message);
  const decodedMsg = decode(mlsMessageDecoder, msgBytes);

  const bobRecv = await processMessage({ context, state: bobState, message: decodedMsg });
  assert.equal(bobRecv.kind, 'applicationMessage');
  assert.equal(dec.decode(bobRecv.message), 'Hello Bob & Charlie via RFC 9420 MLS + X-Wing + ML-DSA-65!');
  bobState = bobRecv.newState;

  const charlieRecv = await processMessage({ context, state: charlieState, message: decodedMsg });
  assert.equal(charlieRecv.kind, 'applicationMessage');
  assert.equal(dec.decode(charlieRecv.message), 'Hello Bob & Charlie via RFC 9420 MLS + X-Wing + ML-DSA-65!');
  charlieState = charlieRecv.newState;
  console.log(`  ✅ 3-party MLS application message encrypted & decrypted (${(performance.now() - tMsg).toFixed(1)} ms)`);

  // 4. Replay attack strictly rejected by Bob's ratchet tree
  await assert.rejects(() => processMessage({ context, state: bobState, message: decodedMsg }));
  console.log('  ✅ MLS replay attack strictly rejected');

  // 5. Remove Charlie (leafIndex 2) -> epoch advances to 2 -> Charlie CANNOT decrypt post-removal message
  const removeCharlieProposal = {
    proposalType: defaultProposalTypes.remove,
    remove: { removed: 2 },
  };
  const commitRem = await createCommit({
    context,
    state: aliceState,
    extraProposals: [removeCharlieProposal],
  });
  aliceState = commitRem.newState;
  commitRem.consumed.forEach(zeroOutUint8Array);
  assert.equal(aliceState.groupContext.epoch, 2n);

  const remWire = encode(mlsMessageEncoder, commitRem.commit);
  const bobAfterRem = await processMessage({ context, state: bobState, message: decode(mlsMessageDecoder, remWire) });
  bobState = bobAfterRem.newState;
  assert.equal(bobState.groupContext.epoch, 2n);

  const postRemMsg = await createApplicationMessage({
    context,
    state: aliceState,
    message: enc.encode('Secret post-removal epoch 2 message for Bob only'),
  });
  aliceState = postRemMsg.newState;
  postRemMsg.consumed.forEach(zeroOutUint8Array);
  const postRemDecoded = decode(mlsMessageDecoder, encode(mlsMessageEncoder, postRemMsg.message));

  // Bob decrypts epoch 2 message cleanly
  const bobPost = await processMessage({ context, state: bobState, message: postRemDecoded });
  assert.equal(dec.decode(bobPost.message), 'Secret post-removal epoch 2 message for Bob only');
  bobState = bobPost.newState;

  // Charlie (stuck at epoch 1) MUST FAIL to decrypt epoch 2 message!
  await assert.rejects(() => processMessage({ context, state: charlieState, message: postRemDecoded }));
  console.log('  ✅ Removed member (Charlie) cryptographically excluded from epoch 2 messages');

  // 6. Post-compromise recovery (PCS): Alice commits empty self-update (fresh X-Wing leaf key) -> epoch 3
  const pcsCommit = await createCommit({ context, state: aliceState });
  aliceState = pcsCommit.newState;
  pcsCommit.consumed.forEach(zeroOutUint8Array);
  assert.equal(aliceState.groupContext.epoch, 3n);
  const bobPcs = await processMessage({
    context,
    state: bobState,
    message: decode(mlsMessageDecoder, encode(mlsMessageEncoder, pcsCommit.commit)),
  });
  bobState = bobPcs.newState;
  assert.equal(bobState.groupContext.epoch, 3n);

  const bobReply = await createApplicationMessage({
    context,
    state: bobState,
    message: enc.encode('Epoch 3 post-PCS reply confirmed!'),
  });
  bobState = bobReply.newState;
  bobReply.consumed.forEach(zeroOutUint8Array);
  const aliceGot = await processMessage({
    context,
    state: aliceState,
    message: decode(mlsMessageDecoder, encode(mlsMessageEncoder, bobReply.message)),
  });
  assert.equal(dec.decode(aliceGot.message), 'Epoch 3 post-PCS reply confirmed!');
  console.log(`  ✅ Post-compromise recovery (PCS) update advanced epoch to ${aliceState.groupContext.epoch} & Bob->Alice succeeded`);

  console.log(`\n🎉 ALL 6/6 ZYRO CONNECT v2.5 RFC 9420 MLS (${SUITE}) TESTS PASSED!\n`);
}

run().catch((err) => {
  console.error('\n❌ v2.5 MLS SUITE FAILED:', err);
  process.exit(1);
});
