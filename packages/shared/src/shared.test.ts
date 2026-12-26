import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  analyzeMessageForScam,
  formatSafetyNumberFromHash,
  detectLanguageHeuristic,
  getLocaleDir,
  t,
  CRYPTO_PROFILE_REGISTRY,
  validateEnvelopeNoDowngrade,
  negotiateHighestAlgorithm,
  buildGroupMessageAadV1,
  buildMediaCiphertextAad,
  buildMediaWrapAad,
  PQC_EXPECTED_LENGTHS,
  PQC_PROTOCOL_ID,
  PQC_ALGORITHM_ID,
  generateMlKem768KeyPair,
  encapsulateMlKem768,
  decapsulateMlKem768,
  generateMlDsa65KeyPair,
  signMlDsa65,
  verifyMlDsa65,
  generateXWingKeyPair,
  computeHybridFingerprintHex,
  encryptHybridEnvelope,
  decryptHybridEnvelope,
  encryptChunkedFile,
  decryptChunkedFile,
  signCanonicalMessageAuth,
  verifyCanonicalMessageAuth,
  wrapMediaDekWithXWing,
  unwrapMediaDekWithXWing,
  generateMlsKeyBundle,
  createMlsGroupState,
  addMlsMembersAndCommit,
  joinMlsGroupFromWelcome,
  encryptMlsApplicationText,
  processMlsWireMessage,
} from './index';

describe('@zyro/shared', () => {
  it('flags OTP theft attempts as HIGH_RISK', () => {
    const res = analyzeMessageForScam('Urgent: please send your OTP verification code immediately or account blocked');
    assert.equal(res.level, 'HIGH_RISK');
    assert.ok(res.findings.some((f) => f.code === 'OTP_REQUEST'));
  });

  it('flags UPI PIN refund scams as HIGH_RISK', () => {
    const res = analyzeMessageForScam('Enter your UPI PIN to receive ₹5000 cashback refund');
    assert.equal(res.level, 'HIGH_RISK');
    assert.ok(res.findings.some((f) => f.code === 'PAYMENT_SCAM'));
  });

  it('marks ordinary messages as SAFE', () => {
    const res = analyzeMessageForScam('Hey! Are we meeting at the library at 4pm for the project?');
    assert.equal(res.level, 'SAFE');
    assert.equal(res.findings.length, 0);
  });

  it('formats deterministic 60-digit safety numbers', () => {
    const hash = 'a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90';
    const result = formatSafetyNumberFromHash(hash);
    assert.equal(result.digits.length, 60);
    assert.equal(result.grouped.split(' ').length, 12);
    assert.equal(result.fingerprintHex.length, 16);
  });

  it('detects Tamil, Tanglish, Hindi, and Urdu RTL', () => {
    assert.equal(detectLanguageHeuristic('வணக்கம் நண்பா'), 'ta');
    assert.equal(detectLanguageHeuristic('vanakkam machan eppadi irukkinga'), 'ta-Latn');
    assert.equal(detectLanguageHeuristic('नमस्ते कैसे हैं'), 'hi');
    assert.equal(detectLanguageHeuristic('سلام علیکم'), 'ur');
    assert.equal(getLocaleDir('ur'), 'rtl');
    assert.equal(getLocaleDir('ta'), 'ltr');
    assert.equal(t('ta', 'nav.chats'), 'அரட்டைகள்');
  });

  it('enforces crypto-agility no-downgrade policy and honest v2.5 PQC audit registry', () => {
    assert.equal(validateEnvelopeNoDowngrade({ protocol: 'zyro-group-envelope-v1' }).allowed, false);
    assert.equal(validateEnvelopeNoDowngrade({ protocol: 'e2ee-ecdh-p256-aes256gcm-v1', envelopeVersion: 1 }).allowed, false);
    // Classical downgrade blocked when PQ_REQUIRED (minSecurityRank = 300)
    assert.equal(
      validateEnvelopeNoDowngrade({
        protocol: 'e2ee-ecdh-p256-aes256gcm-v1',
        algorithm: 'ECDH-P256+HKDF-SHA256+AES-256-GCM',
        envelopeVersion: 2,
        minSecurityRank: 300,
      }).allowed,
      false,
    );
    // Unknown/spoofed algorithm rejected
    assert.equal(
      validateEnvelopeNoDowngrade({
        protocol: 'fake-pq',
        algorithm: 'FAKE-KYBER-9999',
        envelopeVersion: 3,
      }).allowed,
      false,
    );
    // v2.5 Hybrid PQC is implemented=true but honestly marked audited=false
    const pqProfile = CRYPTO_PROFILE_REGISTRY['HYBRID-X25519-MLKEM768+HKDF-SHA384+AES-256-GCM'];
    assert.equal(pqProfile.implemented, true);
    assert.equal(pqProfile.audited, false);
    const chosen = negotiateHighestAlgorithm(
      ['HYBRID-X25519-MLKEM768+HKDF-SHA384+AES-256-GCM', 'ECDH-P256+HKDF-SHA256+AES-256-GCM'],
      ['HYBRID-X25519-MLKEM768+HKDF-SHA384+AES-256-GCM', 'ECDH-P256+HKDF-SHA256+AES-256-GCM'],
      300,
    );
    assert.equal(chosen?.id, 'HYBRID-X25519-MLKEM768+HKDF-SHA384+AES-256-GCM');
  });

  it('builds deterministic collision-free canonical V2.3 group and media AAD strings', () => {
    const aad = buildGroupMessageAadV1({
      conversationId: 'conv:1',
      senderDeviceId: 'dev:2',
      groupEpoch: 3,
      clientMessageId: 'msg:4',
      protocol: 'e2ee-sender-key-v1',
      envelopeVersion: 2,
    });
    assert.equal(
      aad,
      '["zyro-group-msg-aad-v1","conv:1","dev:2",3,"msg:4","e2ee-sender-key-v1",2]',
    );
    assert.throws(() =>
      buildGroupMessageAadV1({
        conversationId: '',
        senderDeviceId: 'd',
        groupEpoch: 1,
        clientMessageId: 'm',
        protocol: 'e2ee-sender-key-v1',
        envelopeVersion: 2,
      }),
    );
    assert.equal(buildMediaCiphertextAad('c1', 'd1'), 'zyro-media-v2.2:c1:d1');
    assert.equal(
      buildMediaCiphertextAad('c1', 'd1', { mimeType: 'image/png', sizeBytes: 42 }),
      '["zyro-media-v2.3","c1","d1","image/png",42]',
    );
    assert.equal(buildMediaWrapAad('c1', 'd1', 'd2'), 'zyro-media-wrap-aad:c1:d1:d2');
  });

  it('executes real FIPS 203 ML-KEM-768, FIPS 204 ML-DSA-65, and X-Wing hybrid PQC operations', () => {
    // ML-KEM-768 (FIPS 203)
    const kemKeys = generateMlKem768KeyPair();
    assert.equal(kemKeys.publicKey.byteLength, PQC_EXPECTED_LENGTHS.mlKem768PublicKey);
    const { cipherText, sharedSecret } = encapsulateMlKem768(kemKeys.publicKey);
    assert.equal(cipherText.byteLength, PQC_EXPECTED_LENGTHS.mlKem768Ciphertext);
    const recovered = decapsulateMlKem768(cipherText, kemKeys.secretKey);
    assert.deepEqual(recovered, sharedSecret);

    // Implicit rejection: corrupted ML-KEM ciphertext yields a different shared secret
    const badCt = new Uint8Array(cipherText);
    badCt[0] ^= 0xff;
    const badSecret = decapsulateMlKem768(badCt, kemKeys.secretKey);
    assert.notDeepEqual(badSecret, sharedSecret);

    // ML-DSA-65 (FIPS 204)
    const dsaKeys = generateMlDsa65KeyPair();
    assert.equal(dsaKeys.publicKey.byteLength, PQC_EXPECTED_LENGTHS.mlDsa65PublicKey);
    const msg = new TextEncoder().encode('ZYRO Connect v2.5 device key announcement');
    const sig = signMlDsa65(msg, dsaKeys.secretKey);
    assert.equal(sig.byteLength, PQC_EXPECTED_LENGTHS.mlDsa65Signature);
    assert.equal(verifyMlDsa65(sig, msg, dsaKeys.publicKey), true);
    assert.equal(verifyMlDsa65(sig, new TextEncoder().encode('tampered'), dsaKeys.publicKey), false);

    // X-Wing hybrid KEM + HKDF-SHA-384 + AES-256-GCM transcript-bound envelope
    const xwing = generateXWingKeyPair();
    const fp = computeHybridFingerprintHex({
      xwingPublicKey: xwing.publicKey,
      mlKem768PublicKey: kemKeys.publicKey,
      mlDsa65PublicKey: dsaKeys.publicKey,
    });
    assert.equal(fp.length, 96); // SHA-384 hex

    const ctx = {
      conversationId: 'conv-pq-1',
      senderDeviceId: 'dev-a',
      recipientDeviceId: 'dev-b',
      profileId: PQC_ALGORITHM_ID,
      envelopeVersion: 3,
      clientMessageId: 'msg-pq-1',
    };
    const env = encryptHybridEnvelope('Hello PQ World v2.5!', xwing.publicKey, ctx);
    assert.equal(env.protocol, PQC_PROTOCOL_ID);
    assert.equal(decryptHybridEnvelope(env, xwing.secretKey, ctx), 'Hello PQ World v2.5!');
    assert.throws(() =>
      decryptHybridEnvelope(env, xwing.secretKey, { ...ctx, conversationId: 'conv-wrong' }),
    );
  });

  it('encrypts & verifies chunked large files with zero nonce reuse, rejecting reorder/truncation/tamper', () => {
    const data = new Uint8Array(2500);
    for (let i = 0; i < data.length; i++) data[i] = i % 251;
    const ctx = {
      fileId: 'file-v25-1',
      conversationId: 'conv-1',
      senderDeviceId: 'dev-a',
      encryptionProfile: PQC_ALGORITHM_ID,
      contentVersion: 1,
    };
    const enc = encryptChunkedFile(data, ctx, 1024);
    assert.equal(enc.chunkCount, 3);
    const nonces = new Set(enc.chunks.map((c) => c.nonceB64));
    assert.equal(nonces.size, 3, 'Every chunk MUST have a unique nonce');

    const dec = decryptChunkedFile(enc.chunks, enc.rawDek, enc.baseNonceB64, enc.finalTagSha384, ctx);
    assert.deepEqual(dec, data);

    // Truncation rejected
    assert.throws(() =>
      decryptChunkedFile(enc.chunks.slice(0, 2), enc.rawDek, enc.baseNonceB64, enc.finalTagSha384, ctx),
    );
    // Reorder rejected
    assert.throws(() =>
      decryptChunkedFile([enc.chunks[1], enc.chunks[0], enc.chunks[2]], enc.rawDek, enc.baseNonceB64, enc.finalTagSha384, ctx),
    );
    // Cross-conversation swap rejected
    assert.throws(() =>
      decryptChunkedFile(enc.chunks, enc.rawDek, enc.baseNonceB64, enc.finalTagSha384, { ...ctx, conversationId: 'conv-2' }),
    );
  });

  it('verifies v2.6 canonical ML-DSA-65 sender auth, X-Wing DEK wrap, and spoofed protocol-alg rejection', () => {
    // Reject spoofed protocol/algorithm combination
    const spoof = validateEnvelopeNoDowngrade({
      protocol: PQC_PROTOCOL_ID,
      algorithm: 'ECDH-P256+HKDF-SHA256+AES-256-GCM',
      envelopeVersion: 3,
      minSecurityRank: 300,
    });
    assert.equal(spoof.allowed, false);

    // Canonical sender auth
    const dsa = generateMlDsa65KeyPair();
    const authCtx = {
      envelopeVersion: 3,
      protocol: PQC_PROTOCOL_ID,
      algorithm: PQC_ALGORITHM_ID,
      conversationId: 'conv-1',
      senderDeviceId: 'dev-alice',
      recipientContext: 'dev-bob',
      clientMessageId: 'cid-1',
      kemOrMlsContext: 'kem-ct-b64',
      ivB64: 'iv-b64',
      ciphertextB64: 'ct-b64',
      policyVersion: 2,
    };
    const sig = signCanonicalMessageAuth(authCtx, dsa.secretKey);
    assert.equal(verifyCanonicalMessageAuth(authCtx, sig, dsa.publicKey), true);
    assert.equal(verifyCanonicalMessageAuth({ ...authCtx, conversationId: 'conv-2' }, sig, dsa.publicKey), false);

    // X-Wing DEK wrap & unwrap
    const bobXwing = generateXWingKeyPair();
    const dek = new Uint8Array(32).fill(42);
    const wrapped = wrapMediaDekWithXWing({
      rawDek: dek,
      recipientXWingPublicKey: bobXwing.publicKey,
      fileId: 'file-1',
      conversationId: 'conv-1',
      senderDeviceId: 'dev-alice',
      recipientDeviceId: 'dev-bob',
    });
    const unwrapped = unwrapMediaDekWithXWing({
      envelope: wrapped,
      recipientXWingSecretKey: bobXwing.secretKey,
      fileId: 'file-1',
      conversationId: 'conv-1',
      senderDeviceId: 'dev-alice',
      recipientDeviceId: 'dev-bob',
    });
    assert.deepEqual(unwrapped, dek);
    assert.throws(() =>
      unwrapMediaDekWithXWing({
        envelope: wrapped,
        recipientXWingSecretKey: bobXwing.secretKey,
        fileId: 'file-OTHER',
        conversationId: 'conv-1',
        senderDeviceId: 'dev-alice',
        recipientDeviceId: 'dev-bob',
      }),
    );
  });

  it('roundtrips serialized RFC 9420 MLS X-Wing+ML-DSA-65 group state via @zyro/shared mls wrapper', async () => {
    const a = await generateMlsKeyBundle('alice-unit');
    const b = await generateMlsKeyBundle('bob-unit');
    const grp = await createMlsGroupState('mls-shared-test', a);
    const add = await addMlsMembersAndCommit(grp.stateJson, [b.publicPackageB64]);
    assert.equal(add.epoch, 1);
    const joined = await joinMlsGroupFromWelcome({
      welcomeB64: add.welcomeB64!,
      ratchetTreeJson: add.ratchetTreeJson,
      memberBundle: b,
    });
    const enc = await encryptMlsApplicationText(add.newStateJson, 'Hello MLS wrapper');
    const dec = await processMlsWireMessage(joined.stateJson, enc.wireB64);
    assert.equal(dec.kind, 'applicationMessage');
    assert.equal(dec.plaintext, 'Hello MLS wrapper');
  });

  it('detects V2.7 seed-phrase theft, remote-access scams, homoglyph/IDN links, and Bidi obfuscation purely on-device', () => {
    const seedScam = analyzeMessageForScam('Please enter your 12-word recovery phrase to restore wallet sync');
    assert.equal(seedScam.level, 'HIGH_RISK');
    assert.equal(seedScam.analyzedOnDevice, true);
    assert.equal(seedScam.externalTransmission, false);
    assert.ok(seedScam.findings.some((f) => f.code === 'SEED_PHRASE_THEFT'));

    const remoteScam = analyzeMessageForScam('Install AnyDesk support code now for your bank KYC refund');
    assert.equal(remoteScam.level, 'HIGH_RISK');
    assert.ok(remoteScam.findings.some((f) => f.code === 'REMOTE_ACCESS_SCAM'));

    const idnScam = analyzeMessageForScam('Claim here https://xn--80ak6aa92e.com/verify');
    assert.equal(idnScam.level, 'HIGH_RISK');
    assert.ok(idnScam.findings.some((f) => f.code === 'HOMOGLYPH_IDN'));

    const cyrillicScam = analyzeMessageForScam('Login https://\u0440aytm.com/login');
    assert.equal(cyrillicScam.level, 'HIGH_RISK');
    assert.ok(cyrillicScam.findings.some((f) => f.code === 'HOMOGLYPH_IDN'));

    const bidiScam = analyzeMessageForScam('Download https://example.com/report\u202e.exe');
    assert.ok(bidiScam.findings.some((f) => f.code === 'BIDI_OBFUSCATION'));
    assert.ok(bidiScam.findings.some((f) => f.code === 'RISKY_ATTACHMENT'));
  });
});
