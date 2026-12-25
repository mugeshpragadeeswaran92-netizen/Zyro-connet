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

  it('enforces crypto-agility no-downgrade policy and V3 PQC honest registry', () => {
    assert.equal(validateEnvelopeNoDowngrade({ protocol: 'zyro-group-envelope-v1' }).allowed, false);
    assert.equal(validateEnvelopeNoDowngrade({ protocol: 'e2ee-ecdh-p256-aes256gcm-v1', envelopeVersion: 1 }).allowed, false);
    assert.equal(
      validateEnvelopeNoDowngrade({
        protocol: 'zyro-hybrid-pq-v3-planned',
        algorithm: 'HYBRID-X25519-MLKEM768+HKDF-SHA384+AES-256-GCM',
      }).allowed,
      false,
    );
    assert.equal(CRYPTO_PROFILE_REGISTRY['HYBRID-X25519-MLKEM768+HKDF-SHA384+AES-256-GCM'].implemented, false);
    assert.equal(
      validateEnvelopeNoDowngrade({
        protocol: 'e2ee-ecdh-p256-aes256gcm-v1',
        algorithm: 'ECDH-P256+HKDF-SHA256+AES-256-GCM',
        envelopeVersion: 2,
      }).allowed,
      true,
    );
    const chosen = negotiateHighestAlgorithm(
      ['HYBRID-X25519-MLKEM768+HKDF-SHA384+AES-256-GCM', 'ECDH-P256+HKDF-SHA256+AES-256-GCM'],
      ['HYBRID-X25519-MLKEM768+HKDF-SHA384+AES-256-GCM', 'ECDH-P256+HKDF-SHA256+AES-256-GCM'],
    );
    assert.equal(chosen?.id, 'ECDH-P256+HKDF-SHA256+AES-256-GCM');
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
});
