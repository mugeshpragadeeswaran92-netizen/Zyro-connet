import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { analyzeMessageForScam, formatSafetyNumberFromHash, detectLanguageHeuristic, getLocaleDir, t } from './index';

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
    assert.equal(detectLanguageHeuristic('السلام علیکم'), 'ur');
    assert.equal(getLocaleDir('ur'), 'rtl');
    assert.equal(getLocaleDir('ta'), 'ltr');
    assert.equal(t('ta', 'nav.chats'), 'அரட்டைகள்');
  });
});
