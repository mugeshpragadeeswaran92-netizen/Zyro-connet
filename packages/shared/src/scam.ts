export type ScamRiskLevel = 'SAFE' | 'INFORMATIONAL' | 'SUSPICIOUS' | 'HIGH_RISK';

export interface ScamFinding {
  code: string;
  label: string;
  detail: string;
  severity: Exclude<ScamRiskLevel, 'SAFE'>;
}

export interface ScamAnalysisResult {
  level: ScamRiskLevel;
  score: number;
  findings: ScamFinding[];
  analyzedOnDevice: true;
  externalTransmission: false;
  disclaimer: string;
}

const SUSPICIOUS_TLDS = ['.xyz', '.top', '.click', '.loan', '.gq', '.tk', '.ml', '.cf', '.vip', '.zip', '.mov', '.cfd', '.rest'];
const SHORTENERS = ['bit.ly', 'tinyurl.com', 't.co', 'rb.gy', 'is.gd', 'cutt.ly', 'shorturl.at', 't.ly', 'ow.ly'];
const IMPERSONATED_BRANDS = ['paytm', 'phonepe', 'gpay', 'googlepay', 'sbi', 'hdfc', 'icici', 'axis', 'uidai', 'aadhaar', 'irctc', 'npci', 'zyro'];

/**
 * Privacy-preserving on-device scam, homoglyph, crypto-theft, and phishing analyzer.
 * Executes purely locally on decrypted text — zero plaintext or URLs ever leave the device.
 */
export function analyzeMessageForScam(text: string): ScamAnalysisResult {
  const findings: ScamFinding[] = [];
  let score = 0;
  const lower = text.toLowerCase();

  // 1. OTP / PIN / CVV theft patterns
  if (
    /(share|send|tell|forward|give|enter|verify).{0,25}(otp|one[- ]time|pin|cvv|mpin|verification code)/i.test(text) ||
    /(otp|verification code).{0,20}(urgent|immediately|expire|block)/i.test(text)
  ) {
    findings.push({
      code: 'OTP_REQUEST',
      label: 'Potential OTP or PIN theft attempt',
      detail: 'Legitimate banks and services never ask you to share an OTP, PIN, or CVV over chat.',
      severity: 'HIGH_RISK',
    });
    score += 70;
  }

  // 2. Fake payment / UPI collect / QR refund scam patterns
  if (
    /(enter|type|confirm|scan).{0,25}(upi pin|pin|qr).{0,30}(receive|get|refund|cashback|credit|claim)/i.test(text) ||
    /(lottery|lucky draw|won|prize|jackpot).{0,30}(₹|rs\.?|inr|\$|fee|processing|claim)/i.test(text)
  ) {
    findings.push({
      code: 'PAYMENT_SCAM',
      label: 'Suspicious payment, QR refund, or prize claim',
      detail: 'You never need to enter your UPI PIN, scan a QR code, or pay a fee to receive money or a refund.',
      severity: 'HIGH_RISK',
    });
    score += 65;
  }

  // 3. Crypto seed-phrase / ZYRO recovery-key theft patterns
  if (
    /(seed phrase|recovery phrase|mnemonic|12[- ]word|24[- ]word|private key|recovery secret|backup key)/i.test(text) &&
    /(share|enter|verify|sync|restore|connect|claim|validate)/i.test(lower)
  ) {
    findings.push({
      code: 'SEED_PHRASE_THEFT',
      label: 'Recovery key / seed phrase theft attempt',
      detail: 'Never share a recovery secret, seed phrase, or private key with anyone — even claiming to be support.',
      severity: 'HIGH_RISK',
    });
    score += 75;
  }

  // 4. Remote-desktop screen-sharing scam (AnyDesk, TeamViewer, RustDesk, QuickSupport)
  if (/(anydesk|teamviewer|quicksupport|rustdesk|screen[- ]?share)/i.test(lower) && /(support|refund|bank|kyc|install|code|id)/i.test(lower)) {
    findings.push({
      code: 'REMOTE_ACCESS_SCAM',
      label: 'Remote-access app social engineering',
      detail: 'Scammers ask victims to install remote desktop apps (AnyDesk/TeamViewer) to steal banking credentials.',
      severity: 'HIGH_RISK',
    });
    score += 60;
  }

  // 5. Zero-width / Bidi override spoofing characters (e.g., RLO \u202e disguising .exe/.apk)
  if (/[\u202a-\u202e\u2066-\u2069\u200b-\u200d]/.test(text)) {
    findings.push({
      code: 'BIDI_OBFUSCATION',
      label: 'Hidden Unicode / direction-override characters',
      detail: 'Message contains invisible formatting characters commonly used to disguise fake domains or filenames.',
      severity: 'SUSPICIOUS',
    });
    score += 45;
  }

  // 6. Fraudulent job offer / prepaid task scam
  if (
    /(part[- ]time|work from home|earn daily|daily income).{0,40}(₹|rs\.?|inr|\$|\d{3,5})/i.test(text) &&
    /(telegram|whatsapp|like video|youtube|review|prepaid|task)/i.test(lower)
  ) {
    findings.push({
      code: 'JOB_FRAUD',
      label: 'Possible fraudulent job/task offer',
      detail: 'Unsolicited daily-income task offers that request deposits or external chat moves are a common scam.',
      severity: 'SUSPICIOUS',
    });
    score += 45;
  }

  // 7. Account suspension / KYC / legal urgency
  if (/(kyc|account|sim|card|pan|aadhaar|customs|parcel|police).{0,25}(suspend|block|deactivat|expir|arrest|update immediately)/i.test(text)) {
    findings.push({
      code: 'IMPERSONATION_URGENCY',
      label: 'Urgent account/KYC/impersonation threat pattern',
      detail: 'Scammers use urgent suspension or legal threats to pressure victims into acting before verifying.',
      severity: 'SUSPICIOUS',
    });
    score += 40;
  }

  // 8. On-device URL & IDN homoglyph / lookalike inspection
  const urlMatches = text.match(/https?:\/\/[^\s<>()]+/gi) ?? [];
  for (const rawUrl of urlMatches) {
    try {
      const parsed = new URL(rawUrl);
      const host = parsed.hostname.toLowerCase();

      if (host.includes('xn--') || (/[\u0400-\u04ff\u0370-\u03ff]/.test(rawUrl) && /[a-z]/i.test(rawUrl))) {
        findings.push({
          code: 'HOMOGLYPH_IDN',
          label: 'Punycode / Homoglyph lookalike link',
          detail: `Domain "${host}" uses internationalized/mixed-script characters often abused for lookalike phishing.`,
          severity: 'HIGH_RISK',
        });
        score += 60;
      }

      if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
        findings.push({
          code: 'IP_URL',
          label: 'Raw IP address link',
          detail: `Link uses a numeric IP address (${host}) instead of a verified domain.`,
          severity: 'SUSPICIOUS',
        });
        score += 35;
      }

      const matchedBrand = IMPERSONATED_BRANDS.find((b) => host.includes(b));
      if (matchedBrand && (host.includes('-') || SUSPICIOUS_TLDS.some((tld) => host.endsWith(tld)))) {
        findings.push({
          code: 'BRAND_LOOKALIKE',
          label: `Potential ${matchedBrand.toUpperCase()} lookalike domain`,
          detail: `Host "${host}" embeds "${matchedBrand}" on an unverified hyphenated or high-risk domain.`,
          severity: 'HIGH_RISK',
        });
        score += 55;
      }

      if (SUSPICIOUS_TLDS.some((tld) => host.endsWith(tld))) {
        findings.push({
          code: 'SUSPICIOUS_TLD',
          label: 'High-risk domain extension',
          detail: `The domain ${host} uses a top-level domain frequently seen in phishing links.`,
          severity: 'SUSPICIOUS',
        });
        score += 30;
      }
      if (SHORTENERS.some((s) => host === s || host.endsWith(`.${s}`))) {
        findings.push({
          code: 'SHORTENED_URL',
          label: 'Shortened link detected',
          detail: `The shortened link (${host}) hides its real destination. Verify before clicking.`,
          severity: 'INFORMATIONAL',
        });
        score += 15;
      }
      if (parsed.protocol === 'http:') {
        findings.push({
          code: 'INSECURE_HTTP',
          label: 'Unencrypted HTTP link',
          detail: `Link (${host}) does not use HTTPS encryption.`,
          severity: 'INFORMATIONAL',
        });
        score += 10;
      }
    } catch {
      // Ignore malformed URLs
    }
  }

  // 9. Executable / risky attachment mentions
  if (/\.(apk|exe|scr|bat|msi|vbs|js)\b/i.test(text)) {
    findings.push({
      code: 'RISKY_ATTACHMENT',
      label: 'Executable file reference detected',
      detail: 'Installing unknown APK or executable files sent via chat can compromise your device.',
      severity: 'SUSPICIOUS',
    });
    score += 35;
  }

  let level: ScamRiskLevel = 'SAFE';
  if (score >= 60) level = 'HIGH_RISK';
  else if (score >= 30) level = 'SUSPICIOUS';
  else if (score >= 10) level = 'INFORMATIONAL';

  return {
    level,
    score: Math.min(100, score),
    findings,
    analyzedOnDevice: true,
    externalTransmission: false,
    disclaimer:
      'On-device heuristic check only — message text never leaves your device. Verify independently or report false positives.',
  };
}
