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
  disclaimer: string;
}

const SUSPICIOUS_TLDS = ['.xyz', '.top', '.click', '.loan', '.gq', '.tk', '.ml', '.cf', '.vip', '.zip'];
const SHORTENERS = ['bit.ly', 'tinyurl.com', 't.co', 'rb.gy', 'is.gd', 'cutt.ly', 'shorturl.at'];

/**
 * Privacy-preserving local scam/phishing heuristic analyzer.
 * Designed to run directly on the user's device without uploading private message content.
 */
export function analyzeMessageForScam(text: string): ScamAnalysisResult {
  const findings: ScamFinding[] = [];
  let score = 0;
  const lower = text.toLowerCase();

  // 1. OTP / PIN theft patterns
  if (
    /(share|send|tell|forward|give).{0,25}(otp|one[- ]time|pin|cvv|mpin|verification code)/i.test(text) ||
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

  // 2. Fake payment / UPI collect scam patterns
  if (
    /(enter|type|confirm).{0,20}(upi pin|pin).{0,25}(receive|get|refund|cashback|credit)/i.test(text) ||
    /(lottery|lucky draw|won|prize).{0,30}(₹|rs\.?|inr|\$|fee|processing|claim)/i.test(text)
  ) {
    findings.push({
      code: 'PAYMENT_SCAM',
      label: 'Suspicious payment or prize claim',
      detail: 'You never need to enter your UPI PIN or pay a fee to receive money or a refund.',
      severity: 'HIGH_RISK',
    });
    score += 65;
  }

  // 3. Fraudulent job offer / task scam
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

  // 4. Account suspension / impersonation urgency
  if (
    /(kyc|account|sim|card|pan|aadhaar).{0,25}(suspend|block|deactivat|expir|update immediately)/i.test(text)
  ) {
    findings.push({
      code: 'IMPERSONATION_URGENCY',
      label: 'Urgent account/KYC threat pattern',
      detail: 'Scammers often impersonate banks or telecom operators using urgent KYC expiration threats.',
      severity: 'SUSPICIOUS',
    });
    score += 40;
  }

  // 5. URL inspection
  const urlMatches = text.match(/https?:\/\/[^\s<>()]+/gi) ?? [];
  for (const rawUrl of urlMatches) {
    try {
      const parsed = new URL(rawUrl);
      const host = parsed.hostname.toLowerCase();
      if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
        findings.push({
          code: 'IP_URL',
          label: 'Raw IP address link',
          detail: `Link uses a numeric IP address (${host}) instead of a verified domain.`,
          severity: 'SUSPICIOUS',
        });
        score += 35;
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

  // 6. Executable / risky attachment mentions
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
    disclaimer:
      'Automated local heuristic warning only. This does not prove malicious intent — verify independently or report false positives.',
  };
}
