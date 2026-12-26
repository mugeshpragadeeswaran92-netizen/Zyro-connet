/// Privacy-preserving on-device scam, phishing, homoglyph, and recovery-secret theft analyzer.
/// Mirrors `packages/shared/src/scam.ts` so mobile messages are inspected purely locally without
/// ever transmitting decrypted plaintext to any server or external LLM.
class ScamFinding {
  final String code;
  final String label;
  final String detail;
  final String severity; // INFORMATIONAL | SUSPICIOUS | HIGH_RISK

  const ScamFinding({
    required this.code,
    required this.label,
    required this.detail,
    required this.severity,
  });
}

class ScamAnalysisResult {
  final String level; // SAFE | INFORMATIONAL | SUSPICIOUS | HIGH_RISK
  final int score;
  final List<ScamFinding> findings;
  final bool analyzedOnDevice;
  final bool externalTransmission;
  final String disclaimer;

  const ScamAnalysisResult({
    required this.level,
    required this.score,
    required this.findings,
    this.analyzedOnDevice = true,
    this.externalTransmission = false,
    required this.disclaimer,
  });
}

class ZyroOnDeviceScamShield {
  static const List<String> _suspiciousTlds = [
    '.xyz', '.top', '.click', '.loan', '.gq', '.tk', '.ml', '.cf', '.vip', '.zip', '.mov', '.cfd', '.rest',
  ];
  static const List<String> _shorteners = [
    'bit.ly', 'tinyurl.com', 't.co', 'rb.gy', 'is.gd', 'cutt.ly', 'shorturl.at', 't.ly', 'ow.ly',
  ];
  static const List<String> _impersonatedBrands = [
    'paytm', 'phonepe', 'gpay', 'googlepay', 'sbi', 'hdfc', 'icici', 'axis', 'uidai', 'aadhaar', 'irctc', 'npci', 'zyro',
  ];

  static final RegExp _otpRegex = RegExp(
    r'(share|send|tell|forward|give|enter|verify).{0,25}(otp|one[- ]time|pin|cvv|mpin|verification code)|(otp|verification code).{0,20}(urgent|immediately|expire|block)',
    caseSensitive: false,
  );
  static final RegExp _paymentRegex = RegExp(
    r'(enter|type|confirm|scan).{0,25}(upi pin|pin|qr).{0,30}(receive|get|refund|cashback|credit|claim)|(lottery|lucky draw|won|prize|jackpot).{0,30}(₹|rs\.?|inr|\$|fee|processing|claim)',
    caseSensitive: false,
  );
  static final RegExp _seedTheftRegex = RegExp(
    r'(seed phrase|recovery phrase|mnemonic|12[- ]word|24[- ]word|private key|recovery secret|backup key)',
    caseSensitive: false,
  );
  static final RegExp _seedActionRegex = RegExp(
    r'(share|enter|verify|sync|restore|connect|claim|validate)',
    caseSensitive: false,
  );
  static final RegExp _remoteAccessRegex = RegExp(
    r'(anydesk|teamviewer|quicksupport|rustdesk|screen[- ]?share)',
    caseSensitive: false,
  );
  static final RegExp _remoteContextRegex = RegExp(
    r'(support|refund|bank|kyc|install|code|id)',
    caseSensitive: false,
  );
  static final RegExp _bidiRegex = RegExp(r'[\u202a-\u202e\u2066-\u2069\u200b-\u200d]');
  static final RegExp _jobRegex = RegExp(
    r'(part[- ]time|work from home|earn daily|daily income).{0,40}(₹|rs\.?|inr|\$|\d{3,5})',
    caseSensitive: false,
  );
  static final RegExp _jobPlatformRegex = RegExp(
    r'(telegram|whatsapp|like video|youtube|review|prepaid|task)',
    caseSensitive: false,
  );
  static final RegExp _urgencyRegex = RegExp(
    r'(kyc|account|sim|card|pan|aadhaar|customs|parcel|police).{0,25}(suspend|block|deactivat|expir|arrest|update immediately)',
    caseSensitive: false,
  );
  static final RegExp _urlRegex = RegExp(r'https?:\/\/[^\s<>()]+', caseSensitive: false);
  static final RegExp _ipRegex = RegExp(r'^\d{1,3}(\.\d{1,3}){3}$');
  static final RegExp _cyrillicOrGreekRegex = RegExp(r'[\u0400-\u04ff\u0370-\u03ff]');
  static final RegExp _asciiLetterRegex = RegExp(r'[a-z]', caseSensitive: false);
  static final RegExp _execRegex = RegExp(r'\.(apk|exe|scr|bat|msi|vbs|js)\b', caseSensitive: false);

  static ScamAnalysisResult analyzeMessage(String text) {
    final findings = <ScamFinding>[];
    var score = 0;

    if (_otpRegex.hasMatch(text)) {
      findings.add(const ScamFinding(
        code: 'OTP_REQUEST',
        label: 'Potential OTP or PIN theft attempt',
        detail: 'Legitimate banks and services never ask you to share an OTP, PIN, or CVV over chat.',
        severity: 'HIGH_RISK',
      ));
      score += 70;
    }

    if (_paymentRegex.hasMatch(text)) {
      findings.add(const ScamFinding(
        code: 'PAYMENT_SCAM',
        label: 'Suspicious payment, QR refund, or prize claim',
        detail: 'You never need to enter your UPI PIN or scan a QR code to receive money or a refund.',
        severity: 'HIGH_RISK',
      ));
      score += 65;
    }

    if (_seedTheftRegex.hasMatch(text) && _seedActionRegex.hasMatch(text)) {
      findings.add(const ScamFinding(
        code: 'SEED_PHRASE_THEFT',
        label: 'Recovery key / seed phrase theft attempt',
        detail: 'Never share a recovery secret, seed phrase, or private key with anyone.',
        severity: 'HIGH_RISK',
      ));
      score += 75;
    }

    if (_remoteAccessRegex.hasMatch(text) && _remoteContextRegex.hasMatch(text)) {
      findings.add(const ScamFinding(
        code: 'REMOTE_ACCESS_SCAM',
        label: 'Remote-access app social engineering',
        detail: 'Scammers ask victims to install remote desktop apps (AnyDesk/TeamViewer) to steal banking access.',
        severity: 'HIGH_RISK',
      ));
      score += 60;
    }

    if (_bidiRegex.hasMatch(text)) {
      findings.add(const ScamFinding(
        code: 'BIDI_OBFUSCATION',
        label: 'Hidden Unicode / direction-override characters',
        detail: 'Message contains invisible formatting characters used to disguise fake domains or filenames.',
        severity: 'SUSPICIOUS',
      ));
      score += 45;
    }

    if (_jobRegex.hasMatch(text) && _jobPlatformRegex.hasMatch(text)) {
      findings.add(const ScamFinding(
        code: 'JOB_FRAUD',
        label: 'Possible fraudulent job/task offer',
        detail: 'Unsolicited daily-income task offers requesting deposits are a common scam.',
        severity: 'SUSPICIOUS',
      ));
      score += 45;
    }

    if (_urgencyRegex.hasMatch(text)) {
      findings.add(const ScamFinding(
        code: 'IMPERSONATION_URGENCY',
        label: 'Urgent account/KYC/impersonation threat pattern',
        detail: 'Urgent suspension or legal threats are commonly used to pressure victims.',
        severity: 'SUSPICIOUS',
      ));
      score += 40;
    }

    for (final match in _urlRegex.allMatches(text)) {
      final rawUrl = match.group(0) ?? '';
      final uri = Uri.tryParse(rawUrl);
      if (uri == null || uri.host.isEmpty) continue;
      final host = uri.host.toLowerCase();

      if (host.contains('xn--') || (_cyrillicOrGreekRegex.hasMatch(rawUrl) && _asciiLetterRegex.hasMatch(rawUrl))) {
        findings.add(ScamFinding(
          code: 'HOMOGLYPH_IDN',
          label: 'Punycode / Homoglyph lookalike link',
          detail: 'Domain "$host" uses internationalized/mixed-script characters often abused for phishing.',
          severity: 'HIGH_RISK',
        ));
        score += 60;
      }

      if (_ipRegex.hasMatch(host)) {
        findings.add(ScamFinding(
          code: 'IP_URL',
          label: 'Raw IP address link',
          detail: 'Link uses a numeric IP address ($host) instead of a verified domain.',
          severity: 'SUSPICIOUS',
        ));
        score += 35;
      }

      final brand = _impersonatedBrands.cast<String?>().firstWhere(
            (b) => b != null && host.contains(b),
            orElse: () => null,
          );
      if (brand != null && (host.contains('-') || _suspiciousTlds.any((t) => host.endsWith(t)))) {
        findings.add(ScamFinding(
          code: 'BRAND_LOOKALIKE',
          label: 'Potential ${brand.toUpperCase()} lookalike domain',
          detail: 'Host "$host" embeds "$brand" on an unverified hyphenated or high-risk domain.',
          severity: 'HIGH_RISK',
        ));
        score += 55;
      }

      if (_suspiciousTlds.any((tld) => host.endsWith(tld))) {
        findings.add(ScamFinding(
          code: 'SUSPICIOUS_TLD',
          label: 'High-risk domain extension',
          detail: 'The domain $host uses a high-risk phishing top-level domain.',
          severity: 'SUSPICIOUS',
        ));
        score += 30;
      }
      if (_shorteners.any((s) => host == s || host.endsWith('.$s'))) {
        findings.add(ScamFinding(
          code: 'SHORTENED_URL',
          label: 'Shortened link detected',
          detail: 'Shortened link ($host) hides its destination.',
          severity: 'INFORMATIONAL',
        ));
        score += 15;
      }
      if (uri.scheme == 'http') {
        findings.add(ScamFinding(
          code: 'INSECURE_HTTP',
          label: 'Unencrypted HTTP link',
          detail: 'Link ($host) does not use HTTPS.',
          severity: 'INFORMATIONAL',
        ));
        score += 10;
      }
    }

    if (_execRegex.hasMatch(text)) {
      findings.add(const ScamFinding(
        code: 'RISKY_ATTACHMENT',
        label: 'Executable file reference detected',
        detail: 'Installing unknown APK or executable files sent via chat can compromise your device.',
        severity: 'SUSPICIOUS',
      ));
      score += 35;
    }

    var level = 'SAFE';
    if (score >= 60) {
      level = 'HIGH_RISK';
    } else if (score >= 30) {
      level = 'SUSPICIOUS';
    } else if (score >= 10) {
      level = 'INFORMATIONAL';
    }

    return ScamAnalysisResult(
      level: level,
      score: score > 100 ? 100 : score,
      findings: findings,
      analyzedOnDevice: true,
      externalTransmission: false,
      disclaimer:
          'On-device heuristic check only — message text never leaves your device. Verify independently.',
    );
  }
}
