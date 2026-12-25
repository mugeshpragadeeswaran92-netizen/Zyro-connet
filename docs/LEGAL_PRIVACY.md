# ZYRO Connect — Configurable Legal & Privacy Policy Framework

> **Important**: These templates are structured for engineering readiness only. They do **not** constitute legal advice and must be reviewed by a qualified legal counsel before public launch.

## Policy Modules Required Before Launch
1. **Terms of Service**: Account eligibility, acceptable use, username rules, service availability disclaimers.
2. **Privacy Policy (India DPDP Act Aligned)**:
   - Data minimization: Discovery uses `@username` without exposing mobile numbers.
   - Purpose limitation: Private message content is encrypted client-side; ZYRO Connect servers do not possess private decryption keys.
   - Consent: Explicit per-request consent required for ZYRO AI processing.
   - Data Principal Rights: Export (`GET /api/auth/export`) and Account Deletion (`DELETE /api/auth/account`).
3. **Grievance Redressal Officer**: Configure name, email, and response SLA (e.g., 24h acknowledgment, 15-day resolution) per IT Rules.
4. **Community Guidelines & Public Channels**: Public broadcast channels are unencrypted and subject to moderation/reporting.
5. **Child Safety & Student Mode**: Age verification and institution workspace moderation policies.
6. **Lawful Request Handling**: Document transparent disclosure procedure noting inability to decrypt E2EE private message content.
7. **Business Verification Policy**: Criteria for `VERIFIED` business badge review via the Master Admin Portal.
