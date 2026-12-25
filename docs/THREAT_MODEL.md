# ZYRO Connect — Security Threat Model

| Threat Actor | Vector | Mitigation in v0.1.0 | Residual Risk / Next Step |
|--------------|--------|----------------------|---------------------------|
| **Malicious or Compromised Server** | Reading private messages in PostgreSQL | Client-side ECDH P-256 + AES-256-GCM; server stores only ciphertext/IV and public keys | Metadata (who talks to whom, timestamps) remains visible to server; sealed-sender is future work |
| **Compromised Admin Account** | Using Admin Portal to read user chats | No Admin API route returns `ciphertext` or keys; RBAC guards + hash-chained `AuditLog` | Enforce mandatory hardware MFA for admin accounts in production |
| **Stolen Device / Session Hijack** | Accessing active JWT refresh tokens | Short-lived 15m JWT access tokens, rotating SHA-256-hashed refresh tokens, device revocation immediately disconnects WS | Add OS biometric app lock & encrypted SQLite/IndexedDB at rest |
| **Phone Number Enumeration** | Scraping registered numbers via search | Discovery uses `@username` & displayName only; phone numbers omitted from search results | Add global IP rate limits & proof-of-work on OTP requests |
| **Unauthorized Device Linking** | Attacking QR link tokens | Cryptographically random 24-byte base64url token expiring in 5 minutes; requires authenticated approval | Add cryptographic key-verification confirmation on both screens |
| **AI Data Leakage** | Accidental upload of private chats | Explicit per-request `explicitConsent` check enforced on both client UI and backend API | Add client-side PII redaction filter |
| **Phishing / OTP Theft** | Malicious links & UPI scams in chats | On-device `analyzeMessageForScam` heuristics run locally with zero message upload | Add optional privacy-preserving k-anonymity URL reputation check |
