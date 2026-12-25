# ZYRO Connect V2.1 — Cryptographic Protocol Evaluation & Blocker Disclosure

## Requirement
Replace static ECDH identity-key-based direct messaging with a vetted, audited messaging protocol providing **forward secrecy (FS)** and **post-compromise recovery (PCS)**, without writing a homemade Double Ratchet.

## Live Package Evaluation (2026-12-25)

| Candidate | Registry Version | Last Modified | License | Platform Fit | Audit / Blocker |
| --- | --- | --- | --- | --- | --- |
| `@signalapp/libsignal-client` | `0.110.0` | `2026-12-18` | `AGPL-3.0-only` | Node/Desktop native addon, Android JNI, iOS XCFramework (NOT pure browser WASM) | **Blocker for immediate drop-in**: (1) No official browser WebAssembly bundle for Next.js; (2) `AGPL-3.0-only` copyleft licensing requires legal review for ZYRO PRIVATE LIMITED; (3) Android/iOS native builds require Maven/CocoaPods access. |
| `@privacyresearch/libsignal-protocol-typescript` | `0.0.16` | `2025-06-18` | `GPL-3.0-only` | Browser/Node JS | **Not selected**: Third-party `0.0.x` port, not formally audited by Signal/third-party cryptographers, `GPL-3.0-only` copyleft. |
| `ts-mls` | `2.0.1` | — | Check upstream before use | TypeScript MLS | **Pending audit**: Requires independent cryptographic review & cross-platform Dart/Swift/Kotlin interop verification before production trust. |
| `openmls` | Not on npm | — | MIT (Rust) | Rust / custom WASM + FFI | **Recommended V2.2/V3 target**: Requires dedicated Rust WASM (Web) + UniFFI (Android/iOS) build pipeline and security audit. |
| `libsodium-wrappers` | `0.9.0` | — | ISC | Browser/Node | **Primitives only**: Does not implement X3DH, Double Ratchet, or MLS group key schedules. |

## Honest Current Status
- **Direct Messaging (`e2ee-ecdh-p256-aes256gcm-v1`)**: Uses static device ECDH P-256 identity keys + HKDF-SHA-256 + AES-256-GCM (fresh 12-byte IV per message). **Does NOT provide per-message forward secrecy (FS) or post-compromise security (PCS).**
- **Group Messaging (`e2ee-sender-key-v1`)**: Uses CSPRNG 256-bit AES-GCM sender keys per `(conversationId, epoch, senderDeviceId)` wrapped via ECDH P-256 + HKDF-SHA-256 + AES-256-GCM for every active authorized device, with strict epoch equality and atomic epoch rotation on membership changes / revocation. **NOT formally audited MLS (RFC 9420).**
- **V3 Post-Quantum (`ML-KEM-768`, `ML-DSA-65`, `HKDF-SHA-384`)**: Registered in `packages/shared/src/crypto-agility.ts` with `implemented: false`. **NOT active.**

## What V2.1 Remediates Today (Without Homemade Ratchet)
1. **Authenticated Device Key Binding**: `Device.identityKeyFingerprint` (SHA-256 of canonical public JWK), `identityKeyVersion`, `registrationProof` (optional ECDSA P-256 signature verification), and reserved `preKeyBundleJson` slot for future X3DH / PQXDH pre-keys.
2. **Key-Change History & Warnings**: `DeviceKeyHistory` table records every key change with old/new fingerprints; `GET /api/users/:userId/keys` returns `keyHistory` and latest fingerprint; backend creates `SECURITY` notification on key rotation; web UI displays an explicit **Identity Key Changed Warning Banner** before sending.
3. **Key Verification**: `POST /api/users/devices/:deviceId/verify-key` records user-verified safety-number timestamps.
4. **No-Downgrade Policy**: Strictly rejects deprecated protocols, `envelopeVersion < 2`, and unimplemented V3 PQC spoof headers.

## Recommended Path to Full FS/PCS + V3 PQC
Compile `openmls` (or license `libsignal`) into shared WebAssembly (Web) + UniFFI native libraries (Android/iOS) and swap it behind the versioned `CryptoProfileDescriptor` envelope (`envelopeVersion: 3`) with an independent third-party cryptographic audit prior to production launch.
