# ZYRO Connect V2.2 — Cryptographic Protocol Evaluation & Architecture Decision

## 1. Objective
Evaluate vetted messaging protocols providing **forward secrecy (FS)**, **post-compromise recovery (PCS)**, **per-message ratcheting**, **multi-device & group support**, and **V3 post-quantum readiness** — without inventing a homemade Double Ratchet.

## 2. Live Registry Evidence (Verified 2026-12-25)

| Candidate | Version | Last Modified | License | Dependencies / Runtime | Production Status & Blocker |
| --- | --- | --- | --- | --- | --- |
| **`@signalapp/libsignal-client`** | `0.110.0` | `2026-12-18` | `AGPL-3.0-only` | Rust native addon (Node/Android JNI/iOS XCFramework; **no official browser WASM**) | **Blocked for immediate drop-in**: (1) No browser WASM bundle for Next.js; (2) `AGPL-3.0-only` copyleft licensing requires ZYRO PRIVATE LIMITED legal clearance/commercial license. |
| **`ts-mls`** (`github.com/LukaJCB/ts-mls`) | `2.0.1` | `2026-12-24` | `MIT` | `@hpke/core` (`1.10.1`), optional `@hpke/ml-kem` (`0.3.1`), `@hpke/hybridkem-x-wing` (`0.7.1`), `@noble/curves`, `@noble/hashes`, `@noble/ciphers`, `@noble/post-quantum` | **Strongest MIT web candidate for V2.3/V3**: Aligns directly with RFC 9420 MLS + hybrid PQ (`X-Wing`/`ML-KEM-768`). **Blocker**: Not yet independently third-party audited and has no official Dart/Kotlin/Swift interop layer. |
| **`openmls`** | Rust crate (not on npm) | Active | `MIT` | Rust core → custom WASM (Web) + UniFFI (Android/iOS) | **Recommended long-term V3 target**: MIT-licensed, audited RFC 9420 MLS foundation, shares one exact wire engine across Web/Android/iOS. Requires a Rust WASM + UniFFI build pipeline and external audit. |
| **`@privacyresearch/libsignal-protocol-typescript`** | `0.0.16` | `2025-06-18` | `GPL-3.0-only` | Pure JS/TS | **Rejected**: Unaudited `0.0.x` third-party port with `GPL-3.0-only` license. |
| **`libsodium-wrappers`** | `0.9.0` | Active | `ISC` | WASM/JS primitives | **Primitives only**: Does not provide X3DH, Double Ratchet, or MLS key schedules. |

## 3. Honest Current V2.2 Cryptographic Status

- **Direct Messaging (`e2ee-ecdh-p256-aes256gcm-v1`)**: Uses device ECDH P-256 + HKDF-SHA-256 + AES-256-GCM (fresh random 12-byte IV per message). **Does NOT provide per-message forward secrecy (FS) or post-compromise recovery (PCS).**
- **Group Messaging (`e2ee-sender-key-v1`)**: Uses CSPRNG 256-bit AES-GCM sender keys per `(conversationId, epoch, senderDeviceId)` wrapped via ECDH P-256 + HKDF-SHA-256 + AES-256-GCM with PostgreSQL `SELECT ... FOR UPDATE` row-level epoch concurrency locking, strict `groupEpoch` equality, complete active device validation, and zero placeholder/admin bypasses. **Does NOT claim RFC 9420 MLS formal audit or PCS.**
- **Media Encryption (`zyro-media-e2ee-v2` with V2.2/V2.3 AAD binding)**: Uses independent CSPRNG 256-bit AES-GCM media keys per file with **AES-GCM Additional Authenticated Data (`additionalData`) binding ciphertext to `(conversationId, senderDeviceId)` (or optional V2.3 metadata array `(conversationId, senderDeviceId, mimeType, sizeBytes)`) and wrapped media keys to `(conversationId, senderDeviceId, recipientDeviceId)`**. **Because wrapping uses static device ECDH P-256 keys, media wrapping does NOT provide forward secrecy.**
- **Mobile Crypto (`apps/mobile`)**: Native platform-standard OS engines (`AndroidKeyStore`-wrapped EC P-256 in `MainActivity.kt` with `KeyInfo` hardware/security-level detection; Apple `CryptoKit` + Keychain `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` in `AppDelegate.swift` with `SecureEnclave.isAvailable` reporting) wired via MethodChannel (`com.zyro.connect/native_crypto`). Note: software-stored Keychain/wrapped PKCS#8 identity keys are NOT hardware-non-exportable EC keys; API 31+ `PURPOSE_AGREE_KEY` / Secure Enclave EC binding requires a dedicated future migration.
- **V3 Post-Quantum (`ML-KEM-768`, `ML-DSA-65`, `HKDF-SHA-384`)**: Registered in `packages/shared/src/crypto-agility.ts` with `implemented: false`. **V2.3 is NOT post-quantum secure.**

## 4. Strict Identity & Group Authentication (V2.2 + V2.3)
- Removed all `"pending"` and `"adminPortal"` identity validation bypasses from messaging, group key distribution, media key distribution, and key rotation.
- Placeholder/admin portal devices are explicitly blocked from participating in encrypted conversations or distributing/receiving keys.
- Added ECDSA P-256 `registrationProof` verification (`verifyEcdsaP256Proof`) supporting both DER (Android JCA) and IEEE-P1363 (Web Crypto / Apple CryptoKit) signatures for authenticated device key registration and key rotation.
- Enforced PostgreSQL row-level locking (`SELECT id FROM "Conversation" WHERE id = $1 FOR UPDATE`) across all group membership & epoch transitions and group `sendMessage`.
- **V2.3 Canonical Group Message AAD (`zyro-group-msg-aad-v1`)**: Compact zero-whitespace JSON array shared byte-for-byte across Web (`@zyro/shared`), Android, and iOS:
  `["zyro-group-msg-aad-v1", conversationId, senderDeviceId, groupEpoch, clientMessageId, protocol, envelopeVersion]`
  Legacy no-AAD V2.0 envelopes are **rejected by default** unless a caller explicitly sets `allowLegacyV20NoAad: true` (no silent downgrade).
- **V2.3 Native Storage & Crypto Hardening**:
  - Dart `ZyroSecureKeyStore` fails closed in production (`SecureStorageException`); memory fallback requires explicit `allowInMemoryFallbackForTests: true`.
  - Android checks `SharedPreferences.commit()` + read-back, validates imported EC P-256 points lie on the NIST P-256 curve (`y² ≡ x³ - 3x + b mod p`), bounds random byte length (`1..1024`), zeros temporary key buffers, and refuses silent identity regeneration on corrupt/missing private keys.
  - iOS checks `SecRandomCopyBytes` and Keychain `SecItemAdd`/`SecItemCopyMatching`/`SecItemDelete` `OSStatus` results, uses `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, detects lost private keys via `UserDefaults` marker (no silent regeneration), and validates 32-byte P-256 coordinates.

