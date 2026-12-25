# ZYRO Connect — End-to-End Encryption Implementation (v0.2 Phase 1)

## Implemented Protocols

### 1. Direct 1:1 Messaging (`e2ee-ecdh-p256-aes256gcm-v1`)
1. **Identity Key Generation**: On login/signup in the browser (`apps/web/src/lib/e2ee.ts`), the Web Crypto API generates a P-256 ECDH keypair with `extractable: false` for the private key.
2. **Hardened Key Storage**: The private key handle is persisted ONLY as a non-extractable `CryptoKey` inside IndexedDB (`zyro_connect_keystore_v2`). Raw private keys are **never** stored in `localStorage` and cannot be exported via `crypto.subtle.exportKey()`. Any legacy v0.1.0 private JWK in `localStorage` is automatically migrated to non-extractable IndexedDB storage and deleted.
3. **Public Key Distribution**: Only the public JWK (without `d`) is uploaded to PostgreSQL (`Device.identityKeyPub`). Server rejects JWKs containing private parameter `d`.
4. **Key Agreement & Encryption**: Both peers derive a shared 256-bit key via `ECDH(myPriv, peerPub)` + `HKDF-SHA-256` (salt `zyro-connect:{conversationId}`, info `zyro-dm-aes256gcm-v1`). Every message uses a fresh random 12-byte IV with `AES-256-GCM`.
5. **Safety Numbers**: Sorted public JWKs are hashed with SHA-256 and formatted into a deterministic 60-digit safety number.

### 2. Group Messaging (`e2ee-sender-key-v1`)
- The legacy deterministic conversation-ID-derived fallback (`zyro-group-envelope-v1`) has been **COMPLETELY REMOVED** from both client and backend (backend explicitly rejects it with HTTP 400).
- Every group conversation tracks a server-side `groupEpoch` integer (starts at `1`).
- On group send (or after any epoch bump), the sender client generates a **fresh CSPRNG 256-bit AES-GCM sender key**, wraps it individually for every authorized active recipient device via `ECDH P-256 + HKDF-SHA-256 + AES-256-GCM`, and uploads only the wrapped envelopes to `GroupKeyEnvelope`.
- The server verifies every recipient user is a current group member and every recipient device is active (non-revoked), and **never** sees the plaintext group key.
- Adding a member, removing a member, or revoking a device increments `groupEpoch`, forcing key rotation so removed members/devices cannot obtain future epoch sender keys.

### 3. Backend Enforcement
- Every private conversation (`DIRECT`, `GROUP`, `COMMUNITY_ANNOUNCEMENT`) **strictly rejects** `plaintextContent` and `isEncrypted: false`.
- Only public broadcast `CHANNEL` feeds may contain unencrypted broadcast text.

## Honest Security Boundaries (Important Disclosure)

- **NOT Signal-Level / Formally Audited MLS**: This implementation uses standard Web Crypto primitives (`ECDH P-256`, `HKDF-SHA-256`, `AES-256-GCM`) with application-layer Sender Keys. It is **NOT** `libsignal` Double Ratchet and **NOT** RFC 9420 MLS (`openmls`). Do not claim Signal-level security or post-compromise forward secrecy until an audited protocol library is integrated.
- **Browser Keystore Boundary**: Non-extractable IndexedDB keys stop `localStorage` scraping and raw key export, but active same-origin XSS can still invoke Web Crypto operations as a confused deputy until paired with strict CSP and hardware-backed WebAuthn/passkey wrapping.
- **Encrypted Media (Phase 2 pending)**: Client-side encrypted media byte upload and authenticated access control are scheduled for Phase 2.
- **Mobile Key Management (Phase 4 pending)**: Flutter Keystore/Keychain integration and mobile E2EE parity are scheduled for Phase 4.
- **Group Voice/Video Calls**: Signaling is JWT-authenticated and participant-verified over WebSocket; 1:1 WebRTC uses DTLS-SRTP. SFU insertable-streams E2EE for large group calls is **not** claimed.
