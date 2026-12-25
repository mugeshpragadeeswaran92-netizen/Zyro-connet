# ZYRO Connect — End-to-End Encryption Implementation

## Current Implemented Protocol (`e2ee-ecdh-p256-aes256gcm-v1`)

1. **Identity Key Generation**: On login/signup in the browser (`apps/web/src/lib/e2ee.ts`), the Web Crypto API generates a P-256 ECDH keypair. The private JWK stays in browser storage and is never transmitted.
2. **Public Key Distribution**: Only the public JWK is uploaded to PostgreSQL (`Device.identityKeyPub`).
3. **Key Agreement**: For 1:1 conversations, both peers derive a shared 256-bit secret via `ECDH(myPriv, peerPub)`, then run `HKDF-SHA-256` with salt `zyro-connect:{conversationId}` and info `zyro-dm-aes256gcm-v1`.
4. **Message Encryption**: Every message generates a fresh 12-byte random IV via `crypto.getRandomValues` and encrypts plaintext with `AES-256-GCM`.
5. **Safety Numbers**: Sorted public JWKs are hashed with SHA-256 and formatted into a deterministic 60-digit safety number grouped in twelve 5-digit blocks.

## Honest Security Boundaries

- **Group Chats**: Currently use a deterministic conversation-scoped envelope (`zyro-group-envelope-v1`) — full MLS / Sender Keys with cryptographic rotation on member removal is planned before claiming audited group E2EE.
- **Group Voice/Video Calls**: Signaling is authenticated via JWT over WebSocket; 1:1 WebRTC uses standard DTLS-SRTP transport encryption. Dedicated SFU insertable-streams E2EE for large group calls is **not** claimed in v0.1.0.
- **Forward Secrecy**: Full Signal Double Ratchet (per-message ephemeral DH ratcheting) is planned for the next security phase.
- **View-Once Media**: Cannot prevent external camera recording or OS screenshots.
