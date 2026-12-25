# ZYRO Connect — System Architecture

## High-Level Topology

```
[Flutter Android/iOS]   [Next.js Web / PWA]   [Master Admin Portal]
          \                     |                     /
           +---------- HTTPS REST + Socket.IO -------+
                                |
                       [NestJS API Gateway]
                    /     |          |        \
          [PostgreSQL] [Redis] [Local/S3 Media] [Coturn STUN/TURN]
```

## Key Architectural Principles

1. **Zero-Plaintext Private Message Persistence**: Private 1:1 conversations transmit and persist only `ciphertext`, `iv`, `protocol`, and device metadata. Public broadcast channels are explicitly separated (`isEncrypted: false`).
2. **Idempotent Message Delivery**: Every message requires `(conversationId, senderId, clientMessageId)` uniqueness to prevent duplicates during Indian mobile network drops and automatic reconnection.
3. **Consent-Gated AI Isolation**: `POST /api/ecosystem/ai/assist` rejects any request lacking `explicitConsent: true` or when the user disables `aiEnabled`. Private chats are never automatically forwarded to any AI endpoint.
4. **Incremental Scalability**:
   - *Pilot (100 concurrent users)*: Single NestJS API + PostgreSQL 16 + Redis 7.
   - *Early production (10k users)*: Connection pooling (PgBouncer), Redis Socket.IO adapter for multi-replica WS, MinIO/S3 CDN for encrypted media.
   - *Growth*: Horizontal stateless API pods, read replicas, dedicated SFU cluster (LiveKit/mediasoup) for large group video calls.
   *(Note: Million-user capacity is an architectural target requiring dedicated infrastructure and load-test evidence — it is not claimed on a single local VM.)*
