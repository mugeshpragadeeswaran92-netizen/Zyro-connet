# ZYRO Connect V2.4 — Real Progressive Load Test Report

- **Environment:** Single-node Linux dev VM (`NestJS 11` production build + `PostgreSQL 16` + `Redis 7` Docker containers + Node 22).
- **Script:** `scripts/load-test-v24.mjs` (executed live during V2.4 verification).
- **Memory (NestJS API RSS):** `132,180 KB` (`~129 MB`) before → `274,088 KB` (`~268 MB`) after 500 concurrent HTTP + Socket.IO waves (`+139 MB` delta).

## 1. HTTP `/health` (concurrent bursts)
| Concurrency | OK | Failed | Req/s | p50 (ms) | p95 (ms) | p99 (ms) | Max (ms) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 100 | 100 | 0 | 481.4 | 156.4 | 167.1 | 167.5 | 167.5 |
| 250 | 250 | 0 | 655.8 | 187.7 | 314.5 | 322.0 | 323.7 |
| 500 | 500 | 0 | 804.3 | 315.3 | 509.1 | 524.5 | 526.2 |

## 2. Authenticated PostgreSQL-Backed `GET /api/drive/quota`
| Concurrency | OK | Failed | Req/s | p50 (ms) | p95 (ms) | p99 (ms) | Max (ms) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 100 | 100 | 0 | 408.7 | 228.4 | 236.6 | 239.7 | 239.7 |
| 250 | 250 | 0 | 404.7 | 527.4 | 592.8 | 594.5 | 594.9 |
| 500 | 500 | 0 | 402.6 | 1115.1 | 1208.2 | 1210.7 | 1211.2 |

## 3. Socket.IO WebSocket Concurrent Connections
| Concurrency | Connected | Failed | Connect Wave Time (ms) |
| ---: | ---: | ---: | ---: |
| 100 | 100 | 0 | 285 |
| 250 | 250 | 0 | 816 |
| 500 | 500 | 0 | 1798 |

## 4. Measured Bottlenecks & Honest Caveats
1. **DB-backed endpoint plateaus at `~403–409 req/s`:** Prisma connection pool + synchronous PostgreSQL `groupBy`/`aggregate` queries cause p95 latency to grow linearly (`237 ms → 593 ms → 1,208 ms` at 100→250→500 concurrency). Mitigate with short-TTL cached quota summaries or materialized counters before scaling past ~1,000+ concurrent DB bursts.
2. **RSS growth under 500 concurrent WebSockets:** `+139 MB` RSS on a single Node process (`~268 MB` total). Tiny free containers with `<= 256–512 MB` RAM will approach OOM under sustained 500+ concurrent sockets plus Prisma pools.
3. **Not tested here:** Multi-node horizontal fan-out, real WAN TLS/latency, sustained 24-hour soak testing, or Neon Free cold-start/compute-hour exhaustion (`100 CU-hours/month`). Do **not** treat this single-node loopback test as a 2,000 DAU production SLA.
