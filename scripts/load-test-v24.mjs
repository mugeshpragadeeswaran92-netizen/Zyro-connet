/**
 * ZYRO Connect V2.4 — Real Progressive Load Test (100, 250, 500 Simultaneous Connections)
 * Measures actual HTTP /health + authenticated /api/drive/quota latency (p50/p95/p99),
 * throughput (req/s), error rates, and Socket.IO concurrent connection handling.
 * Reports measured values ONLY — never fabricates capacity claims.
 */
import { createRequire } from 'node:module';
import { performance } from 'node:perf_hooks';

const API = process.env.API_URL || 'http://localhost:4000';
const LEVELS = [100, 250, 500];

function percentile(sorted, p) {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.floor((p / 100) * sorted.length));
  return Number(sorted[idx].toFixed(1));
}

async function runHttpWave(concurrency, url, headers = {}) {
  const latencies = [];
  let ok = 0;
  let failed = 0;
  const startAll = performance.now();

  await Promise.all(
    Array.from({ length: concurrency }, async () => {
      const t0 = performance.now();
      try {
        const res = await fetch(url, { headers });
        await res.arrayBuffer();
        const dt = performance.now() - t0;
        latencies.push(dt);
        if (res.ok) ok++;
        else failed++;
      } catch {
        latencies.push(performance.now() - t0);
        failed++;
      }
    }),
  );

  const elapsedSec = (performance.now() - startAll) / 1000;
  latencies.sort((a, b) => a - b);
  return {
    concurrency,
    ok,
    failed,
    rps: Number((concurrency / elapsedSec).toFixed(1)),
    p50Ms: percentile(latencies, 50),
    p95Ms: percentile(latencies, 95),
    p99Ms: percentile(latencies, 99),
    maxMs: percentile(latencies, 100),
  };
}

async function runSocketWave(concurrency, token) {
  const require = createRequire(import.meta.url);
  let ioClient;
  try {
    ioClient = require('../apps/web/node_modules/socket.io-client').io;
  } catch {
    return { concurrency, skipped: 'socket.io-client not found' };
  }

  let connected = 0;
  let failed = 0;
  const sockets = [];
  const t0 = performance.now();

  await Promise.all(
    Array.from({ length: concurrency }, () =>
      new Promise((resolve) => {
        const s = ioClient(API, {
          auth: { token },
          extraHeaders: { Origin: 'http://localhost:3000' },
          transports: ['websocket'],
          reconnection: false,
          timeout: 8000,
        });
        sockets.push(s);
        const timer = setTimeout(() => {
          failed++;
          resolve();
        }, 8500);
        s.on('connect', () => {
          clearTimeout(timer);
          connected++;
          resolve();
        });
        s.on('connect_error', () => {
          clearTimeout(timer);
          failed++;
          resolve();
        });
      }),
    ),
  );

  const elapsedMs = Number((performance.now() - t0).toFixed(0));
  for (const s of sockets) s.disconnect();
  return { concurrency, connected, failed, connectWaveMs: elapsedMs };
}

async function run() {
  // Register 1 load-test user for authenticated quota + Socket.IO tests
  const phone = `95${String(Date.now()).slice(-8)}`;
  const r1 = await fetch(`${API}/api/auth/otp/request`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ countryCode: '+91', phone }),
  }).then((r) => r.json());
  const r2 = await fetch(`${API}/api/auth/otp/verify`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      countryCode: '+91',
      phone,
      otp: r1.devOtpCode,
      username: `load_${Date.now().toString().slice(-6)}`,
      displayName: 'Load Test User',
    }),
  }).then((r) => r.json());
  const auth = { Authorization: `Bearer ${r2.accessToken}` };

  console.log(`\n=== ZYRO Connect V2.4 Progressive Load Test (${API}) ===\n`);
  console.log('--- HTTP /health (concurrent bursts) ---');
  for (const n of LEVELS) {
    console.log(JSON.stringify(await runHttpWave(n, `${API}/health`)));
  }

  console.log('\n--- Authenticated PostgreSQL-backed GET /api/drive/quota ---');
  for (const n of LEVELS) {
    console.log(JSON.stringify(await runHttpWave(n, `${API}/api/drive/quota`, auth)));
  }

  console.log('\n--- Socket.IO WebSocket Concurrent Connections ---');
  for (const n of LEVELS) {
    console.log(JSON.stringify(await runSocketWave(n, r2.accessToken)));
  }
  console.log('\nLOAD_TEST_DONE');
}

run().catch((err) => {
  console.error('LOAD_TEST_ERROR:', err);
  process.exit(1);
});
