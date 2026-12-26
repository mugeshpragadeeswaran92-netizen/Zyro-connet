'use client';

import React, { useEffect, useState, useCallback } from 'react';
import { Shield, ShieldAlert, Users, Flag, Activity, Building2, FileText, Lock, LogOut, RefreshCw, KeyRound } from 'lucide-react';

const API_BASE = process.env.NEXT_PUBLIC_API_URL || 'http://localhost:4000';

export default function AdminPortalPage() {
  const [token, setToken] = useState<string | null>(null);
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [totpCode, setTotpCode] = useState('');
  const [backupCode, setBackupCode] = useState('');
  const [mfaChallengeToken, setMfaChallengeToken] = useState<string | null>(null);
  const [mfaSetupToken, setMfaSetupToken] = useState<string | null>(null);
  const [mfaSetupData, setMfaSetupData] = useState<{ secret: string; otpauthUri: string } | null>(null);
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [tab, setTab] = useState<'overview' | 'security' | 'users' | 'reports' | 'businesses' | 'flags' | 'audit'>('overview');

  const [metrics, setMetrics] = useState<any>(null);
  const [secDash, setSecDash] = useState<any>(null);
  const [users, setUsers] = useState<any[]>([]);
  const [reports, setReports] = useState<any[]>([]);
  const [businesses, setBusinesses] = useState<any[]>([]);
  const [flags, setFlags] = useState<any[]>([]);
  const [auditLogs, setAuditLogs] = useState<any[]>([]);

  const adminFetch = useCallback(
    async (path: string, init: RequestInit = {}) => {
      const res = await fetch(`${API_BASE}/api${path}`, {
        ...init,
        headers: {
          'Content-Type': 'application/json',
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
          ...(init.headers as any),
        },
      });
      if (res.status === 401) {
        sessionStorage.removeItem('zyro_admin_token');
        setToken(null);
      }
      if (!res.ok) {
        const body = await res.json().catch(() => ({}));
        throw new Error(body.message || `HTTP ${res.status}`);
      }
      return res.json();
    },
    [token],
  );

  const loadAll = useCallback(async () => {
    if (!token) return;
    try {
      const [m, sec, u, r, b, f, a] = await Promise.all([
        adminFetch('/admin/metrics'),
        adminFetch('/pqc/admin/security-dashboard').catch(() => null),
        adminFetch('/admin/users'),
        adminFetch('/admin/reports'),
        adminFetch('/admin/businesses'),
        adminFetch('/admin/feature-flags'),
        adminFetch('/admin/audit-logs'),
      ]);
      setMetrics(m);
      setSecDash(sec);
      setUsers(u);
      setReports(r);
      setBusinesses(b);
      setFlags(f);
      setAuditLogs(a);
    } catch (err: any) {
      setError(err.message);
    }
  }, [token, adminFetch]);

  useEffect(() => {
    const saved = sessionStorage.getItem('zyro_admin_token');
    if (saved) setToken(saved);
  }, []);

  useEffect(() => {
    if (token) loadAll();
  }, [token, loadAll]);

  async function handleLogin(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      const res = await fetch(`${API_BASE}/api/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email, password, deviceName: 'ZYRO Master Admin Portal' }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.message || 'Invalid administrator credentials.');

      if (data.mfaSetupRequired) {
        setMfaSetupToken(data.mfaSetupToken);
        const setupRes = await fetch(`${API_BASE}/api/auth/mfa/setup`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ mfaSetupToken: data.mfaSetupToken }),
        });
        const setupJson = await setupRes.json();
        if (!setupRes.ok) throw new Error(setupJson.message || 'Failed to initiate MFA setup.');
        setMfaSetupData(setupJson);
        return;
      }

      if (data.mfaRequired) {
        setMfaChallengeToken(data.mfaChallengeToken);
        return;
      }

      if (data.user?.role === 'USER') throw new Error('Standard user accounts cannot access the Admin Portal.');
      sessionStorage.setItem('zyro_admin_token', data.accessToken);
      setToken(data.accessToken);
    } catch (err: any) {
      setError(err.message);
    }
  }

  async function handleEnableMfa(e: React.FormEvent) {
    e.preventDefault();
    if (!mfaSetupToken) return;
    setError(null);
    try {
      const res = await fetch(`${API_BASE}/api/auth/mfa/enable`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mfaSetupToken, totpCode, deviceName: 'ZYRO Master Admin Portal' }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.message || 'Invalid authenticator code.');
      setRecoveryCodes(data.backupCodes || []);
      sessionStorage.setItem('zyro_admin_token', data.accessToken);
      setToken(data.accessToken);
      setMfaSetupToken(null);
      setMfaSetupData(null);
      setTotpCode('');
    } catch (err: any) {
      setError(err.message);
    }
  }

  async function handleVerifyMfa(e: React.FormEvent) {
    e.preventDefault();
    if (!mfaChallengeToken) return;
    setError(null);
    try {
      const res = await fetch(`${API_BASE}/api/auth/mfa/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          mfaChallengeToken,
          totpCode: totpCode.trim() || undefined,
          backupCode: backupCode.trim() || undefined,
          deviceName: 'ZYRO Master Admin Portal',
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.message || 'MFA verification failed.');
      sessionStorage.setItem('zyro_admin_token', data.accessToken);
      setToken(data.accessToken);
      setMfaChallengeToken(null);
      setTotpCode('');
      setBackupCode('');
    } catch (err: any) {
      setError(err.message);
    }
  }

  if (!token) {
    return (
      <div className="min-h-screen flex items-center justify-center p-4 bg-[#040B1A]">
        <div className="w-full max-w-md p-8 rounded-3xl bg-[#081226] border border-[#183058] space-y-5 shadow-2xl">
          <div className="flex items-center gap-3">
            <img src="/zyro-logo.webp" alt="ZYRO" className="w-12 h-12 rounded-xl" />
            <div>
              <h1 className="font-bold text-lg text-white">ZYRO Master Admin</h1>
              <p className="text-xs text-[#00D4FF]">MFA-Protected Operations Portal</p>
            </div>
          </div>
          <div className="p-3 rounded-xl bg-[#00A3FF]/10 border border-[#00A3FF]/30 text-[11px] text-[#BFE8FF] flex items-start gap-2">
            <Lock className="w-4 h-4 shrink-0 mt-0.5 text-[#00D4FF]" />
            <span>Zero-knowledge boundary: Administrators have NO access to private message plaintext, decryption keys, or private media.</span>
          </div>
          {error && <div className="p-3 rounded-xl bg-red-500/15 border border-red-500/40 text-xs text-red-200">{error}</div>}

          {mfaSetupData ? (
            <form onSubmit={handleEnableMfa} className="space-y-4">
              <div className="p-3 rounded-xl bg-[#0F1F3D] border border-[#183058] text-xs space-y-2">
                <div className="font-semibold text-[#00D4FF] flex items-center gap-1.5">
                  <KeyRound className="w-4 h-4" /> Mandatory Admin MFA Setup
                </div>
                <p className="text-[#9FB4D9]">Add this secret to your authenticator app (TOTP SHA-1, 6 digits, 30s):</p>
                <code className="block p-2 rounded-lg bg-[#040B1A] font-mono text-[#00D4FF] break-all select-all">
                  {mfaSetupData.secret}
                </code>
                <p className="text-[10px] text-[#6F88B0] break-all">{mfaSetupData.otpauthUri}</p>
              </div>
              <input
                required
                type="text"
                inputMode="numeric"
                maxLength={6}
                value={totpCode}
                onChange={(e) => setTotpCode(e.target.value)}
                placeholder="Enter 6-digit TOTP code"
                className="w-full bg-[#0F1F3D] border border-[#183058] rounded-xl px-4 py-2.5 text-sm font-mono tracking-widest text-white focus:outline-none focus:border-[#00A3FF]"
              />
              <button type="submit" className="w-full py-3 rounded-xl bg-gradient-to-r from-[#0077CC] to-[#00A3FF] font-semibold text-sm text-white">
                Verify & Enable MFA
              </button>
            </form>
          ) : mfaChallengeToken ? (
            <form onSubmit={handleVerifyMfa} className="space-y-3">
              <p className="text-xs text-[#9FB4D9]">Enter your 6-digit authenticator code (or a one-time backup code).</p>
              <input
                type="text"
                inputMode="numeric"
                maxLength={6}
                value={totpCode}
                onChange={(e) => setTotpCode(e.target.value)}
                placeholder="6-digit TOTP code"
                className="w-full bg-[#0F1F3D] border border-[#183058] rounded-xl px-4 py-2.5 text-sm font-mono tracking-widest text-white focus:outline-none focus:border-[#00A3FF]"
              />
              <input
                type="text"
                value={backupCode}
                onChange={(e) => setBackupCode(e.target.value)}
                placeholder="Or recovery code (XXXXX-XXXXX)"
                className="w-full bg-[#0F1F3D] border border-[#183058] rounded-xl px-4 py-2.5 text-xs font-mono text-white focus:outline-none focus:border-[#00A3FF]"
              />
              <button type="submit" className="w-full py-3 rounded-xl bg-gradient-to-r from-[#0077CC] to-[#00A3FF] font-semibold text-sm text-white">
                Verify MFA & Sign In
              </button>
              <button type="button" onClick={() => setMfaChallengeToken(null)} className="w-full py-1.5 text-xs text-[#8EA7CF]">
                ← Back to sign in
              </button>
            </form>
          ) : (
            <form onSubmit={handleLogin} className="space-y-4">
              <div className="space-y-3">
                <input required type="email" value={email} onChange={(e) => setEmail(e.target.value)} placeholder="Administrator email" className="w-full bg-[#0F1F3D] border border-[#183058] rounded-xl px-4 py-2.5 text-sm text-white focus:outline-none focus:border-[#00A3FF]" />
                <input required type="password" value={password} onChange={(e) => setPassword(e.target.value)} placeholder="Password" className="w-full bg-[#0F1F3D] border border-[#183058] rounded-xl px-4 py-2.5 text-sm text-white focus:outline-none focus:border-[#00A3FF]" />
              </div>
              <button type="submit" className="w-full py-3 rounded-xl bg-gradient-to-r from-[#0077CC] to-[#00A3FF] font-semibold text-sm text-white">
                Continue to MFA Verification
              </button>
            </form>
          )}
        </div>
      </div>
    );
  }

  const tabs = [
    { id: 'overview', label: 'Metrics', icon: Activity },
    { id: 'security', label: 'Security Monitor', icon: ShieldAlert },
    { id: 'users', label: 'Accounts', icon: Users },
    { id: 'reports', label: 'Reports', icon: Flag },
    { id: 'businesses', label: 'Businesses', icon: Building2 },
    { id: 'flags', label: 'Feature Flags', icon: Shield },
    { id: 'audit', label: 'Audit Logs', icon: FileText },
  ] as const;

  return (
    <div className="min-h-screen bg-[#040B1A] text-[#F0F6FF] flex flex-col">
      <header className="px-6 py-4 border-b border-[#183058] bg-[#081226] flex items-center justify-between">
        <div className="flex items-center gap-3">
          <img src="/zyro-logo.webp" alt="ZYRO" className="w-9 h-9 rounded-xl" />
          <div>
            <h1 className="font-bold text-sm">ZYRO Connect — Master Administration</h1>
            <p className="text-[11px] text-[#00D4FF]">MFA Verified • Live PostgreSQL & Redis Metrics • Zero E2EE Plaintext Access</p>
          </div>
        </div>
        <div className="flex items-center gap-2">
          <button onClick={loadAll} className="px-3 py-1.5 rounded-lg bg-[#0F1F3D] border border-[#183058] text-xs flex items-center gap-1.5">
            <RefreshCw className="w-3.5 h-3.5" /> Refresh
          </button>
          <button
            onClick={() => {
              sessionStorage.removeItem('zyro_admin_token');
              setToken(null);
              setRecoveryCodes(null);
            }}
            className="px-3 py-1.5 rounded-lg bg-[#0F1F3D] border border-[#183058] text-xs flex items-center gap-1.5"
          >
            <LogOut className="w-3.5 h-3.5" /> Sign Out
          </button>
        </div>
      </header>

      {recoveryCodes && recoveryCodes.length > 0 && (
        <div className="mx-6 mt-4 p-4 rounded-2xl bg-amber-500/15 border border-amber-500/40 text-xs text-amber-100 space-y-2">
          <div className="font-bold">Save your one-time MFA recovery codes now (shown once):</div>
          <div className="grid grid-cols-2 md:grid-cols-4 gap-2 font-mono">
            {recoveryCodes.map((c) => (
              <div key={c} className="p-2 rounded bg-[#040B1A] text-center">{c}</div>
            ))}
          </div>
          <button onClick={() => setRecoveryCodes(null)} className="px-3 py-1 rounded bg-amber-500/30 font-semibold">
            I have saved these codes
          </button>
        </div>
      )}

      <div className="px-6 pt-4 flex flex-wrap gap-2">
        {tabs.map((item) => {
          const Icon = item.icon;
          return (
            <button
              key={item.id}
              onClick={() => setTab(item.id)}
              className={`px-3.5 py-2 rounded-xl text-xs font-semibold flex items-center gap-1.5 ${
                tab === item.id ? 'bg-[#00A3FF] text-[#040B1A]' : 'bg-[#081226] border border-[#183058] text-[#8EA7CF]'
              }`}
            >
              <Icon className="w-3.5 h-3.5" /> {item.label}
            </button>
          );
        })}
      </div>

      <main className="p-6 max-w-6xl w-full mx-auto space-y-5">
        {tab === 'overview' && metrics && (
          <>
            <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
              {[
                ['Registered Accounts', metrics.totalUsers],
                ['Daily Active Users', metrics.dailyActiveUsers],
                ['Monthly Active Users', metrics.monthlyActiveUsers],
                ['Online Now', metrics.onlineUsers],
                ['Encrypted Messages', metrics.aggregateMessageVolume],
                ['Active Conversations', metrics.totalConversations],
                ['Total Calls', metrics.totalCalls],
                ['Open Reports', metrics.openReports],
                ['Pending Businesses', metrics.pendingBusinessVerifications],
                ['Public Channels', metrics.totalChannels],
                ['Communities', metrics.totalCommunities],
                ['Storage Used (KB)', Math.round((metrics.storageBytesUsed || 0) / 1024)],
              ].map(([label, value]) => (
                <div key={String(label)} className="p-4 rounded-2xl bg-[#081226] border border-[#183058]">
                  <div className="text-[11px] text-[#8EA7CF]">{label}</div>
                  <div className="text-2xl font-bold text-white mt-1">{value}</div>
                </div>
              ))}
            </div>
            <div className="p-4 rounded-2xl bg-[#081226] border border-[#183058] text-xs flex flex-wrap justify-between gap-2">
              <span>Database: <strong className="text-emerald-400">{metrics.infrastructure.database}</strong></span>
              <span>Redis: <strong className="text-emerald-400">{metrics.infrastructure.redis}</strong></span>
              <span className="text-[#8EA7CF]">{metrics.infrastructure.e2eePrivacyNotice}</span>
            </div>
          </>
        )}

        {tab === 'security' && (
          <div className="space-y-4">
            <div className="p-4 rounded-2xl bg-emerald-500/10 border border-emerald-500/30 text-xs text-emerald-200 flex items-center gap-2">
              <Lock className="w-4 h-4 shrink-0" />
              <span>{secDash?.privacyGuarantee || 'Administrators NEVER have access to private message plaintext, private encryption keys, recovery secrets, or file contents.'}</span>
            </div>
            {secDash ? (
              <>
                <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                  {[
                    ['Active Devices', secDash.activeDevices],
                    ['PQC Devices', secDash.pqcRegisteredDevices],
                    ['Revoked Devices', secDash.revokedDevices],
                    ['Failed Auth Attempts', secDash.failedAuthAttempts],
                    ['Downgrade Rejections (50)', secDash.eventCountsLast50?.downgradeRejections ?? 0],
                    ['Key Changes (50)', secDash.eventCountsLast50?.keyChanges ?? 0],
                    ['Integrity Failures (50)', secDash.eventCountsLast50?.storageIntegrityFailures ?? 0],
                    ['Corrupted Backups', secDash.corruptedBackups],
                  ].map(([lbl, val]) => (
                    <div key={String(lbl)} className="p-4 rounded-2xl bg-[#081226] border border-[#183058]">
                      <div className="text-[11px] text-[#8EA7CF]">{lbl}</div>
                      <div className="text-2xl font-bold text-white mt-1">{val}</div>
                    </div>
                  ))}
                </div>
                <div className="p-4 rounded-2xl bg-[#081226] border border-[#183058] text-xs space-y-1">
                  <div className="font-semibold text-[#00D4FF]">Key Transparency &amp; Checkpoint Status</div>
                  <div className="font-mono text-[11px] text-[#8EA7CF] break-all">
                    KT Head: #{secDash.keyTransparencyHead?.sequenceNo ?? 0} • {secDash.keyTransparencyHead?.entryHash || 'none'}
                  </div>
                  <div className="font-mono text-[11px] text-[#8EA7CF]">
                    Signed Checkpoint Seq: #{secDash.latestCheckpoint?.sequenceNo ?? 0} (Tree Size: {secDash.latestCheckpoint?.treeSize ?? 0})
                  </div>
                </div>
                <div className="space-y-2">
                  <div className="text-xs font-semibold text-[#8EA7CF]">Recent Security Events</div>
                  {(secDash.recentEvents || []).map((ev: any) => (
                    <div key={ev.id} className="p-3 rounded-xl bg-[#081226] border border-[#183058] text-xs flex justify-between gap-2">
                      <div>
                        <span className={`font-semibold ${ev.severity === 'CRITICAL' ? 'text-red-300' : ev.severity === 'HIGH' ? 'text-amber-300' : 'text-[#00D4FF]'}`}>
                          [{ev.severity}] {ev.eventType}
                        </span>
                        <div className="text-[10px] font-mono text-[#6F88B0] mt-0.5">{JSON.stringify(ev.metadata)}</div>
                      </div>
                      <div className="text-[10px] text-[#8EA7CF] shrink-0">{new Date(ev.createdAt).toLocaleString()}</div>
                    </div>
                  ))}
                </div>
              </>
            ) : (
              <div className="p-6 rounded-2xl bg-[#081226] border border-[#183058] text-xs text-[#8EA7CF]">
                Security dashboard requires SUPER_ADMIN or SECURITY_ADMIN role.
              </div>
            )}
          </div>
        )}

        {tab === 'users' && (
          <div className="rounded-2xl bg-[#081226] border border-[#183058] overflow-x-auto">
            <table className="w-full text-xs text-left">
              <thead className="bg-[#0F1F3D] text-[#8EA7CF]">
                <tr>
                  <th className="p-3">Username</th>
                  <th className="p-3">Display Name</th>
                  <th className="p-3">Role</th>
                  <th className="p-3">Mode</th>
                  <th className="p-3">Devices</th>
                  <th className="p-3">Status</th>
                  <th className="p-3">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#183058]">
                {users.map((u) => (
                  <tr key={u.id}>
                    <td className="p-3 font-mono text-[#00D4FF]">@{u.username}</td>
                    <td className="p-3">{u.displayName}</td>
                    <td className="p-3">{u.role}</td>
                    <td className="p-3">{u.accountMode}</td>
                    <td className="p-3">{u._count?.devices || 0}</td>
                    <td className="p-3">{u.isSuspended ? 'Suspended' : u.isOnline ? 'Online' : 'Active'}</td>
                    <td className="p-3">
                      {u.role === 'USER' && (
                        <button
                          onClick={() => {
                            if (!confirm(`${u.isSuspended ? 'Restore' : 'Suspend'} account @${u.username}?`)) return;
                            adminFetch(`/admin/users/${u.id}/suspend`, { method: 'PATCH', body: JSON.stringify({ isSuspended: !u.isSuspended }) }).then(loadAll);
                          }}
                          className="px-2.5 py-1 rounded-lg bg-[#0F1F3D] border border-[#183058] hover:border-[#00A3FF]"
                        >
                          {u.isSuspended ? 'Restore' : 'Suspend'}
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {tab === 'reports' && (
          <div className="space-y-3">
            {reports.length === 0 ? (
              <div className="p-6 rounded-2xl bg-[#081226] border border-[#183058] text-xs text-[#8EA7CF]">No reports submitted yet.</div>
            ) : (
              reports.map((r) => (
                <div key={r.id} className="p-4 rounded-2xl bg-[#081226] border border-[#183058] flex items-center justify-between text-xs gap-4">
                  <div>
                    <div className="font-semibold">{r.targetType} — {r.reason}</div>
                    <div className="text-[#8EA7CF]">By @{r.reporter?.username} • Status: {r.status}</div>
                  </div>
                  <div className="flex gap-2">
                    <button onClick={() => adminFetch(`/admin/reports/${r.id}`, { method: 'PATCH', body: JSON.stringify({ status: 'RESOLVED' }) }).then(loadAll)} className="px-3 py-1 rounded-lg bg-emerald-500/20 text-emerald-300">Resolve</button>
                    <button onClick={() => adminFetch(`/admin/reports/${r.id}`, { method: 'PATCH', body: JSON.stringify({ status: 'DISMISSED' }) }).then(loadAll)} className="px-3 py-1 rounded-lg bg-[#0F1F3D] text-[#8EA7CF]">Dismiss</button>
                  </div>
                </div>
              ))
            )}
          </div>
        )}

        {tab === 'businesses' && (
          <div className="space-y-3">
            {businesses.length === 0 ? (
              <div className="p-6 rounded-2xl bg-[#081226] border border-[#183058] text-xs text-[#8EA7CF]">No business verification requests.</div>
            ) : (
              businesses.map((b) => (
                <div key={b.id} className="p-4 rounded-2xl bg-[#081226] border border-[#183058] flex items-center justify-between text-xs">
                  <div>
                    <div className="font-semibold">{b.businessName} ({b.category})</div>
                    <div className="text-[#8EA7CF]">Owner @{b.user?.username} • Status: {b.verificationStatus}</div>
                  </div>
                  <button
                    onClick={() => adminFetch(`/admin/businesses/${b.id}/verify`, { method: 'PATCH', body: JSON.stringify({ status: 'VERIFIED' }) }).then(loadAll)}
                    className="px-3 py-1.5 rounded-lg bg-[#00A3FF] text-[#040B1A] font-semibold"
                  >
                    Approve Verification
                  </button>
                </div>
              ))
            )}
          </div>
        )}

        {tab === 'flags' && (
          <div className="space-y-2.5">
            {flags.map((f) => (
              <div key={f.key} className="p-4 rounded-2xl bg-[#081226] border border-[#183058] flex items-center justify-between text-xs">
                <div>
                  <div className="font-mono font-semibold text-[#00D4FF]">{f.key}</div>
                  <div className="text-[#8EA7CF]">{f.description}</div>
                </div>
                <button
                  onClick={() => adminFetch(`/admin/feature-flags/${f.key}`, { method: 'PATCH', body: JSON.stringify({ enabled: !f.enabled }) }).then(loadAll)}
                  className={`px-3 py-1.5 rounded-lg font-semibold ${f.enabled ? 'bg-emerald-500/20 text-emerald-300' : 'bg-[#0F1F3D] text-[#8EA7CF]'}`}
                >
                  {f.enabled ? 'Enabled' : 'Disabled'}
                </button>
              </div>
            ))}
          </div>
        )}

        {tab === 'audit' && (
          <div className="space-y-2">
            {auditLogs.map((a) => (
              <div key={a.id} className="p-3.5 rounded-xl bg-[#081226] border border-[#183058] text-xs flex flex-wrap items-center justify-between gap-2">
                <div>
                  <span className="font-semibold text-[#00D4FF]">{a.action}</span> • {a.entityType} ({a.entityId || 'n/a'})
                  <div className="text-[10px] font-mono text-[#6F88B0] mt-0.5">Hash: {a.entryHash.slice(0, 24)}…</div>
                </div>
                <div className="text-[11px] text-[#8EA7CF]">{new Date(a.createdAt).toLocaleString()}</div>
              </div>
            ))}
          </div>
        )}
      </main>
    </div>
  );
}
