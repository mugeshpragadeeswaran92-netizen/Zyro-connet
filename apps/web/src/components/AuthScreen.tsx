'use client';

import React, { useState } from 'react';
import { ShieldCheck, Smartphone, QrCode, ArrowRight, Lock, Sparkles } from 'lucide-react';
import { COUNTRY_CODES, APP_NAME, APP_TAGLINE } from '@zyro/shared';
import { apiFetch, saveAuthSession } from '@/lib/api';
import { getOrCreateIdentityKeyPair } from '@/lib/e2ee';
import { ensureAndRegisterWebPqcIdentity } from '@/lib/pqc-client';

interface AuthScreenProps {
  onAuthenticated: (user: any) => void;
}

export function AuthScreen({ onAuthenticated }: AuthScreenProps) {
  const [tab, setTab] = useState<'otp' | 'qr'>('otp');
  const [step, setStep] = useState<'phone' | 'verify'>('phone');
  const [countryCode, setCountryCode] = useState('+91');
  const [phone, setPhone] = useState('');
  const [otp, setOtp] = useState('');
  const [devOtpHint, setDevOtpHint] = useState<string | null>(null);
  const [isExisting, setIsExisting] = useState(false);
  const [username, setUsername] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [email, setEmail] = useState('');
  const [deviceName, setDeviceName] = useState('ZYRO Web Browser');
  const [qrToken, setQrToken] = useState<{ token: string; expiresAt: string } | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handleRequestOtp(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const res = await apiFetch('/auth/otp/request', {
        method: 'POST',
        body: JSON.stringify({ countryCode, phone }),
      });
      setIsExisting(Boolean(res.isExistingUser));
      if (res.devOtpCode) {
        setDevOtpHint(res.devOtpCode);
      }
      setStep('verify');
    } catch (err: any) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  async function handleVerifyOtp(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      // Generate ECDH P-256 identity keypair locally; private key NEVER leaves this device
      const keyPair = await getOrCreateIdentityKeyPair();
      const res = await apiFetch('/auth/otp/verify', {
        method: 'POST',
        body: JSON.stringify({
          countryCode,
          phone,
          otp,
          username: isExisting ? undefined : username,
          displayName: isExisting ? undefined : displayName,
          email: isExisting || !email ? undefined : email,
          deviceName,
          deviceType: 'WEB',
          identityKeyPub: keyPair.publicJwkString,
        }),
      });
      saveAuthSession(res);
      await ensureAndRegisterWebPqcIdentity(res.deviceId);
      onAuthenticated(res.user);
    } catch (err: any) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  async function handleCreateQrLink() {
    setError(null);
    setLoading(true);
    try {
      const keyPair = await getOrCreateIdentityKeyPair();
      const res = await apiFetch('/auth/device-link/request', {
        method: 'POST',
        body: JSON.stringify({
          newDeviceName: deviceName,
          newDeviceType: 'WEB',
          newDevicePubKey: keyPair.publicJwkString,
        }),
      });
      setQrToken({ token: res.token, expiresAt: res.expiresAt });
    } catch (err: any) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  async function handleCompleteQrLink() {
    if (!qrToken) return;
    setError(null);
    setLoading(true);
    try {
      const res = await apiFetch('/auth/device-link/complete', {
        method: 'POST',
        body: JSON.stringify({ token: qrToken.token }),
      });
      saveAuthSession(res);
      await ensureAndRegisterWebPqcIdentity(res.deviceId);
      onAuthenticated(res.user);
    } catch (err: any) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="min-h-screen flex items-center justify-center bg-[#040B1A] text-[#F0F6FF] p-4 relative overflow-hidden">
      {/* Subtle ambient deep-navy radial lighting */}
      <div className="pointer-events-none fixed inset-0 bg-[radial-gradient(ellipse_at_top_left,_rgba(0,163,255,0.16),_transparent_50%),radial-gradient(ellipse_at_bottom_right,_rgba(0,119,204,0.14),_transparent_50%)]" />

      <div className="relative z-10 w-full max-w-4xl grid md:grid-cols-2 rounded-3xl overflow-hidden border border-[#183058] bg-[#081226]/95 shadow-2xl">
        {/* Left brand panel */}
        <div className="p-8 md:p-10 flex flex-col justify-between bg-gradient-to-br from-[#061024] via-[#0A1833] to-[#040B1A] border-b md:border-b-0 md:border-r border-[#183058]">
          <div>
            <div className="flex items-center gap-4 mb-8">
              <img
                src="/zyro-logo.webp"
                alt="ZYRO Connect Logo"
                className="w-20 h-20 rounded-2xl shadow-lg object-cover ring-1 ring-[#00A3FF]/30"
              />
              <div>
                <h1 className="text-2xl font-extrabold tracking-tight text-white">{APP_NAME}</h1>
                <p className="text-sm text-[#00D4FF] font-medium">{APP_TAGLINE}</p>
              </div>
            </div>

            <h2 className="text-xl font-semibold text-white mb-4">
              Private communication engineered for the ZYRO ecosystem.
            </h2>

            <ul className="space-y-3 text-sm text-[#9FB4D9]">
              <li className="flex items-start gap-3">
                <Lock className="w-4 h-4 text-[#00A3FF] mt-0.5 shrink-0" />
                <span>Client-side End-to-End Encryption (ECDH P-256 + AES-256-GCM). Your private keys never touch the server.</span>
              </li>
              <li className="flex items-start gap-3">
                <ShieldCheck className="w-4 h-4 text-[#00A3FF] mt-0.5 shrink-0" />
                <span>Username messaging, local Scam Shield heuristics, and 60-digit safety number verification.</span>
              </li>
              <li className="flex items-start gap-3">
                <Sparkles className="w-4 h-4 text-[#00A3FF] mt-0.5 shrink-0" />
                <span>Consent-gated ZYRO AI, 11 languages including Tamil & Tanglish, Student & Business workspaces.</span>
              </li>
            </ul>
          </div>

          <div className="mt-8 pt-6 border-t border-[#183058] text-xs text-[#6F88B0] flex items-center justify-between">
            <span>ZYRO Technology Ecosystem</span>
            <span>Web • PWA • Android • iOS</span>
          </div>
        </div>

        {/* Right auth form */}
        <div className="p-8 md:p-10 flex flex-col justify-center">
          <div className="flex gap-2 p-1 rounded-xl bg-[#040B1A] border border-[#183058] mb-6">
            <button
              type="button"
              onClick={() => setTab('otp')}
              className={`flex-1 flex items-center justify-center gap-2 py-2.5 text-sm font-medium rounded-lg transition ${
                tab === 'otp' ? 'bg-[#00A3FF] text-[#040B1A]' : 'text-[#8EA7CF] hover:text-white'
              }`}
            >
              <Smartphone className="w-4 h-4" /> Mobile OTP
            </button>
            <button
              type="button"
              onClick={() => {
                setTab('qr');
                if (!qrToken) handleCreateQrLink();
              }}
              className={`flex-1 flex items-center justify-center gap-2 py-2.5 text-sm font-medium rounded-lg transition ${
                tab === 'qr' ? 'bg-[#00A3FF] text-[#040B1A]' : 'text-[#8EA7CF] hover:text-white'
              }`}
            >
              <QrCode className="w-4 h-4" /> Link Device
            </button>
          </div>

          {error && (
            <div className="mb-4 p-3 rounded-xl bg-red-500/15 border border-red-500/40 text-red-200 text-xs">
              {error}
            </div>
          )}

          {tab === 'otp' ? (
            step === 'phone' ? (
              <form onSubmit={handleRequestOtp} className="space-y-4">
                <div>
                  <label className="block text-xs font-medium text-[#8EA7CF] mb-1.5">Country Code & Mobile Number</label>
                  <div className="flex gap-2">
                    <select
                      value={countryCode}
                      onChange={(e) => setCountryCode(e.target.value)}
                      className="bg-[#0F1F3D] border border-[#183058] rounded-xl px-3 py-3 text-sm text-white focus:outline-none focus:border-[#00A3FF]"
                    >
                      {COUNTRY_CODES.map((c) => (
                        <option key={`${c.code}-${c.dial}`} value={c.dial}>
                          {c.flag} {c.dial}
                        </option>
                      ))}
                    </select>
                    <input
                      type="tel"
                      required
                      value={phone}
                      onChange={(e) => setPhone(e.target.value)}
                      placeholder="9876543210"
                      className="flex-1 bg-[#0F1F3D] border border-[#183058] rounded-xl px-4 py-3 text-sm text-white placeholder-[#5C76A3] focus:outline-none focus:border-[#00A3FF]"
                    />
                  </div>
                </div>

                <div>
                  <label className="block text-xs font-medium text-[#8EA7CF] mb-1.5">Device Name</label>
                  <input
                    type="text"
                    value={deviceName}
                    onChange={(e) => setDeviceName(e.target.value)}
                    className="w-full bg-[#0F1F3D] border border-[#183058] rounded-xl px-4 py-2.5 text-sm text-white focus:outline-none focus:border-[#00A3FF]"
                  />
                </div>

                <button
                  type="submit"
                  disabled={loading}
                  className="w-full flex items-center justify-center gap-2 py-3 rounded-xl bg-gradient-to-r from-[#0077CC] to-[#00A3FF] hover:brightness-110 text-white font-semibold text-sm transition disabled:opacity-60"
                >
                  {loading ? 'Sending OTP...' : 'Send Verification Code'}
                  <ArrowRight className="w-4 h-4" />
                </button>

                <p className="text-[11px] text-[#6F88B0] text-center">
                  Rate-limited SMS OTP verification. Configure Twilio or MSG91 credentials in <code className="text-[#8EA7CF]">.env</code> for production SMS delivery.
                </p>
              </form>
            ) : (
              <form onSubmit={handleVerifyOtp} className="space-y-3.5">
                {devOtpHint && (
                  <div className="p-3 rounded-xl bg-[#00A3FF]/10 border border-[#00A3FF]/35 text-xs text-[#BFE8FF]">
                    <span className="font-semibold">DEV MODE TEST OTP:</span>{' '}
                    <span className="font-mono text-sm tracking-widest text-white">{devOtpHint}</span>
                    <div className="text-[10px] text-[#8EA7CF] mt-0.5">
                      Shown only when NODE_ENV != production and DEV_ALLOW_TEST_OTP=true.
                    </div>
                  </div>
                )}

                <div>
                  <label className="block text-xs font-medium text-[#8EA7CF] mb-1">Enter 6-Digit OTP</label>
                  <input
                    type="text"
                    required
                    value={otp}
                    onChange={(e) => setOtp(e.target.value)}
                    placeholder="123456"
                    className="w-full bg-[#0F1F3D] border border-[#183058] rounded-xl px-4 py-2.5 text-sm font-mono tracking-widest text-white focus:outline-none focus:border-[#00A3FF]"
                  />
                </div>

                {!isExisting && (
                  <>
                    <div>
                      <label className="block text-xs font-medium text-[#8EA7CF] mb-1">Unique Username (for private discovery)</label>
                      <input
                        type="text"
                        required
                        value={username}
                        onChange={(e) => setUsername(e.target.value.toLowerCase().replace(/[^a-z0-9_]/g, ''))}
                        placeholder="arjun_dev"
                        className="w-full bg-[#0F1F3D] border border-[#183058] rounded-xl px-4 py-2.5 text-sm text-white focus:outline-none focus:border-[#00A3FF]"
                      />
                    </div>
                    <div>
                      <label className="block text-xs font-medium text-[#8EA7CF] mb-1">Display Name</label>
                      <input
                        type="text"
                        required
                        value={displayName}
                        onChange={(e) => setDisplayName(e.target.value)}
                        placeholder="Arjun Kumar"
                        className="w-full bg-[#0F1F3D] border border-[#183058] rounded-xl px-4 py-2.5 text-sm text-white focus:outline-none focus:border-[#00A3FF]"
                      />
                    </div>
                    <div>
                      <label className="block text-xs font-medium text-[#8EA7CF] mb-1">Optional Email Recovery</label>
                      <input
                        type="email"
                        value={email}
                        onChange={(e) => setEmail(e.target.value)}
                        placeholder="you@example.com"
                        className="w-full bg-[#0F1F3D] border border-[#183058] rounded-xl px-4 py-2.5 text-sm text-white focus:outline-none focus:border-[#00A3FF]"
                      />
                    </div>
                  </>
                )}

                <button
                  type="submit"
                  disabled={loading}
                  className="w-full py-3 rounded-xl bg-gradient-to-r from-[#0077CC] to-[#00A3FF] text-white font-semibold text-sm hover:brightness-110 transition disabled:opacity-60"
                >
                  {loading ? 'Generating E2EE Keys & Signing In...' : isExisting ? 'Verify & Sign In' : 'Verify & Create Account'}
                </button>
                <button
                  type="button"
                  onClick={() => setStep('phone')}
                  className="w-full py-2 text-xs text-[#8EA7CF] hover:text-white"
                >
                  ← Change phone number
                </button>
              </form>
            )
          ) : (
            <div className="space-y-4 text-center">
              <div className="mx-auto w-48 h-48 rounded-2xl bg-white p-3 flex flex-col items-center justify-center border border-[#183058]">
                <QrCode className="w-32 h-32 text-[#040B1A]" />
                <span className="text-[10px] font-mono text-[#040B1A] truncate max-w-full">
                  {qrToken ? qrToken.token.slice(0, 16) : 'Generating...'}
                </span>
              </div>
              <div className="text-xs text-[#9FB4D9]">
                Open <span className="text-white font-medium">Settings → Linked Devices</span> on an authorized phone and paste token:
              </div>
              {qrToken && (
                <div className="space-y-2">
                  <code className="block p-2.5 rounded-lg bg-[#040B1A] border border-[#183058] text-[11px] font-mono text-[#00D4FF] break-all select-all">
                    {qrToken.token}
                  </code>
                  <button
                    type="button"
                    disabled={loading}
                    onClick={handleCompleteQrLink}
                    className="w-full py-2.5 rounded-xl bg-gradient-to-r from-[#0077CC] to-[#00A3FF] text-white font-semibold text-xs hover:brightness-110 transition disabled:opacity-60"
                  >
                    {loading ? 'Linking & Registering PQC Keys...' : 'Complete Link & Sign In'}
                  </button>
                </div>
              )}
              <button
                type="button"
                onClick={handleCreateQrLink}
                className="text-xs text-[#00A3FF] hover:underline"
              >
                Regenerate Link Token
              </button>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
