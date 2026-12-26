'use client';

import React, { useEffect, useState } from 'react';
import {
  Sparkles,
  ShieldAlert,
  BookOpen,
  Briefcase,
  Radio,
  Users,
  CircleDot,
  PhoneCall,
  Settings,
  Check,
  Plus,
  Trash2,
  Download,
  LogOut,
  Moon,
  Sun,
  Globe,
  Laptop,
  Lock,
} from 'lucide-react';
import { SUPPORTED_LOCALES, analyzeMessageForScam } from '@zyro/shared';
import { apiFetch } from '@/lib/api';

/* ==================== CALLS PANEL ==================== */
export function CallsPanel() {
  const [calls, setCalls] = useState<any[]>([]);
  useEffect(() => {
    apiFetch('/conversations/calls/history').then(setCalls).catch(() => {});
  }, []);

  return (
    <div className="p-6 max-w-3xl mx-auto space-y-5">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-xl font-bold flex items-center gap-2">
            <PhoneCall className="w-5 h-5 text-[#00A3FF]" /> Call History
          </h2>
          <p className="text-xs text-[#8EA7CF]">1:1 and group WebRTC voice/video calls with TURN fallback support.</p>
        </div>
      </div>
      {calls.length === 0 ? (
        <div className="p-8 rounded-2xl border border-[#183058] bg-[#081226]/70 text-center text-sm text-[#8EA7CF]">
          No calls yet. Open any conversation and click the phone or video button to start a WebRTC call.
        </div>
      ) : (
        <div className="space-y-2.5">
          {calls.map((c) => (
            <div key={c.id} className="p-4 rounded-2xl border border-[#183058] bg-[#081226]/80 flex items-center justify-between">
              <div>
                <div className="font-semibold text-sm">{c.conversation?.title || c.initiator?.displayName}</div>
                <div className="text-xs text-[#8EA7CF]">
                  {c.type} • {c.status} • {c.durationSeconds}s • {new Date(c.startedAt).toLocaleString()}
                </div>
              </div>
              <span className="px-2.5 py-1 rounded-full text-[11px] bg-[#00A3FF]/15 text-[#00D4FF]">{c.status}</span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

/* ==================== UPDATES (24H STATUS) PANEL ==================== */
export function UpdatesPanel({ currentUser }: { currentUser: any }) {
  const [statuses, setStatuses] = useState<any[]>([]);
  const [text, setText] = useState('');
  const [bg, setBg] = useState('#0A162E');
  const [visibility, setVisibility] = useState('ALL');

  const load = () => apiFetch('/social/statuses').then(setStatuses).catch(() => {});
  useEffect(() => {
    load();
  }, []);

  async function publish(e: React.FormEvent) {
    e.preventDefault();
    if (!text.trim()) return;
    await apiFetch('/social/statuses', {
      method: 'POST',
      body: JSON.stringify({ type: 'TEXT', content: text, backgroundColor: bg, visibility }),
    });
    setText('');
    load();
  }

  return (
    <div className="p-6 max-w-3xl mx-auto space-y-6">
      <div>
        <h2 className="text-xl font-bold flex items-center gap-2">
          <CircleDot className="w-5 h-5 text-[#00A3FF]" /> Updates & Status (24h Expiry)
        </h2>
        <p className="text-xs text-[#8EA7CF]">Status updates automatically expire after 24 hours with privacy controls.</p>
      </div>

      <form onSubmit={publish} className="p-4 rounded-2xl border border-[#183058] bg-[#081226]/80 space-y-3">
        <textarea
          value={text}
          onChange={(e) => setText(e.target.value)}
          placeholder="Share a 24-hour status update..."
          rows={2}
          className="w-full bg-[#0F1F3D] border border-[#183058] rounded-xl px-3.5 py-2.5 text-sm focus:outline-none focus:border-[#00A3FF]"
        />
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            {['#0A162E', '#005A9E', '#0B3D2E', '#4A1E3A', '#3B2F0B'].map((color) => (
              <button
                key={color}
                type="button"
                onClick={() => setBg(color)}
                style={{ backgroundColor: color }}
                className={`w-6 h-6 rounded-full ring-2 ${bg === color ? 'ring-[#00D4FF]' : 'ring-transparent'}`}
              />
            ))}
            <select
              value={visibility}
              onChange={(e) => setVisibility(e.target.value)}
              className="bg-[#0F1F3D] border border-[#183058] rounded-lg px-2 py-1 text-xs"
            >
              <option value="ALL">All Contacts</option>
              <option value="SELECTED">Selected Only</option>
              <option value="EXCLUDE">Exclude Specific</option>
            </select>
          </div>
          <button type="submit" className="px-4 py-2 rounded-xl bg-[#00A3FF] text-[#040B1A] text-xs font-semibold">
            Post Status
          </button>
        </div>
      </form>

      <div className="grid sm:grid-cols-2 gap-4">
        {statuses.map((s) => (
          <div
            key={s.id}
            style={{ backgroundColor: s.backgroundColor || '#0A162E' }}
            className="p-5 rounded-2xl border border-[#183058] flex flex-col justify-between min-h-[140px]"
          >
            <div className="flex items-center justify-between text-xs text-white/80 mb-3">
              <span className="font-semibold">@{s.user.username}</span>
              <span>{s.views?.length || 0} views</span>
            </div>
            <p className="text-base font-medium text-white break-words">{s.content}</p>
            <div className="flex items-center justify-between mt-4 pt-2 border-t border-white/10 text-[11px] text-white/70">
              <span>Expires {new Date(s.expiresAt).toLocaleTimeString()}</span>
              <div className="flex items-center gap-2">
                <button
                  onClick={() => apiFetch(`/social/statuses/${s.id}/react`, { method: 'POST', body: JSON.stringify({ emoji: '🔥' }) }).then(load)}
                  className="hover:scale-110"
                >
                  🔥 {s.reactions?.length || 0}
                </button>
                {s.userId === currentUser.id && (
                  <button
                    onClick={() => apiFetch(`/social/statuses/${s.id}`, { method: 'DELETE' }).then(load)}
                    className="text-red-300 hover:text-red-200"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                )}
              </div>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

/* ==================== COMMUNITIES & CHANNELS PANEL ==================== */
export function CommunitiesPanel() {
  const [communities, setCommunities] = useState<any[]>([]);
  const [channels, setChannels] = useState<any[]>([]);
  const [subTab, setSubTab] = useState<'communities' | 'channels'>('communities');
  const [name, setName] = useState('');
  const [handle, setHandle] = useState('');
  const [desc, setDesc] = useState('');
  const [category, setCategory] = useState('COLLEGE');

  const load = () => {
    apiFetch('/social/communities').then(setCommunities).catch(() => {});
    apiFetch('/social/channels').then(setChannels).catch(() => {});
  };
  useEffect(() => {
    load();
  }, []);

  async function createCommunity(e: React.FormEvent) {
    e.preventDefault();
    if (!name.trim()) return;
    await apiFetch('/social/communities', { method: 'POST', body: JSON.stringify({ name, description: desc, category }) });
    setName('');
    setDesc('');
    load();
  }

  async function createChannel(e: React.FormEvent) {
    e.preventDefault();
    if (!name.trim() || !handle.trim()) return;
    await apiFetch('/social/channels', { method: 'POST', body: JSON.stringify({ name, handle, description: desc, category }) });
    setName('');
    setHandle('');
    setDesc('');
    load();
  }

  return (
    <div className="p-6 max-w-4xl mx-auto space-y-5">
      <div className="flex items-center gap-2 p-1 rounded-xl bg-[#081226] border border-[#183058] w-fit">
        <button
          onClick={() => setSubTab('communities')}
          className={`px-4 py-2 rounded-lg text-xs font-semibold flex items-center gap-1.5 ${
            subTab === 'communities' ? 'bg-[#00A3FF] text-[#040B1A]' : 'text-[#8EA7CF]'
          }`}
        >
          <Users className="w-4 h-4" /> Communities
        </button>
        <button
          onClick={() => setSubTab('channels')}
          className={`px-4 py-2 rounded-lg text-xs font-semibold flex items-center gap-1.5 ${
            subTab === 'channels' ? 'bg-[#00A3FF] text-[#040B1A]' : 'text-[#8EA7CF]'
          }`}
        >
          <Radio className="w-4 h-4" /> Broadcast Channels
        </button>
      </div>

      {subTab === 'communities' ? (
        <div className="space-y-4">
          <form onSubmit={createCommunity} className="p-4 rounded-2xl border border-[#183058] bg-[#081226]/80 grid sm:grid-cols-4 gap-2">
            <input value={name} onChange={(e) => setName(e.target.value)} placeholder="Community name" className="bg-[#0F1F3D] border border-[#183058] rounded-xl px-3 py-2 text-xs" />
            <input value={desc} onChange={(e) => setDesc(e.target.value)} placeholder="Description" className="bg-[#0F1F3D] border border-[#183058] rounded-xl px-3 py-2 text-xs" />
            <select value={category} onChange={(e) => setCategory(e.target.value)} className="bg-[#0F1F3D] border border-[#183058] rounded-xl px-3 py-2 text-xs">
              <option value="COLLEGE">College</option>
              <option value="BUSINESS">Business</option>
              <option value="ORG">Organization</option>
              <option value="CLUB">Club</option>
              <option value="PUBLIC">Public Interest</option>
            </select>
            <button type="submit" className="px-4 py-2 rounded-xl bg-[#00A3FF] text-[#040B1A] text-xs font-semibold flex items-center justify-center gap-1">
              <Plus className="w-3.5 h-3.5" /> Create Community
            </button>
          </form>

          <div className="grid sm:grid-cols-2 gap-4">
            {communities.map((c) => (
              <div key={c.id} className="p-4 rounded-2xl border border-[#183058] bg-[#081226]/80 space-y-2">
                <div className="flex items-center justify-between">
                  <h3 className="font-semibold text-sm">{c.name}</h3>
                  <span className="text-[10px] px-2 py-0.5 rounded-full bg-[#00A3FF]/15 text-[#00D4FF]">{c.category}</span>
                </div>
                <p className="text-xs text-[#8EA7CF]">{c.description || 'Linked groups & central announcements.'}</p>
                <div className="text-[11px] text-[#6F88B0]">{c.groups?.length || 0} linked group(s) • Owner @{c.owner?.username}</div>
              </div>
            ))}
          </div>
        </div>
      ) : (
        <div className="space-y-4">
          <div className="p-3 rounded-xl bg-amber-500/10 border border-amber-500/30 text-xs text-amber-200 flex items-center gap-2">
            <ShieldAlert className="w-4 h-4 shrink-0" />
            <span>Public Broadcast Channels are <strong>NOT end-to-end encrypted</strong>. Never share private credentials in channels.</span>
          </div>

          <form onSubmit={createChannel} className="p-4 rounded-2xl border border-[#183058] bg-[#081226]/80 grid sm:grid-cols-4 gap-2">
            <input value={name} onChange={(e) => setName(e.target.value)} placeholder="Channel name" className="bg-[#0F1F3D] border border-[#183058] rounded-xl px-3 py-2 text-xs" />
            <input value={handle} onChange={(e) => setHandle(e.target.value.toLowerCase().replace(/[^a-z0-9_]/g, ''))} placeholder="handle_name" className="bg-[#0F1F3D] border border-[#183058] rounded-xl px-3 py-2 text-xs" />
            <input value={desc} onChange={(e) => setDesc(e.target.value)} placeholder="Description" className="bg-[#0F1F3D] border border-[#183058] rounded-xl px-3 py-2 text-xs" />
            <button type="submit" className="px-4 py-2 rounded-xl bg-[#00A3FF] text-[#040B1A] text-xs font-semibold">
              Create Channel
            </button>
          </form>

          <div className="space-y-3">
            {channels.map((ch) => (
              <div key={ch.id} className="p-4 rounded-2xl border border-[#183058] bg-[#081226]/80 space-y-3">
                <div className="flex items-center justify-between gap-3">
                  <div>
                    <h3 className="font-semibold text-sm flex items-center gap-2">
                      {ch.name}
                      {ch.isVerified && <span className="text-[10px] px-1.5 py-0.5 rounded bg-[#00A3FF] text-[#040B1A]">Verified</span>}
                      <span className="text-[10px] px-1.5 py-0.5 rounded bg-amber-500/20 text-amber-300">Public • Non-E2EE</span>
                    </h3>
                    <div className="text-xs text-[#8EA7CF]">@{ch.handle} • {ch._count?.followers || 0} followers</div>
                  </div>
                  <button
                    onClick={() => apiFetch(`/social/channels/${ch.id}/follow`, { method: 'POST' }).then(load)}
                    className={`px-3 py-1.5 rounded-xl text-xs font-semibold ${
                      ch.isFollowing ? 'bg-[#102040] text-[#8EA7CF] border border-[#183058]' : 'bg-[#00A3FF] text-[#040B1A]'
                    }`}
                  >
                    {ch.isFollowing ? 'Following' : 'Follow'}
                  </button>
                </div>
                {ch.posts?.map((p: any) => (
                  <div key={p.id} className="p-3 rounded-xl bg-[#0F1F3D]/70 border border-[#183058] text-xs text-[#D6E4FF]">
                    {p.isPinned && <span className="text-[#00D4FF] font-semibold mr-2">📌 Pinned</span>}
                    {p.content}
                  </div>
                ))}
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

/* ==================== ZYRO AI PANEL (EXPLICIT CONSENT!) ==================== */
export function ZyroAiPanel() {
  const [task, setTask] = useState<'chat' | 'summarize' | 'rewrite' | 'translate' | 'reply_suggestions' | 'extract_tasks' | 'scam_check'>('chat');
  const [prompt, setPrompt] = useState('');
  const [targetLocale, setTargetLocale] = useState('ta');
  const [explicitConsent, setExplicitConsent] = useState(false);
  const [result, setResult] = useState<any>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function runAi(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    if (!explicitConsent) {
      setError('Please check the explicit consent box first. ZYRO AI never processes private content automatically.');
      return;
    }
    setLoading(true);
    try {
      const res = await apiFetch('/ecosystem/ai/assist', {
        method: 'POST',
        body: JSON.stringify({ task, prompt, targetLocale, explicitConsent }),
      });
      setResult(res);
    } catch (err: any) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  const instantScam = prompt.trim() ? analyzeMessageForScam(prompt) : null;

  return (
    <div className="p-6 max-w-3xl mx-auto space-y-5">
      <div>
        <h2 className="text-xl font-bold flex items-center gap-2">
          <Sparkles className="w-5 h-5 text-[#00D4FF]" /> ZYRO AI Assistant
        </h2>
        <p className="text-xs text-[#8EA7CF]">
          Privacy-separated AI provider abstraction. Private conversations are <strong>never</strong> sent automatically.
        </p>
      </div>

      <form onSubmit={runAi} className="p-5 rounded-2xl border border-[#183058] bg-[#081226]/90 space-y-4">
        <div className="flex flex-wrap gap-2">
          {[
            ['chat', 'Ask AI'],
            ['summarize', 'Summarize'],
            ['rewrite', 'Rewrite Pro'],
            ['translate', 'Translate'],
            ['reply_suggestions', 'Smart Replies'],
            ['extract_tasks', 'Extract Tasks'],
            ['scam_check', 'Scam Shield'],
          ].map(([k, label]) => (
            <button
              key={k}
              type="button"
              onClick={() => setTask(k as any)}
              className={`px-3 py-1.5 rounded-lg text-xs font-medium transition ${
                task === k ? 'bg-[#00A3FF] text-[#040B1A]' : 'bg-[#0F1F3D] text-[#8EA7CF] hover:text-white'
              }`}
            >
              {label}
            </button>
          ))}
        </div>

        {task === 'translate' && (
          <select value={targetLocale} onChange={(e) => setTargetLocale(e.target.value)} className="bg-[#0F1F3D] border border-[#183058] rounded-xl px-3 py-2 text-xs">
            {SUPPORTED_LOCALES.map((l) => (
              <option key={l.code} value={l.code}>
                {l.nativeLabel} ({l.label})
              </option>
            ))}
          </select>
        )}

        <textarea
          value={prompt}
          onChange={(e) => setPrompt(e.target.value)}
          rows={4}
          placeholder="Paste ONLY the selected text you want ZYRO AI to analyze..."
          className="w-full bg-[#0F1F3D] border border-[#183058] rounded-xl px-4 py-3 text-sm focus:outline-none focus:border-[#00A3FF]"
        />

        {instantScam && instantScam.level !== 'SAFE' && (
          <div className="p-3 rounded-xl bg-amber-500/15 border border-amber-500/40 text-xs text-amber-200">
            <strong>On-Device Scam Shield ({instantScam.level}):</strong> {instantScam.findings.map((f) => f.label).join(' • ')}
          </div>
        )}

        <label className="flex items-start gap-2.5 text-xs text-[#9FB4D9] cursor-pointer">
          <input
            type="checkbox"
            checked={explicitConsent}
            onChange={(e) => setExplicitConsent(e.target.checked)}
            className="mt-0.5 accent-[#00A3FF]"
          />
          <span>
            I explicitly consent to submitting the text above to ZYRO AI for this single request. Private chat threads remain isolated and E2EE-encrypted.
          </span>
        </label>

        {error && <div className="p-3 rounded-xl bg-red-500/15 border border-red-500/40 text-xs text-red-200">{error}</div>}

        <button
          type="submit"
          disabled={loading}
          className="px-5 py-2.5 rounded-xl bg-gradient-to-r from-[#0077CC] to-[#00A3FF] text-white font-semibold text-sm disabled:opacity-50"
        >
          {loading ? 'Processing...' : 'Run ZYRO AI'}
        </button>
      </form>

      {result && (
        <div className="p-5 rounded-2xl border border-[#00A3FF]/40 bg-[#0A1833] space-y-2">
          <div className="flex items-center justify-between text-[11px] text-[#00D4FF]">
            <span>Provider: {result.provider}</span>
            <span>Task: {result.task}</span>
          </div>
          <pre className="whitespace-pre-wrap text-sm font-sans text-[#E6F1FF]">{result.response}</pre>
          <p className="text-[11px] text-[#6F88B0] pt-2 border-t border-[#183058]">{result.privacyNote}</p>
        </div>
      )}
    </div>
  );
}

/* ==================== STUDENT & BUSINESS WORKSPACE PANEL ==================== */
export function EcosystemModesPanel() {
  const [mode, setMode] = useState<'student' | 'business'>('student');
  const [workspaces, setWorkspaces] = useState<any[]>([]);
  const [business, setBusiness] = useState<any>(null);
  const [institution, setInstitution] = useState('');
  const [course, setCourse] = useState('');
  const [taskTitle, setTaskTitle] = useState('');
  const [taskSubject, setTaskSubject] = useState('');
  const [bizName, setBizName] = useState('');
  const [bizCategory, setBizCategory] = useState('');
  const [prodName, setProdName] = useState('');
  const [prodPrice, setProdPrice] = useState('');

  const load = () => {
    apiFetch('/ecosystem/student/workspace').then(setWorkspaces).catch(() => {});
    apiFetch('/ecosystem/business/profile').then(setBusiness).catch(() => {});
  };
  useEffect(() => {
    load();
  }, []);

  return (
    <div className="p-6 max-w-4xl mx-auto space-y-5">
      <div className="flex gap-2 p-1 rounded-xl bg-[#081226] border border-[#183058] w-fit">
        <button
          onClick={() => setMode('student')}
          className={`px-4 py-2 rounded-lg text-xs font-semibold flex items-center gap-1.5 ${
            mode === 'student' ? 'bg-[#00A3FF] text-[#040B1A]' : 'text-[#8EA7CF]'
          }`}
        >
          <BookOpen className="w-4 h-4" /> Student Mode
        </button>
        <button
          onClick={() => setMode('business')}
          className={`px-4 py-2 rounded-lg text-xs font-semibold flex items-center gap-1.5 ${
            mode === 'business' ? 'bg-[#00A3FF] text-[#040B1A]' : 'text-[#8EA7CF]'
          }`}
        >
          <Briefcase className="w-4 h-4" /> Business Mode
        </button>
      </div>

      {mode === 'student' ? (
        <div className="space-y-4">
          {workspaces.length === 0 ? (
            <form
              onSubmit={async (e) => {
                e.preventDefault();
                await apiFetch('/ecosystem/student/workspace', { method: 'POST', body: JSON.stringify({ institution, course }) });
                load();
              }}
              className="p-5 rounded-2xl border border-[#183058] bg-[#081226]/80 space-y-3"
            >
              <h3 className="font-semibold text-sm">Create Academic Workspace</h3>
              <div className="grid sm:grid-cols-2 gap-3">
                <input required value={institution} onChange={(e) => setInstitution(e.target.value)} placeholder="College / School / University" className="bg-[#0F1F3D] border border-[#183058] rounded-xl px-3 py-2 text-xs" />
                <input required value={course} onChange={(e) => setCourse(e.target.value)} placeholder="Course / Department (e.g. B.Tech CSE)" className="bg-[#0F1F3D] border border-[#183058] rounded-xl px-3 py-2 text-xs" />
              </div>
              <button type="submit" className="px-4 py-2 rounded-xl bg-[#00A3FF] text-[#040B1A] text-xs font-semibold">Activate Student Mode</button>
            </form>
          ) : (
            workspaces.map((ws) => (
              <div key={ws.id} className="p-5 rounded-2xl border border-[#183058] bg-[#081226]/80 space-y-4">
                <div>
                  <h3 className="font-bold text-base">{ws.institution}</h3>
                  <p className="text-xs text-[#8EA7CF]">{ws.course} • Semester {ws.semester}</p>
                </div>
                <form
                  onSubmit={async (e) => {
                    e.preventDefault();
                    await apiFetch(`/ecosystem/student/workspace/${ws.id}/tasks`, { method: 'POST', body: JSON.stringify({ subject: taskSubject || 'General', title: taskTitle }) });
                    setTaskTitle('');
                    setTaskSubject('');
                    load();
                  }}
                  className="flex flex-wrap gap-2"
                >
                  <input value={taskSubject} onChange={(e) => setTaskSubject(e.target.value)} placeholder="Subject" className="bg-[#0F1F3D] border border-[#183058] rounded-xl px-3 py-2 text-xs w-32" />
                  <input required value={taskTitle} onChange={(e) => setTaskTitle(e.target.value)} placeholder="Assignment or exam reminder..." className="flex-1 bg-[#0F1F3D] border border-[#183058] rounded-xl px-3 py-2 text-xs" />
                  <button type="submit" className="px-4 py-2 rounded-xl bg-[#00A3FF] text-[#040B1A] text-xs font-semibold">Add Task</button>
                </form>
                <div className="space-y-2">
                  {ws.tasks?.map((t: any) => (
                    <button
                      key={t.id}
                      onClick={() => apiFetch(`/ecosystem/student/tasks/${t.id}/toggle`, { method: 'PATCH' }).then(load)}
                      className="w-full p-3 rounded-xl bg-[#0F1F3D]/70 border border-[#183058] flex items-center justify-between text-left text-xs"
                    >
                      <span className={t.isCompleted ? 'line-through text-[#6F88B0]' : 'text-white'}>
                        <strong className="text-[#00D4FF] mr-2">[{t.subject}]</strong> {t.title}
                      </span>
                      {t.isCompleted && <Check className="w-4 h-4 text-emerald-400" />}
                    </button>
                  ))}
                </div>
              </div>
            ))
          )}
        </div>
      ) : (
        <div className="space-y-4">
          {!business ? (
            <form
              onSubmit={async (e) => {
                e.preventDefault();
                await apiFetch('/ecosystem/business/profile', {
                  method: 'POST',
                  body: JSON.stringify({ businessName: bizName, category: bizCategory, zyroEcosystemTag: 'zyro-prints-ready' }),
                });
                load();
              }}
              className="p-5 rounded-2xl border border-[#183058] bg-[#081226]/80 space-y-3"
            >
              <h3 className="font-semibold text-sm">Set Up Business Profile</h3>
              <p className="text-xs text-[#8EA7CF]">Includes catalog, quick replies, verification request, and optional ZYRO Prints integration adapter slot.</p>
              <div className="grid sm:grid-cols-2 gap-3">
                <input required value={bizName} onChange={(e) => setBizName(e.target.value)} placeholder="Business name" className="bg-[#0F1F3D] border border-[#183058] rounded-xl px-3 py-2 text-xs" />
                <input required value={bizCategory} onChange={(e) => setBizCategory(e.target.value)} placeholder="Category (e.g. Printing & Design)" className="bg-[#0F1F3D] border border-[#183058] rounded-xl px-3 py-2 text-xs" />
              </div>
              <button type="submit" className="px-4 py-2 rounded-xl bg-[#00A3FF] text-[#040B1A] text-xs font-semibold">Create Business Profile</button>
            </form>
          ) : (
            <div className="p-5 rounded-2xl border border-[#183058] bg-[#081226]/80 space-y-4">
              <div className="flex items-center justify-between">
                <div>
                  <h3 className="font-bold text-base">{business.businessName}</h3>
                  <p className="text-xs text-[#8EA7CF]">{business.category} • {business.operatingHours}</p>
                </div>
                <span className="px-2.5 py-1 rounded-full text-[11px] bg-amber-500/15 text-amber-300">{business.verificationStatus}</span>
              </div>
              <form
                onSubmit={async (e) => {
                  e.preventDefault();
                  await apiFetch('/ecosystem/business/products', { method: 'POST', body: JSON.stringify({ name: prodName, priceInr: Number(prodPrice) }) });
                  setProdName('');
                  setProdPrice('');
                  load();
                }}
                className="flex flex-wrap gap-2"
              >
                <input required value={prodName} onChange={(e) => setProdName(e.target.value)} placeholder="Product / Service name" className="flex-1 bg-[#0F1F3D] border border-[#183058] rounded-xl px-3 py-2 text-xs" />
                <input required type="number" value={prodPrice} onChange={(e) => setProdPrice(e.target.value)} placeholder="Price (INR)" className="w-28 bg-[#0F1F3D] border border-[#183058] rounded-xl px-3 py-2 text-xs" />
                <button type="submit" className="px-4 py-2 rounded-xl bg-[#00A3FF] text-[#040B1A] text-xs font-semibold">Add Product</button>
              </form>
              <div className="grid sm:grid-cols-2 gap-3">
                {business.products?.map((p: any) => (
                  <div key={p.id} className="p-3 rounded-xl bg-[#0F1F3D]/70 border border-[#183058] flex items-center justify-between text-xs">
                    <span className="font-medium">{p.name}</span>
                    <span className="text-[#00D4FF] font-semibold">₹{p.priceInr}</span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

/* ==================== SETTINGS & DEVICES PANEL ==================== */
export function SettingsPanel({
  currentUser,
  theme,
  onToggleTheme,
  locale,
  onChangeLocale,
  reducedMotion,
  onToggleReducedMotion,
  onLogout,
}: {
  currentUser: any;
  theme: 'dark' | 'light';
  onToggleTheme: () => void;
  locale: string;
  onChangeLocale: (l: string) => void;
  reducedMotion: boolean;
  onToggleReducedMotion: () => void;
  onLogout: () => void;
}) {
  const [devices, setDevices] = useState<any[]>([]);
  const [driveStatus, setDriveStatus] = useState<any>(null);
  const [recoveryState, setRecoveryState] = useState<any>(null);
  const [recoveryHint, setRecoveryHint] = useState('');
  const [recoveryPass, setRecoveryPass] = useState('');
  const [linkTokenInput, setLinkTokenInput] = useState('');
  const [msg, setMsg] = useState<string | null>(null);

  const loadDevices = () => apiFetch('/auth/devices').then(setDevices).catch(() => {});
  const loadStorageAndRecovery = () => {
    apiFetch('/drive/quota').then(setDriveStatus).catch(() => {});
    apiFetch('/pqc/recovery').then(setRecoveryState).catch(() => {});
  };
  useEffect(() => {
    loadDevices();
    loadStorageAndRecovery();
  }, []);

  async function handleSaveRecoveryKey(e: React.FormEvent) {
    e.preventDefault();
    if (recoveryPass.length < 12) {
      setMsg('Recovery passphrase must be at least 12 characters.');
      return;
    }
    const enc = new TextEncoder();
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const baseKey = await crypto.subtle.importKey('raw', enc.encode(recoveryPass), 'PBKDF2', false, ['deriveKey']);
    const aesKey = await crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt, iterations: 210000, hash: 'SHA-256' },
      baseKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt'],
    );
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const clientEnvelopePayload = enc.encode(
      JSON.stringify({
        createdAt: new Date().toISOString(),
        deviceId: localStorage.getItem('zyro_device_id'),
        note: 'Client-sealed recovery envelope; server never sees passphrase.',
      }),
    );
    const sealed = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, aesKey, clientEnvelopePayload);
    const toB64 = (b: Uint8Array) => btoa(String.fromCharCode(...b));
    await apiFetch('/pqc/recovery', {
      method: 'PUT',
      body: JSON.stringify({
        keyEnvelopeB64: JSON.stringify({ iv: toB64(iv), ct: toB64(new Uint8Array(sealed)) }),
        saltB64: toB64(salt),
        hintLabel: recoveryHint || 'Personal Recovery Secret',
        algorithm: 'BACKUP-PBKDF2-SHA256+AES-256-GCM',
      }),
    });
    setRecoveryPass('');
    setMsg('Encrypted recovery envelope saved (passphrase stayed strictly on device).');
    loadStorageAndRecovery();
  }

  async function handleExport() {
    const data = await apiFetch('/auth/export');
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `zyro-connect-export-${currentUser.username}.json`;
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <div className="p-6 max-w-3xl mx-auto space-y-5">
      <h2 className="text-xl font-bold flex items-center gap-2">
        <Settings className="w-5 h-5 text-[#00A3FF]" /> Settings, Privacy & Linked Devices
      </h2>

      {msg && <div className="p-3 rounded-xl bg-[#00A3FF]/15 border border-[#00A3FF]/35 text-xs text-[#BFE8FF]">{msg}</div>}

      {/* Zero-Knowledge Storage & Google Drive Quota */}
      <div className="p-5 rounded-2xl border border-[#183058] bg-[#081226]/80 space-y-3">
        <h3 className="font-semibold text-sm flex items-center gap-2">
          <Lock className="w-4 h-4 text-[#00A3FF]" /> Zero-Knowledge Storage (User-Owned Google Drive)
        </h3>
        {driveStatus ? (
          <div className="space-y-2 text-xs text-[#8EA7CF]">
            <div className="flex justify-between">
              <span>App Storage Allowance (1 GB max)</span>
              <span className="font-mono text-white">
                {((driveStatus.usedBytes || 0) / (1024 * 1024)).toFixed(2)} MB / {((driveStatus.limitBytes || 1073741824) / (1024 * 1024)).toFixed(0)} MB
              </span>
            </div>
            <div className="w-full h-2 rounded-full bg-[#0F1F3D] overflow-hidden">
              <div
                className="h-full bg-[#00A3FF]"
                style={{ width: `${Math.min(100, ((driveStatus.usedBytes || 0) / (driveStatus.limitBytes || 1073741824)) * 100)}%` }}
              />
            </div>
            <p className="text-[11px]">Files are chunk-encrypted client-side with unique 256-bit DEKs &amp; SHA-384 manifests before Drive upload.</p>
          </div>
        ) : (
          <p className="text-xs text-[#8EA7CF]">Connect your Google account via OAuth (`drive.file` + `drive.appdata` scopes) to store encrypted media &amp; backups.</p>
        )}
      </div>

      {/* Zero-Knowledge Recovery Metadata */}
      <div className="p-5 rounded-2xl border border-[#183058] bg-[#081226]/80 space-y-3">
        <h3 className="font-semibold text-sm flex items-center gap-2">
          <ShieldAlert className="w-4 h-4 text-[#00A3FF]" /> Encrypted Recovery Envelope
        </h3>
        <p className="text-[11px] text-amber-200">
          Warning: ZYRO Connect NEVER receives your recovery passphrase or private keys. If you lose all authorized devices AND forget your recovery secret, past encrypted history cannot be recovered.
        </p>
        <div className="text-xs text-[#8EA7CF]">
          Status: {recoveryState?.recoveryVersion ? `Configured (v${recoveryState.recoveryVersion} • ${recoveryState.hintLabel || 'No hint'})` : 'Not configured'}
        </div>
        <form onSubmit={handleSaveRecoveryKey} className="flex flex-wrap gap-2">
          <input
            type="text"
            value={recoveryHint}
            onChange={(e) => setRecoveryHint(e.target.value)}
            placeholder="Non-secret hint (e.g. Safe Card)"
            className="flex-1 bg-[#0F1F3D] border border-[#183058] rounded-xl px-3 py-2 text-xs"
          />
          <input
            type="password"
            value={recoveryPass}
            onChange={(e) => setRecoveryPass(e.target.value)}
            placeholder="Recovery secret (min 12 chars)"
            className="flex-1 bg-[#0F1F3D] border border-[#183058] rounded-xl px-3 py-2 text-xs"
          />
          <button type="submit" className="px-4 py-2 rounded-xl bg-[#00A3FF] text-[#040B1A] text-xs font-semibold">
            Seal &amp; Save
          </button>
        </form>
      </div>

      {/* Appearance & Accessibility */}
      <div className="p-5 rounded-2xl border border-[#183058] bg-[#081226]/80 space-y-4">
        <h3 className="font-semibold text-sm flex items-center gap-2"><Globe className="w-4 h-4 text-[#00A3FF]" /> Appearance, Language & Accessibility</h3>
        <div className="flex flex-wrap gap-3 items-center justify-between">
          <button onClick={onToggleTheme} className="px-4 py-2 rounded-xl bg-[#0F1F3D] border border-[#183058] text-xs flex items-center gap-2">
            {theme === 'dark' ? <Sun className="w-4 h-4 text-amber-300" /> : <Moon className="w-4 h-4 text-[#00A3FF]" />}
            Switch to {theme === 'dark' ? 'Light' : 'Dark'} Theme
          </button>
          <select value={locale} onChange={(e) => onChangeLocale(e.target.value)} className="bg-[#0F1F3D] border border-[#183058] rounded-xl px-3 py-2 text-xs">
            {SUPPORTED_LOCALES.map((l) => (
              <option key={l.code} value={l.code}>
                {l.nativeLabel} ({l.label}) {l.dir === 'rtl' ? '[RTL]' : ''}
              </option>
            ))}
          </select>
          <label className="flex items-center gap-2 text-xs cursor-pointer">
            <input type="checkbox" checked={reducedMotion} onChange={onToggleReducedMotion} className="accent-[#00A3FF]" />
            Reduced motion
          </label>
        </div>
      </div>

      {/* Linked Devices & Revocation */}
      <div className="p-5 rounded-2xl border border-[#183058] bg-[#081226]/80 space-y-3">
        <h3 className="font-semibold text-sm flex items-center gap-2"><Laptop className="w-4 h-4 text-[#00A3FF]" /> Linked Devices & Encryption Keys</h3>
        <div className="flex gap-2">
          <input
            value={linkTokenInput}
            onChange={(e) => setLinkTokenInput(e.target.value)}
            placeholder="Paste QR device link token to approve..."
            className="flex-1 bg-[#0F1F3D] border border-[#183058] rounded-xl px-3 py-2 text-xs"
          />
          <button
            onClick={async () => {
              await apiFetch('/auth/device-link/approve', { method: 'POST', body: JSON.stringify({ token: linkTokenInput }) });
              setLinkTokenInput('');
              setMsg('Device link request approved!');
            }}
            className="px-4 py-2 rounded-xl bg-[#00A3FF] text-[#040B1A] text-xs font-semibold"
          >
            Approve
          </button>
        </div>
        <div className="space-y-2">
          {devices.map((d) => (
            <div key={d.id} className="p-3 rounded-xl bg-[#0F1F3D]/70 border border-[#183058] flex items-center justify-between text-xs">
              <div>
                <div className="font-medium flex items-center gap-2">
                  {d.deviceName} <span className="text-[10px] text-[#8EA7CF]">({d.deviceType})</span>
                  {d.isRevoked && <span className="text-[10px] px-1.5 py-0.5 rounded bg-red-500/20 text-red-300">Revoked</span>}
                </div>
                <div className="text-[11px] text-[#6F88B0]">Last active: {new Date(d.lastActiveAt).toLocaleString()}</div>
              </div>
              {!d.isRevoked && (
                <button
                  onClick={() => apiFetch(`/auth/devices/${d.id}`, { method: 'DELETE' }).then(loadDevices)}
                  className="text-red-300 hover:text-red-200 text-xs"
                >
                  Revoke
                </button>
              )}
            </div>
          ))}
        </div>
      </div>

      {/* Data Rights & Account Controls */}
      <div className="p-5 rounded-2xl border border-[#183058] bg-[#081226]/80 space-y-3">
        <h3 className="font-semibold text-sm flex items-center gap-2"><Lock className="w-4 h-4 text-[#00A3FF]" /> Privacy & Account Data (DPDP Ready)</h3>
        <div className="flex flex-wrap gap-3">
          <button onClick={handleExport} className="px-4 py-2 rounded-xl bg-[#0F1F3D] border border-[#183058] text-xs flex items-center gap-2 hover:border-[#00A3FF]">
            <Download className="w-4 h-4" /> Export Account Data
          </button>
          <button onClick={onLogout} className="px-4 py-2 rounded-xl bg-[#0F1F3D] border border-[#183058] text-xs flex items-center gap-2 hover:border-[#00A3FF]">
            <LogOut className="w-4 h-4" /> Sign Out
          </button>
          <button
            onClick={async () => {
              if (!confirm('Delete your account? This revokes all devices and cannot be undone.')) return;
              await apiFetch('/auth/account', { method: 'DELETE' });
              onLogout();
            }}
            className="px-4 py-2 rounded-xl bg-red-500/15 border border-red-500/40 text-red-300 text-xs flex items-center gap-2"
          >
            <Trash2 className="w-4 h-4" /> Delete Account
          </button>
        </div>
        <div className="pt-3 border-t border-[#183058] text-[11px] text-[#6F88B0]">
          About ZYRO Connect v2.6 • Connect Beyond Boundaries. • View-once media and screenshot warnings cannot prevent external camera recording.
        </div>
      </div>
    </div>
  );
}
