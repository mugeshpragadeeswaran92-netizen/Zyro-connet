'use client';

import React, { useEffect, useRef, useState, useCallback } from 'react';
import dynamic from 'next/dynamic';
import { io, Socket } from 'socket.io-client';
import {
  MessageSquare,
  PhoneCall,
  CircleDot,
  Users,
  Sparkles,
  BookOpen,
  Settings,
  Search,
  Plus,
  Send,
  Lock,
  Phone,
  Video,
  Info,
  ShieldCheck,
  ShieldAlert,
  Paperclip,
  Smile,
  Mic,
  MicOff,
  VideoOff,
  PhoneOff,
  MonitorUp,
  CheckCheck,
  Check,
  Reply,
  Star,
  Pin,
  Trash2,
  Edit3,
  Copy,
  X,
  WifiOff,
  BarChart3,
} from 'lucide-react';
import {
  analyzeMessageForScam,
  getLocaleDir,
  MLS_PQC_CIPHER_SUITE,
  PQC_PROTOCOL_ID,
  t,
  type SafetyNumberResult,
} from '@zyro/shared';
import { apiFetch, clearAuthSession, getAccessToken, WS_BASE } from '@/lib/api';
import {
  GROUP_E2EE_PROTOCOL,
  computeSafetyNumber,
  createAndWrapGroupSenderKey,
  decryptMessage,
  decryptWithGroupSenderKey,
  encryptMessage,
  encryptWithGroupSenderKey,
  getOrCreateIdentityKeyPair,
  getStoredGroupSenderKey,
  unwrapAndStoreGroupSenderKey,
  type RecipientDeviceBundle,
} from '@/lib/e2ee';
import {
  acceptChangedPeerKey,
  cacheMessages,
  checkOrPinPeerKey,
  enqueueOutbox,
  getCachedMessages,
  getDraft,
  listOutbox,
  removeFromOutbox,
  saveDraft,
} from '@/lib/idb';
import { encryptFileForUpload } from '@/lib/media-crypto';
import {
  acceptChangedPeerPqcIdentity,
  advanceMlsRatchetPcs,
  decryptDirectPqcMessage,
  decryptMlsGroupMessageFromApi,
  encryptDirectPqcMessage,
  encryptFileChunkedPqc,
  encryptMlsGroupMessageForApi,
  ensureAndRegisterWebPqcIdentity,
  ensureMlsGroupSession,
  pinOrCheckPeerPqcIdentity,
  type PeerPqcDevice,
  type StoredWebPqcIdentity,
} from '@/lib/pqc-client';
import type { ActiveCallState } from './CallOverlay';

const AuthScreen = dynamic(() => import('./AuthScreen').then((m) => m.AuthScreen), { ssr: false });
const CallsPanel = dynamic(() => import('./EcosystemPanels').then((m) => m.CallsPanel), { ssr: false });
const CommunitiesPanel = dynamic(() => import('./EcosystemPanels').then((m) => m.CommunitiesPanel), { ssr: false });
const EcosystemModesPanel = dynamic(() => import('./EcosystemPanels').then((m) => m.EcosystemModesPanel), { ssr: false });
const SettingsPanel = dynamic(() => import('./EcosystemPanels').then((m) => m.SettingsPanel), { ssr: false });
const UpdatesPanel = dynamic(() => import('./EcosystemPanels').then((m) => m.UpdatesPanel), { ssr: false });
const ZyroAiPanel = dynamic(() => import('./EcosystemPanels').then((m) => m.ZyroAiPanel), { ssr: false });
const CallOverlay = dynamic(() => import('./CallOverlay').then((m) => m.CallOverlay), { ssr: false });
const NewChatModal = dynamic(() => import('./ChatModals').then((m) => m.NewChatModal), { ssr: false });
const NewGroupModal = dynamic(() => import('./ChatModals').then((m) => m.NewGroupModal), { ssr: false });
const PollModal = dynamic(() => import('./ChatModals').then((m) => m.PollModal), { ssr: false });

type NavTab = 'chats' | 'calls' | 'updates' | 'communities' | 'ai' | 'modes' | 'settings';
type MsgSecurityBadge = 'PQC PROTECTED' | 'HYBRID PROTECTED' | 'CLASSICAL — NOT ALLOWED' | 'IDENTITY NOT VERIFIED';

export function ZyroApp() {
  const [currentUser, setCurrentUser] = useState<any>(null);
  const [authChecked, setAuthChecked] = useState(false);
  const [activeTab, setActiveTab] = useState<NavTab>('chats');
  const [theme, setTheme] = useState<'dark' | 'light'>('dark');
  const [locale, setLocale] = useState('en');
  const [reducedMotion, setReducedMotion] = useState(false);

  const [conversations, setConversations] = useState<any[]>([]);
  const [activeConvId, setActiveConvId] = useState<string | null>(null);
  const [messages, setMessages] = useState<any[]>([]);
  const [decryptedMap, setDecryptedMap] = useState<Record<string, string>>({});
  const [msgBadgeMap, setMsgBadgeMap] = useState<Record<string, MsgSecurityBadge>>({});
  const [pqcIdentity, setPqcIdentity] = useState<StoredWebPqcIdentity | null>(null);
  const [convPolicy, setConvPolicy] = useState<any>(null);
  const [memberPqcMap, setMemberPqcMap] = useState<Record<string, PeerPqcDevice[]>>({});
  const [pqcBlockedReason, setPqcBlockedReason] = useState<string | null>(null);
  const [fileIntegrityLabel, setFileIntegrityLabel] = useState<'FILE INTEGRITY VERIFIED' | 'FILE INTEGRITY FAILED' | null>(null);
  const [pcsRotating, setPcsRotating] = useState(false);
  const [recordingVoice, setRecordingVoice] = useState(false);
  const [composer, setComposer] = useState('');
  const [replyTo, setReplyTo] = useState<any>(null);
  const [editingMsg, setEditingMsg] = useState<any>(null);
  const [searchFilter, setSearchFilter] = useState('');
  const [msgSearch, setMsgSearch] = useState('');
  const [showInfoPanel, setShowInfoPanel] = useState(false);
  const [safetyNumber, setSafetyNumber] = useState<SafetyNumberResult | null>(null);
  const [keyChangeWarning, setKeyChangeWarning] = useState<{
    userId: string;
    deviceId: string;
    previousFingerprint: string;
    newFingerprint: string;
    pqcDevice?: PeerPqcDevice;
  } | null>(null);
  const [typingMap, setTypingMap] = useState<Record<string, string>>({});
  const [wsConnected, setWsConnected] = useState(false);
  const [showEmojiPicker, setShowEmojiPicker] = useState(false);

  // Modals
  const [showNewChat, setShowNewChat] = useState(false);
  const [userSearchQ, setUserSearchQ] = useState('');
  const [userSearchResults, setUserSearchResults] = useState<any[]>([]);
  const [showNewGroup, setShowNewGroup] = useState(false);
  const [groupTitle, setGroupTitle] = useState('');
  const [groupMemberIds, setGroupMemberIds] = useState<string[]>([]);
  const [showPollModal, setShowPollModal] = useState(false);
  const [pollQuestion, setPollQuestion] = useState('');
  const [pollOptions, setPollOptions] = useState(['', '']);

  // WebRTC Calling state
  const [callState, setCallState] = useState<ActiveCallState | null>(null);
  const mediaRecorderRef = useRef<MediaRecorder | null>(null);
  const voiceChunksRef = useRef<BlobPart[]>([]);

  const socketRef = useRef<Socket | null>(null);
  const pcRef = useRef<RTCPeerConnection | null>(null);
  const localVideoRef = useRef<HTMLVideoElement | null>(null);
  const remoteVideoRef = useRef<HTMLVideoElement | null>(null);
  const localStreamRef = useRef<MediaStream | null>(null);
  const messagesEndRef = useRef<HTMLDivElement | null>(null);

  const activeConv = conversations.find((c) => c.id === activeConvId) || null;
  const peerMember =
    activeConv?.type === 'DIRECT'
      ? activeConv.members?.find((m: any) => m.userId !== currentUser?.id)?.user
      : null;
  const peerPubKey = peerMember?.devices?.[0]?.identityKeyPub ?? null;

  // Apply theme & RTL direction
  useEffect(() => {
    document.documentElement.classList.toggle('dark', theme === 'dark');
    document.documentElement.dir = getLocaleDir(locale);
    document.documentElement.classList.toggle('reduced-motion', reducedMotion);
  }, [theme, locale, reducedMotion]);

  // Register PWA service worker
  useEffect(() => {
    if (typeof window !== 'undefined' && 'serviceWorker' in navigator) {
      navigator.serviceWorker.register('/sw.js').catch(() => {});
    }
  }, []);

  // Restore session & register PQC device identity
  useEffect(() => {
    const token = getAccessToken();
    if (!token) {
      setAuthChecked(true);
      return;
    }
    apiFetch('/users/me')
      .then(async (u) => {
        setCurrentUser(u);
        setLocale(u.preferredLocale || 'en');
        const devId = localStorage.getItem('zyro_device_id');
        if (devId) {
          const id = await ensureAndRegisterWebPqcIdentity(devId).catch(() => null);
          if (id) setPqcIdentity(id);
        }
      })
      .catch(() => clearAuthSession())
      .finally(() => setAuthChecked(true));
  }, []);

  const loadConversations = useCallback(async () => {
    try {
      const list = await apiFetch('/conversations');
      setConversations(list);
      return list;
    } catch {
      return [];
    }
  }, []);

  const ensureGroupSenderKey = useCallback(async (convId: string, epoch: number, senderDeviceId?: string) => {
    const myDeviceId = typeof window !== 'undefined' ? localStorage.getItem('zyro_device_id') || '' : '';
    const targetSenderDevice = senderDeviceId || myDeviceId;
    if (!targetSenderDevice) return null;

    const cached = await getStoredGroupSenderKey(convId, epoch, targetSenderDevice);
    if (cached) return cached;

    const keyState = await apiFetch(`/conversations/${convId}/keys?epoch=${epoch}`);
    const match = (keyState.envelopes || []).find(
      (e: any) => e.epoch === epoch && e.senderDeviceId === targetSenderDevice,
    );
    if (match) {
      return unwrapAndStoreGroupSenderKey({
        conversationId: convId,
        epoch: match.epoch,
        senderDeviceId: match.senderDeviceId,
        senderPublicKeyJwk: match.senderPublicKeyJwk,
        wrappedKey: match.wrappedKey,
        wrapIv: match.wrapIv,
      });
    }

    if (targetSenderDevice === myDeviceId) {
      const recipients: RecipientDeviceBundle[] = [];
      for (const m of keyState.members || []) {
        for (const d of m.user?.devices || []) {
          recipients.push({
            userId: m.userId,
            deviceId: d.id,
            identityKeyPub: d.identityKeyPub,
          });
        }
      }
      if (recipients.length === 0) return null;
      const created = await createAndWrapGroupSenderKey({
        conversationId: convId,
        epoch,
        senderDeviceId: myDeviceId,
        recipients,
      });
      await apiFetch(`/conversations/${convId}/keys/distribute`, {
        method: 'POST',
        body: JSON.stringify({
          epoch,
          senderPublicKeyJwk: created.senderPublicKeyJwk,
          envelopes: created.envelopes,
        }),
      });
      return created.senderKey;
    }

    return null;
  }, []);

  const decryptMessageList = useCallback(
    async (
      list: any[],
      convId: string,
      pubKey: string | null,
      overridePolicy?: any,
      overrideMemberPqc?: Record<string, PeerPqcDevice[]>,
    ) => {
      const entries: Record<string, string> = {};
      const badges: Record<string, MsgSecurityBadge> = {};
      const policyRank = overridePolicy?.minSecurityRank ?? convPolicy?.minSecurityRank ?? 200;
      const pqcMap = overrideMemberPqc || memberPqcMap;
      const myDevId = typeof window !== 'undefined' ? localStorage.getItem('zyro_device_id') || '' : '';
      const activeId = pqcIdentity || (myDevId ? await ensureAndRegisterWebPqcIdentity(myDevId).catch(() => null) : null);

      for (const m of list) {
        if (m.deletedForEveryone) {
          entries[m.id] = '🚫 This message was deleted';
          continue;
        }
        if (!m.isEncrypted) {
          entries[m.id] = m.plaintextContent || '';
          continue;
        }
        if (!m.ciphertext || !m.iv) continue;

        const senderDevices = pqcMap[m.senderId] || [];
        const senderPqcDev =
          senderDevices.find((d) => d.deviceId === m.senderDeviceId) ||
          (m.senderDeviceId === activeId?.deviceId && activeId
            ? { mlDsa65PublicKeyB64: activeId.mlDsa65PublicKeyB64 }
            : undefined);

        if (m.protocol === PQC_PROTOCOL_ID) {
          try {
            if (!activeId) throw new Error('Local PQC identity unavailable.');
            const dec = await decryptDirectPqcMessage({
              message: m,
              conversationId: convId,
              myIdentity: activeId,
              senderMlDsa65PublicKeyB64: senderPqcDev?.mlDsa65PublicKeyB64,
            });
            entries[m.id] = dec.plaintext;
            badges[m.id] = dec.verifiedSender ? 'PQC PROTECTED' : 'IDENTITY NOT VERIFIED';
          } catch (err: any) {
            entries[m.id] = `[${err?.message || 'PQC decryption or sender verification failed'}]`;
            badges[m.id] = 'IDENTITY NOT VERIFIED';
          }
        } else if (m.protocol === MLS_PQC_CIPHER_SUITE) {
          try {
            if (!activeId) throw new Error('Local PQC identity unavailable.');
            const dec = await decryptMlsGroupMessageFromApi({
              message: m,
              conversationId: convId,
              myIdentity: activeId,
              senderMlDsa65PublicKeyB64: senderPqcDev?.mlDsa65PublicKeyB64,
              trustedPeers: Object.values(pqcMap).flat(),
            });
            entries[m.id] = dec.plaintext;
            badges[m.id] = dec.verifiedSender ? 'PQC PROTECTED' : 'IDENTITY NOT VERIFIED';
          } catch (err: any) {
            entries[m.id] = `[${err?.message || 'MLS group decryption failed'}]`;
            badges[m.id] = 'IDENTITY NOT VERIFIED';
          }
        } else {
          // Classical v2 message
          if (policyRank >= 300) {
            entries[m.id] = '[CLASSICAL — NOT ALLOWED under HYBRID_PQ_REQUIRED security policy]';
            badges[m.id] = 'CLASSICAL — NOT ALLOWED';
            continue;
          }
          badges[m.id] = 'HYBRID PROTECTED';
          if (m.protocol === GROUP_E2EE_PROTOCOL) {
            try {
              const epoch = m.groupEpoch || 1;
              const senderKey = await ensureGroupSenderKey(convId, epoch, m.senderDeviceId);
              if (senderKey) {
                entries[m.id] = await decryptWithGroupSenderKey(m.ciphertext, m.iv, senderKey, {
                  conversationId: convId,
                  senderDeviceId: m.senderDeviceId || 'unknown-device',
                  groupEpoch: epoch,
                  clientMessageId: m.clientMessageId || m.id,
                  protocol: m.protocol || GROUP_E2EE_PROTOCOL,
                  envelopeVersion: m.envelopeVersion || 2,
                });
              } else {
                entries[m.id] = '[Encrypted group message — awaiting epoch sender key]';
              }
            } catch {
              entries[m.id] = '[Encrypted group message — sender key unavailable or rotated]';
            }
          } else {
            entries[m.id] = await decryptMessage(m.ciphertext, m.iv, convId, m.protocol, pubKey);
          }
        }
      }
      setDecryptedMap((prev) => ({ ...prev, ...entries }));
      setMsgBadgeMap((prev) => ({ ...prev, ...badges }));
    },
    [ensureGroupSenderKey, convPolicy?.minSecurityRank, memberPqcMap, pqcIdentity],
  );

  // Socket.IO connection & offline queue flush
  useEffect(() => {
    if (!currentUser) return;
    loadConversations();

    const socket = io(WS_BASE, {
      auth: { token: getAccessToken() },
      transports: ['websocket', 'polling'],
    });
    socketRef.current = socket;

    socket.on('connect', async () => {
      setWsConnected(true);
      // Flush offline outbox queue
      const queued = await listOutbox();
      for (const q of queued) {
        socket.emit('message:send', q, (ack: any) => {
          if (ack?.ok) removeFromOutbox(q.clientMessageId);
        });
      }
    });

    socket.on('disconnect', () => setWsConnected(false));

    socket.on('message:new', async (msg: any) => {
      setConversations((prev) =>
        prev.map((c) => (c.id === msg.conversationId ? { ...c, lastMessage: msg, updatedAt: msg.createdAt } : c)),
      );
      if (msg.conversationId === activeConvId) {
        setMessages((prev) => (prev.some((p) => p.id === msg.id) ? prev : [...prev, msg]));
        await decryptMessageList([msg], msg.conversationId, peerPubKey);
        socket.emit('message:read', { conversationId: msg.conversationId, messageIds: [msg.id] });
      } else {
        loadConversations();
      }
    });

    socket.on('typing:update', (data: { conversationId: string; userId: string; username: string; isTyping: boolean }) => {
      if (data.userId === currentUser.id) return;
      setTypingMap((prev) => {
        const next = { ...prev };
        if (data.isTyping) next[data.conversationId] = `@${data.username} is typing...`;
        else delete next[data.conversationId];
        return next;
      });
    });

    socket.on('presence:update', ({ userId, isOnline, lastSeenAt }: any) => {
      setConversations((prev) =>
        prev.map((c) => ({
          ...c,
          members: c.members?.map((m: any) =>
            m.userId === userId ? { ...m, user: { ...m.user, isOnline, lastSeenAt } } : m,
          ),
        })),
      );
    });

    socket.on('call:incoming', ({ call, offer }: any) => {
      setCallState({
        active: true,
        incoming: true,
        callId: call.id,
        conversationId: call.conversationId,
        peerUserId: call.initiatorId,
        peerName: call.initiator?.displayName || 'Incoming Call',
        type: call.type,
        offer,
        duration: 0,
        muted: false,
        camOff: call.type === 'VOICE',
      });
    });

    socket.on('call:answered', async ({ answer }: any) => {
      if (pcRef.current && answer) {
        await pcRef.current.setRemoteDescription(new RTCSessionDescription(answer));
      }
    });

    socket.on('call:ice', async ({ candidate }: any) => {
      if (pcRef.current && candidate) {
        await pcRef.current.addIceCandidate(new RTCIceCandidate(candidate)).catch(() => {});
      }
    });

    socket.on('call:ended', () => cleanupCall());
    socket.on('call:rejected', () => cleanupCall());

    return () => {
      socket.disconnect();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [currentUser, activeConvId, peerPubKey]);

  // Call duration timer
  useEffect(() => {
    if (!callState?.active || callState.incoming) return;
    const timer = setInterval(() => {
      setCallState((prev) => (prev ? { ...prev, duration: prev.duration + 1 } : null));
    }, 1000);
    return () => clearInterval(timer);
  }, [callState?.active, callState?.incoming]);

  // Load messages, PQC security policy, peer PQC keys & drafts when switching active conversation
  useEffect(() => {
    if (!activeConvId) return;
    socketRef.current?.emit('conversation:join', { conversationId: activeConvId });

    getDraft(activeConvId).then(setComposer);
    setPqcBlockedReason(null);
    setFileIntegrityLabel(null);

    (async () => {
      const convObj = conversations.find((c) => c.id === activeConvId);
      const policy = await apiFetch(`/pqc/conversations/${activeConvId}/policy`).catch(() => null);
      setConvPolicy(policy);

      const pqcMap: Record<string, PeerPqcDevice[]> = {};
      for (const m of convObj?.members || []) {
        const keys = await apiFetch<PeerPqcDevice[]>(`/pqc/users/${m.userId}/keys`).catch(() => []);
        pqcMap[m.userId] = keys;
        if (m.userId !== currentUser?.id && keys.length > 0) {
          const pinRes = await pinOrCheckPeerPqcIdentity(m.userId, keys[0]).catch(() => null);
          if (pinRes?.status === 'CHANGED') {
            setKeyChangeWarning({
              userId: m.userId,
              deviceId: keys[0].deviceId,
              previousFingerprint: pinRes.previousFingerprint || '',
              newFingerprint: pinRes.newFingerprint,
              pqcDevice: keys[0],
            });
          }
        }
      }
      setMemberPqcMap(pqcMap);

      const myDevId = typeof window !== 'undefined' ? localStorage.getItem('zyro_device_id') || '' : '';
      const activeId = pqcIdentity || (myDevId ? await ensureAndRegisterWebPqcIdentity(myDevId).catch(() => null) : null);
      if (activeId && !pqcIdentity) setPqcIdentity(activeId);

      const allPeers = Object.values(pqcMap).flat();
      const everyMemberHasKeyPkg =
        Boolean(activeId) &&
        (convObj?.members || []).length > 0 &&
        (convObj?.members || []).every((m: any) =>
          (pqcMap[m.userId] || []).some((d) => Boolean(d.keyPackageB64)),
        );

      // Fail-closed check when HYBRID_PQ_REQUIRED is enforced
      if ((policy?.minSecurityRank ?? 200) >= 300) {
        const memberIds: string[] = (convObj?.members || []).map((m: any) => m.userId);
        const missingPq = memberIds.filter((uid) => (pqcMap[uid] || []).length === 0);
        if (!activeId) {
          setPqcBlockedReason('CLASSICAL — NOT ALLOWED: This device lacks a registered PQC identity.');
        } else if (missingPq.length > 0) {
          setPqcBlockedReason(
            `CLASSICAL — NOT ALLOWED: ${missingPq.length} participant(s) have no active PQC device key.`,
          );
        } else if (convObj && (convObj.type !== 'DIRECT' || everyMemberHasKeyPkg)) {
          const pkgs = allPeers
            .map((d) => d.keyPackageB64)
            .filter((k): k is string => Boolean(k));
          try {
            await ensureMlsGroupSession({
              conversationId: activeConvId,
              myIdentity: activeId,
              memberKeyPackagesB64: pkgs,
              trustedPeers: allPeers,
            });
          } catch (mlsErr: any) {
            setPqcBlockedReason(mlsErr?.message || 'MLS PQC session verification failed.');
          }
        }
      } else if (convObj && activeId && everyMemberHasKeyPkg) {
        const pkgs = allPeers.map((d) => d.keyPackageB64).filter((k): k is string => Boolean(k));
        try {
          await ensureMlsGroupSession({
            conversationId: activeConvId,
            myIdentity: activeId,
            memberKeyPackagesB64: pkgs,
            trustedPeers: allPeers,
          });
        } catch {
          // Preferred policy still allows static X-Wing fallback if MLS sync hasn't started
        }
      }

      const cached = await getCachedMessages(activeConvId);
      if (cached.length) {
        setMessages(cached);
        await decryptMessageList(cached, activeConvId, peerPubKey, policy, pqcMap);
      }

      const list = await apiFetch(`/conversations/${activeConvId}/messages`).catch(() => null);
      if (list) {
        setMessages(list);
        await cacheMessages(activeConvId, list);
        await decryptMessageList(list, activeConvId, peerPubKey, policy, pqcMap);
        await apiFetch(`/conversations/${activeConvId}/read`, { method: 'POST', body: JSON.stringify({}) }).catch(() => {});
      }
    })();

    // Compute real Safety Number for 1:1 conversations
    if (peerPubKey) {
      getOrCreateIdentityKeyPair().then(async (kp) => {
        const sn = await computeSafetyNumber(kp.publicJwkString, peerPubKey);
        setSafetyNumber(sn);
      });
    } else {
      setSafetyNumber(null);
    }
  }, [activeConvId, peerPubKey, decryptMessageList, conversations, currentUser?.id, pqcIdentity]);

  useEffect(() => {
    messagesEndRef.current?.scrollIntoView({ behavior: reducedMotion ? 'auto' : 'smooth' });
  }, [messages.length, reducedMotion]);

  // Username search
  useEffect(() => {
    if (userSearchQ.trim().length < 2) {
      setUserSearchResults([]);
      return;
    }
    const id = setTimeout(() => {
      apiFetch(`/users/search?q=${encodeURIComponent(userSearchQ)}`).then(setUserSearchResults).catch(() => {});
    }, 250);
    return () => clearTimeout(id);
  }, [userSearchQ]);

  async function encryptForActiveConversation(
    plaintext: string,
    clientMessageId: string,
  ): Promise<{
    ciphertext: string;
    iv: string;
    protocol: string;
    algorithm?: string;
    keyWrapsJson?: string;
    senderAuthSigB64?: string;
    senderPqcFingerprint?: string;
    policyVersion?: number;
    groupEpoch?: number;
    envelopeVersion?: number;
  }> {
    if (!activeConvId) throw new Error('No active conversation.');
    if (pqcBlockedReason) throw new Error(pqcBlockedReason);

    const policyRank = convPolicy?.minSecurityRank ?? 200;
    const policyVersion = convPolicy?.policyVersion ?? 1;
    const myDevId = typeof window !== 'undefined' ? localStorage.getItem('zyro_device_id') || '' : '';
    const activeId = pqcIdentity || (myDevId ? await ensureAndRegisterWebPqcIdentity(myDevId).catch(() => null) : null);

    const allPqcPeers = Object.values(memberPqcMap).flat();
    const everyMemberHasPq =
      Boolean(activeId) &&
      (activeConv?.members || []).every((m: any) => (memberPqcMap[m.userId] || []).length > 0);

    if (policyRank >= 300 && !everyMemberHasPq) {
      throw new Error('CLASSICAL — NOT ALLOWED: Conversation requires HYBRID_PQ_REQUIRED across all participants.');
    }

    if (activeConv?.type === 'GROUP' || activeConv?.type === 'COMMUNITY_ANNOUNCEMENT') {
      const epoch = activeConv.groupEpoch || 1;
      if (everyMemberHasPq && activeId) {
        const pkgs = allPqcPeers.map((d) => d.keyPackageB64).filter((k): k is string => Boolean(k));
        await ensureMlsGroupSession({
          conversationId: activeConvId,
          myIdentity: activeId,
          memberKeyPackagesB64: pkgs,
          trustedPeers: allPqcPeers,
        });
        return encryptMlsGroupMessageForApi({
          conversationId: activeConvId,
          plaintext,
          clientMessageId,
          groupEpoch: epoch,
          myIdentity: activeId,
          policyVersion,
        });
      }

      if (policyRank >= 300) {
        throw new Error('CLASSICAL — NOT ALLOWED: MLS PQC session required.');
      }

      const senderKey = await ensureGroupSenderKey(activeConvId, epoch);
      if (!senderKey) {
        throw new Error('Could not establish group sender key for authorized member devices.');
      }
      const res = await encryptWithGroupSenderKey(plaintext, senderKey, {
        conversationId: activeConvId,
        senderDeviceId: myDevId || 'unknown-device',
        groupEpoch: epoch,
        clientMessageId,
        protocol: GROUP_E2EE_PROTOCOL,
        envelopeVersion: 2,
      });
      return { ...res, groupEpoch: epoch };
    }

    // 1:1 Direct Message: Prefer 2-party RFC 9420 MLS (X-Wing + ML-DSA-65) for continuous FS/PCS
    // whenever every participant has an active KeyPackage; otherwise use X-Wing hybrid PQC envelope.
    if (everyMemberHasPq && activeId) {
      const dmKeyPackages = allPqcPeers.map((d) => d.keyPackageB64).filter((k): k is string => Boolean(k));
      const everyMemberHasKeyPackage = (activeConv?.members || []).every((m: any) =>
        (memberPqcMap[m.userId] || []).some((d) => Boolean(d.keyPackageB64)),
      );
      if (everyMemberHasKeyPackage && dmKeyPackages.length >= 2) {
        const mlsSession = await ensureMlsGroupSession({
          conversationId: activeConvId,
          myIdentity: activeId,
          memberKeyPackagesB64: dmKeyPackages,
          trustedPeers: allPqcPeers,
        });
        const epoch = Math.max(activeConv?.groupEpoch || 1, mlsSession.epoch || 1);
        return encryptMlsGroupMessageForApi({
          conversationId: activeConvId,
          plaintext,
          clientMessageId,
          groupEpoch: epoch,
          myIdentity: activeId,
          policyVersion,
        });
      }
      const recipientPqcDevices = (memberPqcMap[peerMember?.id] || []).filter((d) => d.deviceId !== activeId.deviceId);
      return encryptDirectPqcMessage({
        plaintext,
        conversationId: activeConvId,
        clientMessageId,
        senderIdentity: activeId,
        recipientDevices: recipientPqcDevices,
        policyVersion,
      });
    }

    if (policyRank >= 300) {
      throw new Error('CLASSICAL — NOT ALLOWED: Peer lacks an active PQC key for this conversation.');
    }
    return encryptMessage(plaintext, activeConvId, peerPubKey);
  }

  async function handleSendMessage(e: React.FormEvent) {
    e.preventDefault();
    if (!composer.trim() || !activeConvId) return;

    const plaintext = composer.trim();
    const clientMessageId = editingMsg?.clientMessageId || crypto.randomUUID();
    let encResult;
    try {
      encResult = await encryptForActiveConversation(plaintext, clientMessageId);
    } catch (err: any) {
      alert(err?.message || 'Encryption failed.');
      return;
    }

    const {
      ciphertext,
      iv,
      protocol,
      algorithm,
      keyWrapsJson,
      senderAuthSigB64,
      senderPqcFingerprint,
      policyVersion,
      groupEpoch,
      envelopeVersion,
    } = encResult;

    if (editingMsg) {
      const updated = await apiFetch(`/conversations/messages/${editingMsg.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ ciphertext, iv, ...(senderAuthSigB64 ? { senderAuthSigB64 } : {}) }),
      });
      setMessages((prev) => prev.map((m) => (m.id === updated.id ? updated : m)));
      setDecryptedMap((prev) => ({ ...prev, [updated.id]: plaintext }));
      setEditingMsg(null);
      setComposer('');
      saveDraft(activeConvId, '');
      return;
    }

    const payload = {
      conversationId: activeConvId,
      clientMessageId,
      ciphertext,
      iv,
      protocol,
      ...(algorithm ? { algorithm } : {}),
      ...(keyWrapsJson ? { keyWrapsJson } : {}),
      ...(senderAuthSigB64 ? { senderAuthSigB64 } : {}),
      ...(senderPqcFingerprint ? { senderPqcFingerprint } : {}),
      ...(policyVersion ? { policyVersion } : {}),
      envelopeVersion: envelopeVersion ?? 2,
      ...(groupEpoch ? { groupEpoch } : {}),
      type: 'TEXT',
      replyToMessageId: replyTo?.id,
    };

    socketRef.current?.emit('typing:stop', { conversationId: activeConvId });

    // V2 reliability rule: NEVER clear the composer before server acceptance or durable outbox queue
    if (wsConnected && socketRef.current) {
      socketRef.current.emit('message:send', payload, (ack: any) => {
        if (ack?.ok && ack.message) {
          setMessages((prev) => (prev.some((p) => p.id === ack.message.id) ? prev : [...prev, ack.message]));
          setDecryptedMap((prev) => ({ ...prev, [ack.message.id]: plaintext }));
          if (protocol === PQC_PROTOCOL_ID || protocol === MLS_PQC_CIPHER_SUITE) {
            setMsgBadgeMap((prev) => ({ ...prev, [ack.message.id]: 'PQC PROTECTED' }));
          }
          setComposer('');
          setReplyTo(null);
          saveDraft(activeConvId, '');
        } else {
          alert(ack?.error || 'Message was not accepted by the server.');
        }
      });
    } else {
      await enqueueOutbox({ ...payload, createdAt: Date.now() });
      const res = await apiFetch(`/conversations/${activeConvId}/messages`, {
        method: 'POST',
        body: JSON.stringify(payload),
      }).catch(() => null);
      if (res) {
        await removeFromOutbox(clientMessageId);
        setMessages((prev) => [...prev, res]);
        setDecryptedMap((prev) => ({ ...prev, [res.id]: plaintext }));
        if (protocol === PQC_PROTOCOL_ID || protocol === MLS_PQC_CIPHER_SUITE) {
          setMsgBadgeMap((prev) => ({ ...prev, [res.id]: 'PQC PROTECTED' }));
        }
        setComposer('');
        setReplyTo(null);
        saveDraft(activeConvId, '');
      }
    }
  }

  async function uploadAndSendEncryptedBlob(
    file: File,
    forcedType?: 'IMAGE' | 'VIDEO' | 'VOICE' | 'DOCUMENT',
  ) {
    if (!activeConvId) return;

    const policyRank = convPolicy?.minSecurityRank ?? 200;
    const myDevId = typeof window !== 'undefined' ? localStorage.getItem('zyro_device_id') || '' : '';
    const activeId = pqcIdentity || (myDevId ? await ensureAndRegisterWebPqcIdentity(myDevId).catch(() => null) : null);

    const recipientPqcDevices: PeerPqcDevice[] = [];
    for (const m of activeConv?.members || []) {
      for (const pd of memberPqcMap[m.userId] || []) {
        if (pd.deviceId !== activeId?.deviceId) {
          recipientPqcDevices.push({ ...pd, userId: m.userId });
        }
      }
    }

    const canUsePqcMedia =
      Boolean(activeId) &&
      (activeConv?.members || []).every((m: any) => (memberPqcMap[m.userId] || []).length > 0);

    if (policyRank >= 300 && !canUsePqcMedia) {
      setFileIntegrityLabel('FILE INTEGRITY FAILED');
      alert('CLASSICAL — NOT ALLOWED: Cannot upload classical media envelope under HYBRID_PQ_REQUIRED policy.');
      return;
    }

    try {
      let encryptedBlob: Blob;
      let iv = '';
      let sha256 = '';
      let algorithm = 'MEDIA-AES-256-GCM+ECDH-P256-WRAP';
      let envelopesToDistribute: any[] = [];
      let senderPublicKeyJwk = '';
      let finalTagSha384: string | null = null;
      let chunkInfo: { chunkCount: number; chunkSizeBytes: number; encryptedManifestB64: string } | null = null;

      const fileClientMessageId = crypto.randomUUID();
      if (canUsePqcMedia && activeId) {
        const chunked = await encryptFileChunkedPqc({
          file,
          fileId: fileClientMessageId,
          conversationId: activeConvId,
          senderIdentity: activeId,
          recipientDevices: recipientPqcDevices,
        });
        encryptedBlob = chunked.encryptedBlob;
        iv = btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(12))));
        sha256 = chunked.sha256;
        algorithm = 'HYBRID-X25519-MLKEM768+HKDF-SHA384+AES-256-GCM';
        finalTagSha384 = chunked.finalTagSha384;
        chunkInfo = {
          chunkCount: chunked.chunkCount,
          chunkSizeBytes: chunked.chunkSizeBytes,
          encryptedManifestB64: chunked.encryptedManifestB64,
        };
        envelopesToDistribute = chunked.envelopes.map((env) => ({
          ...env,
          recipientUserId: env.recipientUserId || currentUser.id,
        }));
      } else {
        const recipients: RecipientDeviceBundle[] = [];
        for (const m of activeConv?.members || []) {
          for (const d of m.user?.devices || []) {
            recipients.push({ userId: m.userId, deviceId: d.id, identityKeyPub: d.identityKeyPub });
          }
        }
        const encrypted = await encryptFileForUpload(file, activeConvId, recipients, myDevId || 'unknown-device');
        encryptedBlob = encrypted.encryptedBlob;
        iv = encrypted.iv;
        sha256 = encrypted.sha256;
        senderPublicKeyJwk = encrypted.senderPublicKeyJwk;
        envelopesToDistribute = encrypted.envelopes;
      }

      const form = new FormData();
      form.append('file', encryptedBlob, `${file.name}.enc`);
      form.append('isEncrypted', 'true');
      form.append('iv', iv);
      form.append('sha256', sha256);
      form.append('conversationId', activeConvId);
      form.append('originalMimeType', file.type || 'application/octet-stream');
      form.append('algorithm', algorithm);

      const rec = await apiFetch('/ecosystem/media/upload', { method: 'POST', body: form });
      if (!canUsePqcMedia && envelopesToDistribute.length > 0) {
        await apiFetch(`/ecosystem/media/${rec.id}/keys`, {
          method: 'POST',
          body: JSON.stringify({
            senderPublicKeyJwk,
            envelopes: envelopesToDistribute,
          }),
        });
      }
      setFileIntegrityLabel('FILE INTEGRITY VERIFIED');

      const resolvedType =
        forcedType ||
        (file.type.startsWith('image/')
          ? 'IMAGE'
          : file.type.startsWith('video/')
            ? 'VIDEO'
            : file.type.startsWith('audio/')
              ? 'VOICE'
              : 'DOCUMENT');
      const prefix = resolvedType === 'VOICE' ? '🎙️ Encrypted voice note' : '📎 Encrypted attachment';
      const desc = `${prefix}${chunkInfo ? ` (${chunkInfo.chunkCount} chunks, SHA-384 ${finalTagSha384?.slice(0, 12)})` : ''}: ${rec.fileName} (${(rec.sizeBytes / 1024).toFixed(1)} KB)`;
      const msgEnc = await encryptForActiveConversation(desc, fileClientMessageId);
      socketRef.current?.emit('message:send', {
        conversationId: activeConvId,
        clientMessageId: fileClientMessageId,
        ciphertext: msgEnc.ciphertext,
        iv: msgEnc.iv,
        protocol: msgEnc.protocol,
        algorithm: msgEnc.algorithm,
        keyWrapsJson: msgEnc.keyWrapsJson,
        senderAuthSigB64: msgEnc.senderAuthSigB64,
        senderPqcFingerprint: msgEnc.senderPqcFingerprint,
        policyVersion: msgEnc.policyVersion,
        envelopeVersion: msgEnc.envelopeVersion ?? 2,
        ...(msgEnc.groupEpoch ? { groupEpoch: msgEnc.groupEpoch } : {}),
        type: resolvedType,
      });
    } catch (err: any) {
      setFileIntegrityLabel('FILE INTEGRITY FAILED');
      alert(err?.message || 'Encrypted media upload failed.');
    }
  }

  async function handleFileUpload(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    await uploadAndSendEncryptedBlob(file);
  }

  async function handleToggleVoiceNote() {
    if (recordingVoice && mediaRecorderRef.current) {
      mediaRecorderRef.current.stop();
      setRecordingVoice(false);
      return;
    }
    try {
      const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
      const recorder = new MediaRecorder(stream);
      voiceChunksRef.current = [];
      recorder.ondataavailable = (evt) => {
        if (evt.data.size > 0) voiceChunksRef.current.push(evt.data);
      };
      recorder.onstop = async () => {
        stream.getTracks().forEach((tr) => tr.stop());
        const audioBlob = new Blob(voiceChunksRef.current, { type: recorder.mimeType || 'audio/webm' });
        voiceChunksRef.current = [];
        if (audioBlob.size > 0) {
          const voiceFile = new File([audioBlob], `voice-note-${Date.now()}.webm`, {
            type: audioBlob.type || 'audio/webm',
          });
          await uploadAndSendEncryptedBlob(voiceFile, 'VOICE');
        }
      };
      mediaRecorderRef.current = recorder;
      recorder.start();
      setRecordingVoice(true);
    } catch (err: any) {
      alert(`Microphone access failed: ${err?.message || 'Unavailable'}`);
    }
  }

  function attachIceRecoveryHandlers(pc: RTCPeerConnection) {
    let restartedOnce = false;
    pc.oniceconnectionstatechange = () => {
      const state = pc.iceConnectionState;
      setCallState((prev) => (prev ? { ...prev, iceStatus: state } : null));
      if ((state === 'disconnected' || state === 'failed') && !restartedOnce) {
        restartedOnce = true;
        if (typeof pc.restartIce === 'function') {
          pc.restartIce();
        }
      }
    };
  }

  async function startCall(type: 'VOICE' | 'VIDEO') {
    if (!activeConvId || !peerMember) return;
    try {
      const ice = await apiFetch('/rtc/ice-servers');
      const stream = await navigator.mediaDevices.getUserMedia({ audio: true, video: type === 'VIDEO' });
      localStreamRef.current = stream;
      if (localVideoRef.current) localVideoRef.current.srcObject = stream;

      const pc = new RTCPeerConnection({ iceServers: ice.iceServers });
      pcRef.current = pc;
      attachIceRecoveryHandlers(pc);
      stream.getTracks().forEach((track) => pc.addTrack(track, stream));

      pc.ontrack = (evt) => {
        if (remoteVideoRef.current) remoteVideoRef.current.srcObject = evt.streams[0];
      };

      const offer = await pc.createOffer();
      await pc.setLocalDescription(offer);

      socketRef.current?.emit('call:initiate', { conversationId: activeConvId, callType: type, offer }, (ack: any) => {
        if (ack?.ok && ack.call) {
          setCallState({
            active: true,
            incoming: false,
            callId: ack.call.id,
            conversationId: activeConvId,
            peerUserId: peerMember.id,
            peerName: peerMember.displayName,
            type,
            duration: 0,
            muted: false,
            camOff: type === 'VOICE',
            iceStatus: pc.iceConnectionState,
          });
          pc.onicecandidate = (evt) => {
            if (evt.candidate) {
              socketRef.current?.emit('call:ice', { callId: ack.call.id, targetUserId: peerMember.id, candidate: evt.candidate });
            }
          };
        }
      });
    } catch (err: any) {
      alert(`Could not start ${type.toLowerCase()} call: ${err.message}`);
    }
  }

  async function acceptIncomingCall() {
    if (!callState?.callId || !callState.peerUserId) return;
    const ice = await apiFetch('/rtc/ice-servers');
    const stream = await navigator.mediaDevices.getUserMedia({ audio: true, video: callState.type === 'VIDEO' });
    localStreamRef.current = stream;
    if (localVideoRef.current) localVideoRef.current.srcObject = stream;

    const pc = new RTCPeerConnection({ iceServers: ice.iceServers });
    pcRef.current = pc;
    attachIceRecoveryHandlers(pc);
    stream.getTracks().forEach((track) => pc.addTrack(track, stream));
    pc.ontrack = (evt) => {
      if (remoteVideoRef.current) remoteVideoRef.current.srcObject = evt.streams[0];
    };
    pc.onicecandidate = (evt) => {
      if (evt.candidate) {
        socketRef.current?.emit('call:ice', { callId: callState.callId, targetUserId: callState.peerUserId, candidate: evt.candidate });
      }
    };
    await pc.setRemoteDescription(new RTCSessionDescription(callState.offer));
    const answer = await pc.createAnswer();
    await pc.setLocalDescription(answer);
    socketRef.current?.emit('call:answer', { callId: callState.callId, targetUserId: callState.peerUserId, answer });
    setCallState((prev) => (prev ? { ...prev, incoming: false, iceStatus: pc.iceConnectionState } : null));
  }

  function cleanupCall() {
    pcRef.current?.close();
    pcRef.current = null;
    localStreamRef.current?.getTracks().forEach((tr) => tr.stop());
    localStreamRef.current = null;
    setCallState(null);
  }

  async function toggleScreenShare() {
    if (!pcRef.current) return;
    const screenStream = await navigator.mediaDevices.getDisplayMedia({ video: true });
    const screenTrack = screenStream.getVideoTracks()[0];
    const sender = pcRef.current.getSenders().find((s) => s.track?.kind === 'video');
    if (sender) await sender.replaceTrack(screenTrack);
  }

  if (!authChecked) {
    return (
      <div className="min-h-screen flex flex-col items-center justify-center bg-[#040B1A] text-white gap-4">
        <img src="/zyro-logo.webp" alt="ZYRO Connect" className="w-24 h-24 rounded-2xl animate-pulse" />
        <p className="text-sm text-[#00D4FF] tracking-wide">Connecting Beyond Boundaries...</p>
      </div>
    );
  }

  if (!currentUser) {
    return <AuthScreen onAuthenticated={(user) => setCurrentUser(user)} />;
  }

  const filteredConvs = conversations.filter((c) => {
    if (!searchFilter.trim()) return true;
    const other = c.members?.find((m: any) => m.userId !== currentUser.id)?.user;
    const label = c.title || other?.displayName || other?.username || '';
    return label.toLowerCase().includes(searchFilter.toLowerCase());
  });

  const visibleMessages = messages.filter((m) => {
    if (!msgSearch.trim()) return true;
    const txt = decryptedMap[m.id] || '';
    return txt.toLowerCase().includes(msgSearch.toLowerCase());
  });

  const navItems: Array<{ id: NavTab; icon: any; label: string }> = [
    { id: 'chats', icon: MessageSquare, label: t(locale, 'nav.chats') },
    { id: 'calls', icon: PhoneCall, label: t(locale, 'nav.calls') },
    { id: 'updates', icon: CircleDot, label: t(locale, 'nav.updates') },
    { id: 'communities', icon: Users, label: t(locale, 'nav.communities') },
    { id: 'ai', icon: Sparkles, label: t(locale, 'nav.ai') },
    { id: 'modes', icon: BookOpen, label: 'Modes' },
    { id: 'settings', icon: Settings, label: t(locale, 'nav.settings') },
  ];

  return (
    <div className="h-screen w-screen flex flex-col md:flex-row overflow-hidden bg-[var(--bg-app)] text-[var(--text-primary)]">
      {/* Desktop Navigation Rail */}
      <aside className="hidden md:flex flex-col items-center justify-between w-16 py-4 bg-[#060E20] border-r border-[#183058] shrink-0">
        <div className="flex flex-col items-center gap-4">
          <img src="/zyro-logo.webp" alt="ZYRO" className="w-10 h-10 rounded-xl ring-1 ring-[#00A3FF]/40" />
          <nav className="flex flex-col gap-1.5 mt-2">
            {navItems.map((item) => {
              const Icon = item.icon;
              const active = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  onClick={() => setActiveTab(item.id)}
                  title={item.label}
                  className={`w-11 h-11 rounded-xl flex items-center justify-center transition ${
                    active ? 'bg-[#00A3FF] text-[#040B1A] shadow-md shadow-[#00A3FF]/30' : 'text-[#8EA7CF] hover:bg-[#102040] hover:text-white'
                  }`}
                >
                  <Icon className="w-5 h-5" />
                </button>
              );
            })}
          </nav>
        </div>
        <div className="flex flex-col items-center gap-2">
          <div
            className={`w-2.5 h-2.5 rounded-full ${wsConnected ? 'bg-emerald-400' : 'bg-amber-400'}`}
            title={wsConnected ? 'Connected (WebSocket live)' : 'Offline / reconnecting'}
          />
          <button
            onClick={() => setActiveTab('settings')}
            title={`@${currentUser.username}`}
            className="w-9 h-9 rounded-full bg-gradient-to-br from-[#0077CC] to-[#00D4FF] text-xs font-bold text-[#040B1A] flex items-center justify-center"
          >
            {(currentUser.displayName || 'Z').slice(0, 1).toUpperCase()}
          </button>
        </div>
      </aside>

      {/* Main Content Area */}
      <main className="flex-1 flex overflow-hidden pb-16 md:pb-0">
        {activeTab === 'chats' ? (
          <>
            {/* Conversation List Panel */}
            <section
              className={`${
                activeConvId ? 'hidden md:flex' : 'flex'
              } flex-col w-full md:w-80 lg:w-96 border-r border-[#183058] bg-[var(--bg-surface)] shrink-0`}
            >
              <div className="p-4 border-b border-[#183058] space-y-3">
                <div className="flex items-center justify-between">
                  <div>
                    <h1 className="font-bold text-lg tracking-tight flex items-center gap-2">
                      ZYRO Connect
                      {!wsConnected && <WifiOff className="w-4 h-4 text-amber-400" />}
                    </h1>
                    <p className="text-[11px] text-[#00D4FF]">@{currentUser.username} • E2EE Active</p>
                  </div>
                  <div className="flex gap-1.5">
                    <button
                      onClick={() => setShowNewGroup(true)}
                      title="New Group"
                      className="p-2 rounded-xl bg-[#0F1F3D] border border-[#183058] hover:border-[#00A3FF] text-[#8EA7CF] hover:text-white"
                    >
                      <Users className="w-4 h-4" />
                    </button>
                    <button
                      onClick={() => setShowNewChat(true)}
                      title="New Chat"
                      className="p-2 rounded-xl bg-[#00A3FF] text-[#040B1A] hover:brightness-110"
                    >
                      <Plus className="w-4 h-4" />
                    </button>
                  </div>
                </div>
                <div className="relative">
                  <Search className="w-4 h-4 text-[#6F88B0] absolute left-3 top-2.5" />
                  <input
                    value={searchFilter}
                    onChange={(e) => setSearchFilter(e.target.value)}
                    placeholder={`${t(locale, 'action.search')} conversations...`}
                    className="w-full bg-[var(--bg-elevated)] border border-[#183058] rounded-xl pl-9 pr-3 py-2 text-xs focus:outline-none focus:border-[#00A3FF]"
                  />
                </div>
              </div>

              <div className="flex-1 overflow-y-auto divide-y divide-[#183058]/50">
                {filteredConvs.length === 0 ? (
                  <div className="p-8 text-center text-xs text-[#8EA7CF] space-y-2">
                    <p>No conversations yet.</p>
                    <button
                      onClick={() => setShowNewChat(true)}
                      className="px-4 py-2 rounded-xl bg-[#00A3FF] text-[#040B1A] font-semibold"
                    >
                      Start a Private Chat
                    </button>
                  </div>
                ) : (
                  filteredConvs.map((c) => {
                    const other = c.members?.find((m: any) => m.userId !== currentUser.id)?.user;
                    const title = c.type === 'DIRECT' ? other?.displayName || other?.username : c.title;
                    const isOnline = c.type === 'DIRECT' && other?.isOnline;
                    const active = c.id === activeConvId;
                    return (
                      <button
                        key={c.id}
                        onClick={() => setActiveConvId(c.id)}
                        className={`w-full p-3.5 flex items-center gap-3 text-left transition ${
                          active ? 'bg-[#00A3FF]/15 border-l-2 border-[#00A3FF]' : 'hover:bg-[#102040]/50'
                        }`}
                      >
                        <div className="relative shrink-0">
                          <div className="w-11 h-11 rounded-full bg-gradient-to-br from-[#005A9E] to-[#00A3FF] flex items-center justify-center text-sm font-bold text-white">
                            {(title || 'Z').slice(0, 1).toUpperCase()}
                          </div>
                          {isOnline && <span className="absolute bottom-0 right-0 w-3 h-3 rounded-full bg-emerald-400 ring-2 ring-[#081226]" />}
                        </div>
                        <div className="min-w-0 flex-1">
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-semibold text-sm truncate">{title}</span>
                            {c.lastMessage && (
                              <span className="text-[10px] text-[#6F88B0] shrink-0">
                                {new Date(c.lastMessage.createdAt).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
                              </span>
                            )}
                          </div>
                          <div className="flex items-center justify-between gap-2 mt-0.5">
                            <span className="text-xs text-[#8EA7CF] truncate">
                              {typingMap[c.id] || (c.lastMessage ? (c.lastMessage.isEncrypted ? '🔒 Encrypted message' : c.lastMessage.plaintextContent) : 'Tap to start messaging')}
                            </span>
                            {c.unreadCount > 0 && (
                              <span className="px-1.5 py-0.5 rounded-full bg-[#00A3FF] text-[#040B1A] text-[10px] font-bold">
                                {c.unreadCount}
                              </span>
                            )}
                          </div>
                        </div>
                      </button>
                    );
                  })
                )}
              </div>
            </section>

            {/* Active Conversation Panel */}
            <section className={`${activeConvId ? 'flex' : 'hidden md:flex'} flex-1 flex-col min-w-0 bg-[var(--bg-app)]`}>
              {!activeConv ? (
                <div className="flex-1 flex flex-col items-center justify-center p-8 text-center">
                  <img src="/zyro-logo.webp" alt="ZYRO Connect" className="w-28 h-28 rounded-3xl mb-5 shadow-2xl ring-1 ring-[#00A3FF]/30" />
                  <h2 className="text-2xl font-bold mb-2">Connect Beyond Boundaries.</h2>
                  <p className="text-sm text-[#8EA7CF] max-w-md mb-6">
                    Select a conversation or start a new end-to-end encrypted chat by <code className="text-[#00D4FF]">@username</code> without sharing your phone number.
                  </p>
                  <button
                    onClick={() => setShowNewChat(true)}
                    className="px-5 py-2.5 rounded-xl bg-gradient-to-r from-[#0077CC] to-[#00A3FF] text-white text-sm font-semibold"
                  >
                    + New Encrypted Chat
                  </button>
                </div>
              ) : (
                <>
                  {/* Chat Header */}
                  <header className="px-4 py-3 border-b border-[#183058] bg-[var(--bg-surface)] flex items-center justify-between gap-3">
                    <div className="flex items-center gap-3 min-w-0">
                      <button onClick={() => setActiveConvId(null)} className="md:hidden text-xs text-[#00A3FF]">←</button>
                      <div className="w-10 h-10 rounded-full bg-gradient-to-br from-[#005A9E] to-[#00A3FF] flex items-center justify-center text-sm font-bold text-white shrink-0">
                        {(activeConv.type === 'DIRECT' ? peerMember?.displayName : activeConv.title || 'G')?.slice(0, 1).toUpperCase()}
                      </div>
                      <div className="min-w-0">
                        <div className="font-semibold text-sm truncate flex items-center gap-1.5 flex-wrap">
                          {activeConv.type === 'DIRECT' ? peerMember?.displayName : activeConv.title}
                          {pqcBlockedReason ? (
                            <span className="text-[10px] px-1.5 py-0.5 rounded bg-red-500/20 text-red-300 border border-red-500/40 flex items-center gap-1 font-semibold">
                              <ShieldAlert className="w-2.5 h-2.5" /> CLASSICAL — NOT ALLOWED
                            </span>
                          ) : (convPolicy?.minSecurityRank ?? 200) >= 300 ? (
                            <span className="text-[10px] px-1.5 py-0.5 rounded bg-emerald-500/15 text-emerald-300 border border-emerald-500/30 flex items-center gap-1 font-semibold">
                              <Lock className="w-2.5 h-2.5" /> PQC PROTECTED
                            </span>
                          ) : (
                            <span className="text-[10px] px-1.5 py-0.5 rounded bg-sky-500/15 text-sky-300 border border-sky-500/30 flex items-center gap-1 font-semibold">
                              <Lock className="w-2.5 h-2.5" /> HYBRID PROTECTED
                            </span>
                          )}
                          {fileIntegrityLabel && (
                            <span
                              className={`text-[10px] px-1.5 py-0.5 rounded font-semibold ${
                                fileIntegrityLabel === 'FILE INTEGRITY VERIFIED'
                                  ? 'bg-emerald-500/15 text-emerald-300'
                                  : 'bg-red-500/20 text-red-300'
                              }`}
                            >
                              {fileIntegrityLabel}
                            </span>
                          )}
                        </div>
                        <div className="text-[11px] text-[#8EA7CF] truncate">
                          {typingMap[activeConv.id] ||
                            (activeConv.type === 'DIRECT'
                              ? `@${peerMember?.username} • ${peerMember?.isOnline ? 'Online' : 'Last seen recently'}`
                              : `${activeConv.members?.length || 0} members`)}
                        </div>
                      </div>
                    </div>
                    <div className="flex items-center gap-1.5">
                      <input
                        value={msgSearch}
                        onChange={(e) => setMsgSearch(e.target.value)}
                        placeholder="Search chat..."
                        className="hidden lg:block bg-[var(--bg-elevated)] border border-[#183058] rounded-lg px-2.5 py-1.5 text-xs w-36 focus:outline-none focus:border-[#00A3FF]"
                      />
                      {activeConv.type === 'GROUP' && (
                        <button onClick={() => setShowPollModal(true)} title="Create Poll" className="p-2 rounded-xl hover:bg-[#102040] text-[#8EA7CF] hover:text-white">
                          <BarChart3 className="w-4 h-4" />
                        </button>
                      )}
                      {activeConv.type === 'DIRECT' && (
                        <>
                          <button onClick={() => startCall('VOICE')} title="Voice Call" className="p-2 rounded-xl hover:bg-[#102040] text-[#00A3FF]">
                            <Phone className="w-4 h-4" />
                          </button>
                          <button onClick={() => startCall('VIDEO')} title="Video Call" className="p-2 rounded-xl hover:bg-[#102040] text-[#00A3FF]">
                            <Video className="w-4 h-4" />
                          </button>
                        </>
                      )}
                      <button onClick={() => setShowInfoPanel((v) => !v)} title="Info & Safety Number" className="p-2 rounded-xl hover:bg-[#102040] text-[#8EA7CF] hover:text-white">
                        <Info className="w-4 h-4" />
                      </button>
                    </div>
                  </header>
                  {pqcBlockedReason && (
                    <div className="px-4 py-2.5 bg-red-500/15 border-b border-red-500/40 text-xs text-red-100">
                      <strong>CLASSICAL — NOT ALLOWED:</strong> {pqcBlockedReason}
                    </div>
                  )}
                  {keyChangeWarning && (
                    <div className="px-4 py-2.5 bg-amber-500/15 border-b border-amber-500/40 text-xs text-amber-100 flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <strong className="text-amber-300">IDENTITY NOT VERIFIED / KEY CHANGED:</strong> Contact key changed (
                        <span className="font-mono">{keyChangeWarning.previousFingerprint.slice(0, 12)}</span> →{' '}
                        <span className="font-mono">{keyChangeWarning.newFingerprint.slice(0, 12)}</span>). Verify safety fingerprint before trusting messages.
                      </div>
                      <button
                        type="button"
                        onClick={async () => {
                          if (keyChangeWarning.pqcDevice) {
                            await acceptChangedPeerPqcIdentity(keyChangeWarning.userId, keyChangeWarning.pqcDevice);
                          } else {
                            await acceptChangedPeerKey(
                              keyChangeWarning.userId,
                              keyChangeWarning.deviceId,
                              keyChangeWarning.newFingerprint,
                            );
                          }
                          await apiFetch(`/users/devices/${keyChangeWarning.deviceId}/verify-key`, { method: 'POST' }).catch(() => {});
                          setKeyChangeWarning(null);
                        }}
                        className="px-2.5 py-1 rounded-lg bg-amber-500/30 hover:bg-amber-500/40 text-amber-100 font-semibold"
                      >
                        Verify &amp; Accept New Key
                      </button>
                    </div>
                  )}

                  {/* Messages Feed */}
                  <div className="flex-1 overflow-y-auto p-4 space-y-3">
                    <div className="mx-auto max-w-md text-center p-2.5 rounded-xl bg-[#081226]/70 border border-[#183058] text-[11px] text-[#8EA7CF]">
                      🔒 Messages are encrypted client-side before leaving your device. Server administrators cannot read private message plaintext.
                    </div>

                    {/* Active Group Polls */}
                    {activeConv.polls?.map((poll: any) => (
                      <div key={poll.id} className="max-w-sm mx-auto p-3.5 rounded-2xl bg-[#0A1833] border border-[#183058] space-y-2">
                        <div className="text-xs font-semibold text-[#00D4FF]">📊 Poll: {poll.question}</div>
                        {poll.options?.map((opt: any) => (
                          <button
                            key={opt.id}
                            onClick={() => apiFetch(`/conversations/polls/${opt.id}/vote`, { method: 'POST' }).then(loadConversations)}
                            className="w-full p-2 rounded-lg bg-[#0F1F3D] hover:bg-[#162C54] flex items-center justify-between text-xs"
                          >
                            <span>{opt.label}</span>
                            <span className="text-[#00D4FF] font-mono">{opt.votes?.length || 0}</span>
                          </button>
                        ))}
                      </div>
                    ))}

                    {visibleMessages.map((m) => {
                      const mine = m.senderId === currentUser.id;
                      const text = decryptedMap[m.id] ?? (m.isEncrypted ? 'Decrypting...' : m.plaintextContent || '');
                      const scam = !mine && !m.deletedForEveryone ? analyzeMessageForScam(text) : null;
                      const isRead = m.receipts?.some((r: any) => r.status === 'READ' && r.userId !== currentUser.id);

                      return (
                        <div key={m.id} className={`flex flex-col ${mine ? 'items-end' : 'items-start'} group`}>
                          <div
                            style={mine ? { background: 'var(--bubble-out)' } : { background: 'var(--bubble-in)' }}
                            className={`relative max-w-[78%] sm:max-w-[68%] rounded-2xl px-4 py-2.5 shadow-sm ${
                              mine ? 'text-white rounded-br-sm' : 'text-[var(--text-primary)] border border-[#183058]/60 rounded-bl-sm'
                            }`}
                          >
                            {activeConv.type !== 'DIRECT' && !mine && (
                              <div className="text-[10px] font-semibold text-[#00D4FF] mb-0.5">@{m.sender?.username}</div>
                            )}
                            {m.isPinned && <div className="text-[10px] text-amber-300 mb-0.5">📌 Pinned</div>}
                            <p className="text-sm whitespace-pre-wrap break-words">{text}</p>

                            {/* Local Privacy-Preserving Scam Shield Warning */}
                            {scam && scam.level !== 'SAFE' && (
                              <div className="mt-2 p-2 rounded-lg bg-amber-500/20 border border-amber-400/40 text-[11px] text-amber-100 flex items-start gap-1.5">
                                <ShieldAlert className="w-3.5 h-3.5 shrink-0 mt-0.5 text-amber-300" />
                                <div>
                                  <strong>{scam.level === 'HIGH_RISK' ? 'High-Risk Warning' : 'Scam Check'}:</strong>{' '}
                                  {scam.findings.map((f) => f.label).join(', ')}
                                  <button
                                    onClick={() =>
                                      apiFetch('/users/reports', {
                                        method: 'POST',
                                        body: JSON.stringify({ targetType: 'FALSE_POSITIVE_SCAM', targetId: m.id, reason: 'User flagged warning as false positive' }),
                                      }).then(() => alert('Feedback submitted.'))
                                    }
                                    className="block underline text-[10px] text-amber-200 mt-0.5"
                                  >
                                    Report false positive
                                  </button>
                                </div>
                              </div>
                            )}

                            <div className="flex items-center justify-end gap-1.5 mt-1 text-[10px] opacity-75">
                              {msgBadgeMap[m.id] && (
                                <span
                                  className={`px-1 py-0.2 rounded text-[9px] font-semibold ${
                                    msgBadgeMap[m.id] === 'PQC PROTECTED'
                                      ? 'bg-emerald-500/20 text-emerald-200'
                                      : msgBadgeMap[m.id] === 'IDENTITY NOT VERIFIED' || msgBadgeMap[m.id] === 'CLASSICAL — NOT ALLOWED'
                                        ? 'bg-red-500/30 text-red-200'
                                        : 'bg-sky-500/20 text-sky-200'
                                  }`}
                                >
                                  {msgBadgeMap[m.id]}
                                </span>
                              )}
                              {m.editedAt && <span>edited</span>}
                              <span>{new Date(m.createdAt).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}</span>
                              {mine && (isRead ? <CheckCheck className="w-3.5 h-3.5 text-[#BFE8FF]" /> : <Check className="w-3 h-3" />)}
                            </div>

                            {m.reactions?.length > 0 && (
                              <div className="flex gap-1 mt-1">
                                {m.reactions.map((r: any) => (
                                  <span key={r.id} className="px-1.5 py-0.5 rounded-full bg-black/30 text-xs">{r.emoji}</span>
                                ))}
                              </div>
                            )}
                          </div>

                          {/* Hover message actions */}
                          <div className="opacity-0 group-hover:opacity-100 transition flex gap-1 mt-1 text-[10px] text-[#8EA7CF]">
                            <button onClick={() => setReplyTo(m)} title="Reply" className="p-1 hover:text-white"><Reply className="w-3.5 h-3.5" /></button>
                            <button onClick={() => apiFetch(`/conversations/messages/${m.id}/react`, { method: 'POST', body: JSON.stringify({ emoji: '👍' }) }).then(() => apiFetch(`/conversations/${activeConvId}/messages`).then(setMessages))} title="React" className="p-1 hover:text-white">👍</button>
                            <button onClick={() => navigator.clipboard?.writeText(text)} title="Copy" className="p-1 hover:text-white"><Copy className="w-3.5 h-3.5" /></button>
                            <button onClick={() => apiFetch(`/conversations/messages/${m.id}/star`, { method: 'POST' })} title="Star" className="p-1 hover:text-amber-300"><Star className="w-3.5 h-3.5" /></button>
                            <button onClick={() => apiFetch(`/conversations/messages/${m.id}/pin`, { method: 'POST' }).then(() => apiFetch(`/conversations/${activeConvId}/messages`).then(setMessages))} title="Pin" className="p-1 hover:text-white"><Pin className="w-3.5 h-3.5" /></button>
                            {mine && (
                              <>
                                <button onClick={() => { setEditingMsg(m); setComposer(text); }} title="Edit" className="p-1 hover:text-white"><Edit3 className="w-3.5 h-3.5" /></button>
                                <button
                                  onClick={() => apiFetch(`/conversations/messages/${m.id}?forEveryone=true`, { method: 'DELETE' }).then(() => {
                                    setMessages((prev) => prev.map((x) => (x.id === m.id ? { ...x, deletedForEveryone: true } : x)));
                                    setDecryptedMap((prev) => ({ ...prev, [m.id]: '🚫 This message was deleted' }));
                                  })}
                                  title="Delete for everyone"
                                  className="p-1 hover:text-red-300"
                                >
                                  <Trash2 className="w-3.5 h-3.5" />
                                </button>
                              </>
                            )}
                          </div>
                        </div>
                      );
                    })}
                    <div ref={messagesEndRef} />
                  </div>

                  {/* Composer */}
                  <div className="p-3 border-t border-[#183058] bg-[var(--bg-surface)]">
                    {(replyTo || editingMsg) && (
                      <div className="mb-2 px-3 py-1.5 rounded-lg bg-[#0F1F3D] border-l-2 border-[#00A3FF] flex items-center justify-between text-xs">
                        <span className="truncate">{editingMsg ? 'Editing message' : `Replying to: ${decryptedMap[replyTo.id] || 'message'}`}</span>
                        <button onClick={() => { setReplyTo(null); setEditingMsg(null); setComposer(''); }}><X className="w-3.5 h-3.5" /></button>
                      </div>
                    )}
                    {showEmojiPicker && (
                      <div className="mb-2 p-2 rounded-xl bg-[#0F1F3D] border border-[#183058] flex flex-wrap gap-2">
                        {['😀', '🔥', '👍', '❤️', '🙏', '🎉', '🚀', '✅', '😂', '🤝', '💡', '🔒'].map((em) => (
                          <button key={em} type="button" onClick={() => { setComposer((p) => p + em); setShowEmojiPicker(false); }} className="text-lg hover:scale-125 transition">
                            {em}
                          </button>
                        ))}
                      </div>
                    )}
                    <form onSubmit={handleSendMessage} className="flex items-center gap-2">
                      <button type="button" onClick={() => setShowEmojiPicker((v) => !v)} className="p-2.5 rounded-xl text-[#8EA7CF] hover:bg-[#102040] hover:text-white">
                        <Smile className="w-5 h-5" />
                      </button>
                      <label className="p-2.5 rounded-xl text-[#8EA7CF] hover:bg-[#102040] hover:text-white cursor-pointer" title="Upload Encrypted Attachment">
                        <Paperclip className="w-5 h-5" />
                        <input type="file" disabled={Boolean(pqcBlockedReason)} onChange={handleFileUpload} className="hidden" />
                      </label>
                      <button
                        type="button"
                        disabled={Boolean(pqcBlockedReason)}
                        onClick={handleToggleVoiceNote}
                        title={recordingVoice ? 'Stop & Send Encrypted Voice Note' : 'Record Encrypted Voice Note'}
                        className={`p-2.5 rounded-xl transition ${
                          recordingVoice
                            ? 'bg-red-500/20 text-red-300 border border-red-500/50 animate-pulse'
                            : 'text-[#8EA7CF] hover:bg-[#102040] hover:text-white'
                        } disabled:opacity-40`}
                      >
                        <Mic className="w-5 h-5" />
                      </button>
                      <input
                        disabled={Boolean(pqcBlockedReason)}
                        value={composer}
                        onChange={(e) => {
                          setComposer(e.target.value);
                          saveDraft(activeConv.id, e.target.value);
                          socketRef.current?.emit('typing:start', { conversationId: activeConv.id });
                        }}
                        placeholder={pqcBlockedReason ? 'CLASSICAL — NOT ALLOWED (Upgrade blocked)' : t(locale, 'placeholder.message')}
                        className="flex-1 bg-[var(--bg-elevated)] border border-[#183058] rounded-xl px-4 py-2.5 text-sm focus:outline-none focus:border-[#00A3FF] disabled:opacity-50"
                      />
                      <button
                        type="submit"
                        disabled={!composer.trim() || Boolean(pqcBlockedReason)}
                        className="p-2.5 rounded-xl bg-gradient-to-r from-[#0077CC] to-[#00A3FF] text-white disabled:opacity-40"
                        title={t(locale, 'action.send')}
                      >
                        <Send className="w-5 h-5" />
                      </button>
                    </form>
                  </div>
                </>
              )}
            </section>

            {/* Collapsible Contact Info & Safety Number Panel */}
            {showInfoPanel && activeConv && (
              <aside className="hidden lg:flex flex-col w-80 border-l border-[#183058] bg-[var(--bg-surface)] p-5 space-y-5 overflow-y-auto shrink-0">
                <div className="flex items-center justify-between">
                  <h3 className="font-semibold text-sm">Encryption & Info</h3>
                  <button onClick={() => setShowInfoPanel(false)}><X className="w-4 h-4 text-[#8EA7CF]" /></button>
                </div>
                <div className="p-4 rounded-2xl bg-[#0F1F3D] border border-[#183058] space-y-2.5">
                  <div className="flex items-center justify-between text-xs font-semibold">
                    <span className="text-[#00D4FF]">Security Policy</span>
                    <span className="px-1.5 py-0.5 rounded bg-[#00A3FF]/15 text-[#00D4FF] text-[10px]">
                      {convPolicy?.securityProfile || 'HYBRID_PQ_PREFERRED'}
                    </span>
                  </div>
                  <p className="text-[11px] text-[#8EA7CF]">
                    Protocol: RFC 9420 MLS (X-Wing + ML-DSA-65) • Epoch {activeConv.groupEpoch || 1}
                  </p>
                  {pqcIdentity && (
                    <div className="text-[10px] font-mono text-[#9FB4D9] break-all">
                      My PQC FP: {pqcIdentity.hybridFingerprint.slice(0, 24)}...
                    </div>
                  )}
                  {pqcIdentity && (
                    <button
                      type="button"
                      disabled={pcsRotating}
                      onClick={async () => {
                        setPcsRotating(true);
                        try {
                          await advanceMlsRatchetPcs({
                            conversationId: activeConv.id,
                            myIdentity: pqcIdentity,
                            trustedPeers: Object.values(memberPqcMap).flat(),
                          });
                          await loadConversations();
                        } catch (err: any) {
                          alert(err?.message || 'Could not rotate MLS session keys.');
                        } finally {
                          setPcsRotating(false);
                        }
                      }}
                      className="w-full py-1.5 rounded-xl bg-[#00A3FF]/15 border border-[#00A3FF]/40 text-[#00D4FF] text-xs font-semibold hover:bg-[#00A3FF]/25 disabled:opacity-50"
                    >
                      {pcsRotating ? 'Rotating PCS Epoch...' : 'Rotate Session Keys (PCS Epoch)'}
                    </button>
                  )}
                  {convPolicy?.securityProfile !== 'HYBRID_PQ_REQUIRED' ? (
                    <button
                      type="button"
                      onClick={async () => {
                        try {
                          const updated = await apiFetch(`/pqc/conversations/${activeConv.id}/policy`, {
                            method: 'PUT',
                            body: JSON.stringify({ securityProfile: 'HYBRID_PQ_REQUIRED' }),
                          });
                          setConvPolicy(updated);
                        } catch (err: any) {
                          alert(err?.message || 'Cannot upgrade policy.');
                        }
                      }}
                      className="w-full py-2 rounded-xl bg-emerald-500/20 border border-emerald-500/40 text-emerald-200 text-xs font-semibold hover:bg-emerald-500/30"
                    >
                      Enforce HYBRID_PQ_REQUIRED (Permanent)
                    </button>
                  ) : (
                    <div className="text-[11px] text-emerald-300 font-medium">
                      Locked to HYBRID_PQ_REQUIRED (downgrades rejected by server).
                    </div>
                  )}
                </div>
                <div className="p-4 rounded-2xl bg-[#0F1F3D] border border-[#183058] space-y-2">
                  <div className="flex items-center gap-2 text-emerald-300 text-xs font-semibold">
                    <ShieldCheck className="w-4 h-4" /> Identity Safety Number
                  </div>
                  {safetyNumber ? (
                    <div className="font-mono text-xs tracking-wider text-white leading-relaxed break-words">
                      {safetyNumber.grouped}
                    </div>
                  ) : (
                    <p className="text-[11px] text-[#8EA7CF]">Group conversation envelope active. Peer 60-digit safety numbers appear in 1:1 chats.</p>
                  )}
                </div>
                <div className="space-y-2">
                  <label className="text-xs font-medium text-[#8EA7CF]">Disappearing Messages Timer</label>
                  <select
                    defaultValue={activeConv.disappearingSeconds || 0}
                    onChange={(e) => apiFetch(`/conversations/${activeConv.id}/settings`, { method: 'PATCH', body: JSON.stringify({ disappearingSeconds: Number(e.target.value) }) })}
                    className="w-full bg-[#0F1F3D] border border-[#183058] rounded-xl px-3 py-2 text-xs"
                  >
                    <option value={0}>Off</option>
                    <option value={3600}>1 hour</option>
                    <option value={86400}>24 hours</option>
                    <option value={604800}>7 days</option>
                  </select>
                </div>
                {peerMember && (
                  <button
                    onClick={() => apiFetch(`/users/block/${peerMember.id}`, { method: 'POST' }).then(() => alert(`Blocked @${peerMember.username}`))}
                    className="w-full py-2 rounded-xl bg-red-500/15 border border-red-500/40 text-red-300 text-xs"
                  >
                    Block @{peerMember.username}
                  </button>
                )}
              </aside>
            )}
          </>
        ) : (
          <div className="flex-1 overflow-y-auto">
            {activeTab === 'calls' && <CallsPanel />}
            {activeTab === 'updates' && <UpdatesPanel currentUser={currentUser} />}
            {activeTab === 'communities' && <CommunitiesPanel />}
            {activeTab === 'ai' && <ZyroAiPanel />}
            {activeTab === 'modes' && <EcosystemModesPanel />}
            {activeTab === 'settings' && (
              <SettingsPanel
                currentUser={currentUser}
                theme={theme}
                onToggleTheme={() => setTheme((t) => (t === 'dark' ? 'light' : 'dark'))}
                locale={locale}
                onChangeLocale={(l) => {
                  setLocale(l);
                  apiFetch('/users/me', { method: 'PATCH', body: JSON.stringify({ preferredLocale: l }) }).catch(() => {});
                }}
                reducedMotion={reducedMotion}
                onToggleReducedMotion={() => setReducedMotion((v) => !v)}
                onLogout={() => {
                  clearAuthSession();
                  setCurrentUser(null);
                }}
              />
            )}
          </div>
        )}
      </main>

      {/* Mobile Bottom Navigation */}
      <nav className="md:hidden fixed bottom-0 inset-x-0 h-16 bg-[#060E20] border-t border-[#183058] flex items-center justify-around px-2 z-30">
        {navItems.slice(0, 5).map((item) => {
          const Icon = item.icon;
          const active = activeTab === item.id;
          return (
            <button
              key={item.id}
              onClick={() => setActiveTab(item.id)}
              className={`flex flex-col items-center gap-0.5 text-[10px] ${active ? 'text-[#00D4FF]' : 'text-[#8EA7CF]'}`}
            >
              <Icon className="w-5 h-5" />
              <span>{item.label}</span>
            </button>
          );
        })}
      </nav>

      {/* Lazy Modal: New Direct Chat by @username */}
      {showNewChat && (
        <NewChatModal
          userSearchQ={userSearchQ}
          setUserSearchQ={setUserSearchQ}
          userSearchResults={userSearchResults}
          onSelectUser={async (userId) => {
            const conv = await apiFetch('/conversations/direct', { method: 'POST', body: JSON.stringify({ targetUserId: userId }) });
            await loadConversations();
            setActiveConvId(conv.id);
            setShowNewChat(false);
            setUserSearchQ('');
          }}
          onClose={() => setShowNewChat(false)}
        />
      )}

      {/* Lazy Modal: New Group */}
      {showNewGroup && (
        <NewGroupModal
          groupTitle={groupTitle}
          setGroupTitle={setGroupTitle}
          groupMemberIds={groupMemberIds}
          setGroupMemberIds={setGroupMemberIds}
          onCreated={async (convId) => {
            await loadConversations();
            setActiveConvId(convId);
            setShowNewGroup(false);
          }}
          onClose={() => setShowNewGroup(false)}
        />
      )}

      {/* Lazy Modal: Group Poll */}
      {showPollModal && activeConvId && (
        <PollModal
          activeConvId={activeConvId}
          pollQuestion={pollQuestion}
          setPollQuestion={setPollQuestion}
          pollOptions={pollOptions}
          setPollOptions={setPollOptions}
          onPublished={async () => {
            await loadConversations();
            setShowPollModal(false);
          }}
          onClose={() => setShowPollModal(false)}
        />
      )}

      {/* Lazy Active / Incoming WebRTC Call Overlay */}
      {callState?.active && (
        <CallOverlay
          callState={callState}
          remoteVideoRef={remoteVideoRef}
          localVideoRef={localVideoRef}
          onAccept={acceptIncomingCall}
          onReject={() => {
            socketRef.current?.emit('call:reject', { callId: callState.callId, targetUserId: callState.peerUserId });
            cleanupCall();
          }}
          onToggleMute={() => {
            localStreamRef.current?.getAudioTracks().forEach((t) => (t.enabled = !t.enabled));
            setCallState((p) => (p ? { ...p, muted: !p.muted } : null));
          }}
          onToggleCam={() => {
            localStreamRef.current?.getVideoTracks().forEach((t) => (t.enabled = !t.enabled));
            setCallState((p) => (p ? { ...p, camOff: !p.camOff } : null));
          }}
          onShareScreen={toggleScreenShare}
          onEnd={() => {
            socketRef.current?.emit('call:end', { callId: callState.callId, conversationId: callState.conversationId });
            cleanupCall();
          }}
        />
      )}
    </div>
  );
}
