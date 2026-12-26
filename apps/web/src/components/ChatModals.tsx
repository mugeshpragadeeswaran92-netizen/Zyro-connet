'use client';

import React from 'react';
import { X } from 'lucide-react';
import { apiFetch } from '@/lib/api';

export function NewChatModal({
  userSearchQ,
  setUserSearchQ,
  userSearchResults,
  onSelectUser,
  onClose,
}: {
  userSearchQ: string;
  setUserSearchQ: (v: string) => void;
  userSearchResults: any[];
  onSelectUser: (userId: string) => Promise<void>;
  onClose: () => void;
}) {
  return (
    <div className="fixed inset-0 z-50 bg-black/70 flex items-center justify-center p-4">
      <div className="w-full max-w-md rounded-2xl bg-[#081226] border border-[#183058] p-5 space-y-4">
        <div className="flex items-center justify-between">
          <h3 className="font-bold text-sm">New Private Chat (by @username)</h3>
          <button onClick={onClose}><X className="w-4 h-4" /></button>
        </div>
        <input
          autoFocus
          value={userSearchQ}
          onChange={(e) => setUserSearchQ(e.target.value)}
          placeholder="Search @username or name..."
          className="w-full bg-[#0F1F3D] border border-[#183058] rounded-xl px-4 py-2.5 text-sm focus:outline-none focus:border-[#00A3FF]"
        />
        <div className="max-h-60 overflow-y-auto space-y-2">
          {userSearchResults.map((u) => (
            <button
              key={u.id}
              onClick={() => onSelectUser(u.id)}
              className="w-full p-3 rounded-xl bg-[#0F1F3D] hover:bg-[#162C54] flex items-center justify-between text-left"
            >
              <div>
                <div className="font-semibold text-sm">{u.displayName}</div>
                <div className="text-xs text-[#00D4FF]">@{u.username}</div>
              </div>
              <span className="text-xs text-[#8EA7CF]">Chat →</span>
            </button>
          ))}
        </div>
      </div>
    </div>
  );
}

export function NewGroupModal({
  groupTitle,
  setGroupTitle,
  groupMemberIds,
  setGroupMemberIds,
  onCreated,
  onClose,
}: {
  groupTitle: string;
  setGroupTitle: (v: string) => void;
  groupMemberIds: string[];
  setGroupMemberIds: (ids: string[]) => void;
  onCreated: (convId: string) => Promise<void>;
  onClose: () => void;
}) {
  return (
    <div className="fixed inset-0 z-50 bg-black/70 flex items-center justify-center p-4">
      <form
        onSubmit={async (e) => {
          e.preventDefault();
          const conv = await apiFetch('/conversations/group', {
            method: 'POST',
            body: JSON.stringify({ title: groupTitle, memberIds: groupMemberIds }),
          });
          setGroupTitle('');
          setGroupMemberIds([]);
          await onCreated(conv.id);
        }}
        className="w-full max-w-md rounded-2xl bg-[#081226] border border-[#183058] p-5 space-y-4"
      >
        <div className="flex items-center justify-between">
          <h3 className="font-bold text-sm">Create Group</h3>
          <button type="button" onClick={onClose}><X className="w-4 h-4" /></button>
        </div>
        <input
          required
          value={groupTitle}
          onChange={(e) => setGroupTitle(e.target.value)}
          placeholder="Group name"
          className="w-full bg-[#0F1F3D] border border-[#183058] rounded-xl px-4 py-2.5 text-sm"
        />
        <button type="submit" className="w-full py-2.5 rounded-xl bg-[#00A3FF] text-[#040B1A] font-semibold text-sm">
          Create Group
        </button>
      </form>
    </div>
  );
}

export function PollModal({
  activeConvId,
  pollQuestion,
  setPollQuestion,
  pollOptions,
  setPollOptions,
  onPublished,
  onClose,
}: {
  activeConvId: string;
  pollQuestion: string;
  setPollQuestion: (v: string) => void;
  pollOptions: string[];
  setPollOptions: React.Dispatch<React.SetStateAction<string[]>>;
  onPublished: () => Promise<void>;
  onClose: () => void;
}) {
  return (
    <div className="fixed inset-0 z-50 bg-black/70 flex items-center justify-center p-4">
      <form
        onSubmit={async (e) => {
          e.preventDefault();
          await apiFetch(`/conversations/${activeConvId}/polls`, {
            method: 'POST',
            body: JSON.stringify({ question: pollQuestion, options: pollOptions }),
          });
          setPollQuestion('');
          setPollOptions(['', '']);
          await onPublished();
        }}
        className="w-full max-w-md rounded-2xl bg-[#081226] border border-[#183058] p-5 space-y-3"
      >
        <div className="flex items-center justify-between">
          <h3 className="font-bold text-sm">Create Poll</h3>
          <button type="button" onClick={onClose}><X className="w-4 h-4" /></button>
        </div>
        <input
          required
          value={pollQuestion}
          onChange={(e) => setPollQuestion(e.target.value)}
          placeholder="Ask a question..."
          className="w-full bg-[#0F1F3D] border border-[#183058] rounded-xl px-3 py-2 text-xs"
        />
        {pollOptions.map((o, idx) => (
          <input
            key={idx}
            required
            value={o}
            onChange={(e) => setPollOptions((p) => p.map((x, i) => (i === idx ? e.target.value : x)))}
            placeholder={`Option ${idx + 1}`}
            className="w-full bg-[#0F1F3D] border border-[#183058] rounded-xl px-3 py-2 text-xs"
          />
        ))}
        <button type="submit" className="w-full py-2.5 rounded-xl bg-[#00A3FF] text-[#040B1A] font-semibold text-xs">
          Publish Poll
        </button>
      </form>
    </div>
  );
}
