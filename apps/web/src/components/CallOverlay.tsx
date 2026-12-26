'use client';

import React from 'react';
import { Mic, MicOff, Video, VideoOff, PhoneOff, MonitorUp } from 'lucide-react';

export interface ActiveCallState {
  active: boolean;
  incoming: boolean;
  callId?: string;
  conversationId?: string;
  peerUserId?: string;
  peerName?: string;
  type: 'VOICE' | 'VIDEO';
  offer?: any;
  duration: number;
  muted: boolean;
  camOff: boolean;
  iceStatus?: string;
}

export function CallOverlay({
  callState,
  remoteVideoRef,
  localVideoRef,
  onAccept,
  onReject,
  onToggleMute,
  onToggleCam,
  onShareScreen,
  onEnd,
}: {
  callState: ActiveCallState;
  remoteVideoRef: React.RefObject<HTMLVideoElement | null>;
  localVideoRef: React.RefObject<HTMLVideoElement | null>;
  onAccept: () => void;
  onReject: () => void;
  onToggleMute: () => void;
  onToggleCam: () => void;
  onShareScreen: () => void;
  onEnd: () => void;
}) {
  return (
    <div className="fixed inset-0 z-50 bg-[#040B1A]/95 flex flex-col items-center justify-center p-6 gap-6 text-white">
      <img src="/zyro-logo.webp" alt="ZYRO Call" className="w-16 h-16 rounded-2xl ring-2 ring-[#00A3FF]" />
      <div className="text-center">
        <h3 className="text-2xl font-bold">{callState.peerName}</h3>
        <p className="text-sm text-[#00D4FF]">
          {callState.incoming
            ? `Incoming ${callState.type} Call...`
            : `${callState.type} Call • ${Math.floor(callState.duration / 60)}:${String(callState.duration % 60).padStart(2, '0')}`}
        </p>
        {callState.iceStatus && (
          <p className="text-[11px] text-[#8EA7CF] mt-1">ICE: {callState.iceStatus}</p>
        )}
      </div>
      <div className="flex gap-4">
        <video ref={remoteVideoRef} autoPlay playsInline className="w-64 h-44 rounded-2xl bg-[#0A162E] object-cover border border-[#183058]" />
        <video ref={localVideoRef} autoPlay muted playsInline className="w-32 h-44 rounded-2xl bg-[#0A162E] object-cover border border-[#183058]" />
      </div>
      <div className="flex items-center gap-4">
        {callState.incoming ? (
          <>
            <button onClick={onAccept} className="px-6 py-3 rounded-full bg-emerald-500 font-semibold text-sm">Accept</button>
            <button onClick={onReject} className="px-6 py-3 rounded-full bg-red-500 font-semibold text-sm">Reject</button>
          </>
        ) : (
          <>
            <button onClick={onToggleMute} className="p-3.5 rounded-full bg-[#102040]" title="Toggle Microphone">
              {callState.muted ? <MicOff className="w-5 h-5" /> : <Mic className="w-5 h-5" />}
            </button>
            <button onClick={onToggleCam} className="p-3.5 rounded-full bg-[#102040]" title="Toggle Camera">
              {callState.camOff ? <VideoOff className="w-5 h-5" /> : <Video className="w-5 h-5" />}
            </button>
            <button onClick={onShareScreen} className="p-3.5 rounded-full bg-[#102040]" title="Share Screen">
              <MonitorUp className="w-5 h-5" />
            </button>
            <button onClick={onEnd} className="p-3.5 rounded-full bg-red-500" title="End Call">
              <PhoneOff className="w-5 h-5" />
            </button>
          </>
        )}
      </div>
    </div>
  );
}
