'use client';

import { useCallback, useEffect, useState } from 'react';

/** A stretch of time that can be played back. */
export interface Recording {
  key: string;
  label: string;
  /** Only this server, or all of them. */
  serverId: number | null;
  from: number;
  to: number;
}

const PLAY_SECONDS = 24;

/** The moment being shown. `null` means the replay is off and everything is visible. */
export interface ReplayState { recording: Recording; at: number; playing: boolean }

export function useReplay() {
  const [state, setState] = useState<ReplayState | null>(null);
  const playing = state?.playing ?? false;

  useEffect(() => {
    if (!playing) return;
    let last = performance.now();
    const timer = setInterval(() => {
      const now = performance.now(), passed = (now - last) / 1000;
      last = now;
      setState(s => {
        if (!s) return s;
        const at = s.at + (passed * (s.recording.to - s.recording.from)) / PLAY_SECONDS;
        return at >= s.recording.to ? { ...s, at: s.recording.to, playing: false } : { ...s, at };
      });
    }, 100);
    return () => clearInterval(timer);
  }, [playing]);

  const start = useCallback((recording: Recording) => setState({ recording, at: recording.from, playing: true }), []);
  const stop = useCallback(() => setState(null), []);
  const toggle = useCallback(() => setState(s => s && (s.at >= s.recording.to ? { ...s, at: s.recording.from, playing: true } : { ...s, playing: !s.playing })), []);
  const seek = useCallback((at: number) => setState(s => s && { ...s, at, playing: false }), []);
  return { state, start, stop, toggle, seek };
}
