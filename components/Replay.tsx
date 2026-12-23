'use client';

import { Pause, Play, RotateCcw, X } from 'lucide-react';
import { clock } from '@/lib/format';
import type { Recording, useReplay } from '@/lib/useReplay';

/** Plays the attacks back in the order they arrived. The list next to the globe follows along. */
export default function Replay({ recordings, replay }: { recordings: Recording[]; replay: ReturnType<typeof useReplay> }) {
  const { state, start, stop, toggle, seek } = replay;
  if (!recordings.length) return null;
  if (!state) {
    return (
      <button className="btn bg-panel/90" onClick={() => start(recordings[0])}>
        <Play size={15} aria-hidden />{recordings.length > 1 ? 'Replay the attacks' : `Replay ${recordings[0].label.toLowerCase()}`}
      </button>
    );
  }
  const { recording, at, playing } = state;
  const ended = at >= recording.to;
  return (
    <div className="flex w-full max-w-xl flex-wrap items-center gap-x-3 gap-y-2 rounded-md border border-line bg-panel/95 px-3 py-2 text-sm" role="group" aria-label="Replay">
      <button className="btn px-2" onClick={toggle} aria-label={ended ? 'Play again' : playing ? 'Pause' : 'Play'}>
        {ended ? <RotateCcw size={16} aria-hidden /> : playing ? <Pause size={16} aria-hidden /> : <Play size={16} aria-hidden />}
      </button>
      <input type="range" className="min-w-0 flex-1 accent-accent" min={recording.from} max={recording.to} step={(recording.to - recording.from) / 400}
        value={at} onChange={e => seek(Number(e.target.value))} aria-label="Moment" aria-valuetext={clock(at)} />
      <span className="w-[10.5rem] text-right tabular-nums">{clock(at)}</span>
      <button className="p-1 text-muted hover:text-ink" onClick={stop} aria-label="Close replay"><X size={18} /></button>
      {recordings.length > 1 && (
        <select className="field py-1" aria-label="What to replay" value={recording.key} onChange={e => start(recordings.find(r => r.key === e.target.value) ?? recordings[0])}>
          {recordings.map(r => <option key={r.key} value={r.key}>{r.label}</option>)}
        </select>
      )}
    </div>
  );
}
