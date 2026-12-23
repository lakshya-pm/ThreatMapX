'use client';

import { Ban, X } from 'lucide-react';
import { useState } from 'react';
import { api } from '@/lib/api';
import { blockable, groupAttackers } from '@/lib/attackers';
import { clock, flag } from '@/lib/format';
import type { Block, Incident } from '@/lib/types';

interface Props {
  incidents: Incident[]; // all from one country
  blocks: Map<string, Block>;
  sample: boolean;
  onClose: () => void;
  onChanged: () => void;
}

/** Who attacks from one country and what they tried. The list below it shows the same incidents. */
export default function CountryCard({ incidents, blocks, sample, onClose, onChanged }: Props) {
  const [state, setState] = useState<'idle' | 'sure' | 'busy'>('idle');
  const [note, setNote] = useState('');
  const { place } = incidents[0];
  const attackers = groupAttackers(incidents);
  const addresses = new Set(incidents.map(i => i.ip)).size;
  const kinds = [...new Set(incidents.map(i => i.label))]
    .map(label => ({ label, count: new Set(incidents.filter(i => i.label === label).map(i => i.ip)).size }))
    .sort((a, b) => b.count - a.count).slice(0, 4);
  const open = blockable(incidents, blocks);
  const first = Math.min(...incidents.map(i => i.first_seen)), last = Math.max(...attackers.map(a => a.lastSeen));

  const blockAll = async () => {
    setState('busy');
    let done = 0;
    for (const i of open) {
      try { await api('/api/blocks', { method: 'POST', body: { ip: i.ip, hours: 24, incident_id: i.id } }); done++; } catch { /* counted below */ }
    }
    setNote(done === open.length ? `Blocked ${done === 1 ? '1 address' : `${done} addresses`} for 1 day.` : `Blocked ${done} of ${open.length}. The others could not be blocked.`);
    setState('idle');
    onChanged();
  };

  return (
    <section className="space-y-3 border-b border-line bg-raised px-5 py-4 text-sm" aria-label={`Attacks from ${place.country}`}>
      <div className="flex items-start gap-2">
        <div className="flex-1">
          <h2 className="text-base font-semibold">{flag(place.code)} {place.country}</h2>
          <p className="text-muted">{addresses === 1 ? '1 attacking address' : `${addresses} attacking addresses`}, {clock(first)} to {clock(last)}</p>
        </div>
        <button className="-m-1 p-1 text-muted hover:text-ink" onClick={onClose} aria-label="Show all countries"><X size={18} /></button>
      </div>
      <ul className="space-y-1.5">
        {kinds.map(k => (
          <li key={k.label} className="grid grid-cols-[11rem_1fr_1.5rem] items-center gap-3">
            <span className="truncate" title={k.label}>{k.label}</span>
            <span className="h-1.5 rounded-full bg-line"><span className="block h-full rounded-full bg-accent" style={{ width: `${(k.count / addresses) * 100}%` }} /></span>
            <span className="text-right tabular-nums text-muted">{k.count}</span>
          </li>
        ))}
      </ul>
      {!sample && open.length > 0 && (state === 'idle'
        ? <button className="btn" onClick={() => setState('sure')}><Ban size={15} aria-hidden />{open.length === 1 ? 'Block this address' : `Block these ${open.length} addresses`}</button>
        : (
          <div className="flex flex-wrap items-center gap-2">
            <p className="w-full">Only {open.length === 1 ? 'the address that attacked you is' : 'the addresses that attacked you are'} blocked, for 1 day. Other visitors from {place.country} are not affected.</p>
            <button className="btn btn-main" disabled={state === 'busy'} onClick={() => void blockAll()}>{state === 'busy' ? 'Blocking…' : 'Block'}</button>
            <button className="btn" disabled={state === 'busy'} onClick={() => setState('idle')}>Cancel</button>
          </div>
        ))}
      {note && <p role="status" className="text-muted">{note}</p>}
    </section>
  );
}
