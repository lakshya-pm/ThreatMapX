'use client';

import { useState } from 'react';
import { api } from '@/lib/api';
import { clock, flag } from '@/lib/format';
import type { Block } from '@/lib/types';

export default function Blocks({ blocks, sample, onChanged }: { blocks: Block[]; sample: boolean; onChanged: () => void }) {
  const [ip, setIp] = useState('');
  const [error, setError] = useState('');
  if (sample) return <p className="px-5 py-6 text-sm text-muted">Blocked addresses appear here once you connect a server.</p>;

  const add = async (e: React.FormEvent) => {
    e.preventDefault(); setError('');
    try { await api('/api/blocks', { method: 'POST', body: { ip: ip.trim(), hours: 24 } }); setIp(''); onChanged(); }
    catch (problem) { setError(problem instanceof Error ? problem.message : 'That did not work.'); }
  };
  return (
    <div className="flex-1 overflow-y-auto">
      <form onSubmit={add} className="border-b border-line px-5 py-4 text-sm">
        <div className="flex gap-2"><input className="field font-mono" value={ip} onChange={e => setIp(e.target.value)} placeholder="Address to block" aria-label="Address to block" required /><button className="btn shrink-0">Block for 1 day</button></div>
        {error && <p role="alert" className="mt-2 text-bad">{error}</p>}
      </form>
      {blocks.length === 0 && <p className="px-5 py-6 text-sm text-muted">Nobody is blocked. Open an attack and choose “Block this address”.</p>}
      <ul>{blocks.map(b => (
        <li key={b.id} className="flex items-start gap-3 border-b border-line px-5 py-3 text-sm">
          <div className="min-w-0 flex-1">
            <p className="break-all font-mono">{b.ip} <span className="font-sans text-muted">{flag(b.place.code)} {b.place.country}</span></p>
            <p className="text-muted">{b.reason}, blocked by {b.made_by === 'you' ? 'you' : 'automatic blocking'}, {b.expires ? `until ${clock(b.expires)}` : 'no end date'}</p>
            <p className={b.active_on.length ? 'text-good' : 'text-accent'}>{b.active_on.length ? `In force on ${b.active_on.join(', ')}` : b.waiting_on.length ? `Waiting for ${b.waiting_on.join(', ')}` : 'Not in force: no connected server has blocking on'}</p>
          </div>
          <button className="btn" onClick={async () => { await api(`/api/blocks/${b.id}`, { method: 'DELETE' }).catch(() => {}); onChanged(); }}>Unblock</button>
        </li>
      ))}</ul>
    </div>
  );
}
