'use client';

import { useEffect, useState } from 'react';
import { api } from '@/lib/api';
import { day } from '@/lib/format';
import type { Headline, Policy } from '@/lib/types';

export default function Settings({ sample, onLogout }: { sample: boolean; onLogout: () => void }) {
  const [policy, setPolicy] = useState<Policy | null>(null);
  const [allow, setAllow] = useState('');
  const [note, setNote] = useState<{ bad: boolean; text: string } | null>(null);
  const [news, setNews] = useState<Headline[]>([]);

  useEffect(() => {
    if (sample) return;
    api<Policy>('/api/policy').then(p => { setPolicy(p); setAllow(p.never_block.join('\n')); }).catch(() => {});
    api<Headline[]>('/api/news').then(setNews).catch(() => {});
  }, [sample]);

  if (sample) return <p className="px-5 py-6 text-sm text-muted">Settings appear here once you run your own ThreatMapX server.</p>;
  if (!policy) return <p className="px-5 py-6 text-sm text-muted">Loading settings…</p>;

  const save = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const never = allow.split(/[\s,]+/).filter(Boolean);
      await api('/api/policy', { method: 'PUT', body: { auto_block: policy.auto_block, min_severity: policy.min_severity, hours: policy.hours, never_block: never } });
      setNote({ bad: false, text: 'Saved.' });
    } catch (problem) { setNote({ bad: true, text: problem instanceof Error ? problem.message : 'That did not work.' }); }
  };
  return (
    <div className="flex-1 space-y-8 overflow-y-auto px-5 py-5 text-sm">
      <form onSubmit={save} className="space-y-4">
        <h3 className="text-base font-semibold">Automatic blocking</h3>
        <label className="flex items-start gap-2.5"><input type="checkbox" className="mt-0.5 accent-accent" checked={policy.auto_block} onChange={e => setPolicy({ ...policy, auto_block: e.target.checked })} />
          <span>Block attackers without asking me<span className="block text-[13px] text-muted">Hints from the statistical model and logins that worked are never blocked automatically, and neither is an address that has logged in over SSH before.</span></span></label>
        <div className="flex gap-3">
          <label className="flex-1">From severity<select className="field mt-1" value={policy.min_severity} onChange={e => setPolicy({ ...policy, min_severity: Number(e.target.value) })}><option value={35}>Medium (35)</option><option value={60}>High (60)</option><option value={85}>Critical (85)</option></select></label>
          <label className="flex-1">For<select className="field mt-1" value={policy.hours} onChange={e => setPolicy({ ...policy, hours: Number(e.target.value) })}><option value={1}>1 hour</option><option value={24}>1 day</option><option value={168}>1 week</option><option value={720}>30 days</option></select></label>
        </div>
        <label className="block">Never block these addresses<textarea className="field mt-1 font-mono" rows={3} value={allow} onChange={e => setAllow(e.target.value)} placeholder="One address or range per line" />
          <span className="mt-1 block text-[13px] text-muted">Add your own. This page sees you as {policy.your_address}.</span></label>
        <div className="flex items-center gap-3"><button className="btn btn-main">Save</button>{note && <span role="status" className={note.bad ? 'text-bad' : 'text-good'}>{note.text}</span>}</div>
      </form>
      {news.length > 0 && <div><h3 className="text-base font-semibold">Security news</h3><ul className="mt-2 space-y-2">{news.slice(0, 8).map(n => (
        <li key={n.link}><a className="hover:underline" href={n.link} target="_blank" rel="noreferrer">{n.title}</a><span className="block text-[13px] text-muted">{n.source}, {day(n.ts)}</span></li>))}</ul></div>}
      <button className="btn" onClick={onLogout}>Log out</button>
    </div>
  );
}
