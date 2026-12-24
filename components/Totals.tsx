'use client';

import { Check, Copy } from 'lucide-react';
import { useEffect, useState } from 'react';
import { api } from '@/lib/api';
import { day, plural } from '@/lib/format';
import type { Totals as Figures } from '@/lib/types';

function sentence(t: Figures): string {
  const review = t.reviewed ? ` I reviewed ${plural(t.reviewed, 'alert')} by hand and ${t.false_alarms === 1 ? '1 was a false alarm' : `${t.false_alarms.toLocaleString('en')} were false alarms`}.` : '';
  return `In ${plural(t.days, 'day')} on a public server, ThreatMapX detected ${plural(t.attacks, 'attack')} from ${plural(t.attackers, 'address', 'addresses')} and blocked ${plural(t.blocked, 'address', 'addresses')}.${review}`;
}

/** Figures the owner can show to others, so the page also says what they leave out. */
export default function Totals({ sample }: { sample: boolean }) {
  const [totals, setTotals] = useState<Figures | null>(null);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (sample) return;
    const load = () => void api<Figures>('/api/totals').then(setTotals).catch(() => {});
    load();
    const timer = setInterval(load, 30_000);
    return () => clearInterval(timer);
  }, [sample]);

  if (sample) return <p className="px-5 py-6 text-sm text-muted">Totals from your own server appear here. Sample and lab data never count.</p>;
  if (!totals) return <p className="px-5 py-6 text-sm text-muted">Loading totals…</p>;
  if (!totals.since) return <p className="px-5 py-6 text-sm text-muted">Counting starts when a server is connected. Uploaded files and test servers never count.</p>;

  const t = totals;
  const rows: [string, number, string][] = [
    ['Days running', t.days, `Since ${day(t.since!)}, connected for ${plural(t.hours, 'hour')}`],
    ['Attacks detected', t.attacks, `From ${plural(t.attackers, 'address', 'addresses')}`],
    ['Addresses blocked', t.blocked, 'Confirmed by the server’s firewall'],
    ['False alarms', t.false_alarms, t.reviewed ? `Out of ${plural(t.reviewed, 'alert')} you reviewed` : 'You have not reviewed any alert yet'],
    ['Log lines read', t.lines, ''],
  ];
  const most = Math.max(1, ...t.kinds.map(k => k.count));
  return (
    <div className="flex-1 space-y-6 overflow-y-auto px-5 py-5 text-sm">
      <dl className="divide-y divide-line">
        {rows.map(([label, value, about]) => (
          <div key={label} className="flex items-baseline gap-4 py-2.5 first:pt-0">
            <dt className="flex-1">{label}{about && <span className="block text-[13px] text-muted">{about}</span>}</dt>
            <dd className="text-xl font-semibold tabular-nums">{value.toLocaleString('en')}</dd>
          </div>
        ))}
      </dl>
      {t.kinds.length > 0 && (
        <div>
          <h3 className="text-base font-semibold">By kind</h3>
          <ul className="mt-2 space-y-1.5">{t.kinds.map(k => (
            <li key={k.label} className="grid grid-cols-[13rem_1fr_3rem] items-center gap-3">
              <span className="truncate" title={k.label}>{k.label}</span>
              <span className="h-1.5 rounded-full bg-line"><span className="block h-full rounded-full bg-accent" style={{ width: `${(k.count / most) * 100}%` }} /></span>
              <span className="text-right tabular-nums text-muted">{k.count.toLocaleString('en')}</span>
            </li>
          ))}</ul>
        </div>
      )}
      <div className="rounded-md bg-ground p-3">
        <p>{sentence(t)}</p>
        <button className="btn mt-3" onClick={async () => { await navigator.clipboard.writeText(sentence(t)); setCopied(true); setTimeout(() => setCopied(false), 2000); }}>
          {copied ? <Check size={16} aria-hidden /> : <Copy size={16} aria-hidden />}{copied ? 'Copied' : 'Copy these figures'}
        </button>
      </div>
      <p className="text-[13px] text-muted">Only real traffic counts. Uploaded files, test servers, lines written before the server was connected, and addresses on your never-block list are left out. To review an alert, open the attack and mark it as handled or as a false alarm.</p>
    </div>
  );
}
