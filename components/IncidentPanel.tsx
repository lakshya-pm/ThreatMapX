'use client';

import { Ban, Check, CircleHelp, ShieldCheck, TriangleAlert, X } from 'lucide-react';
import { useEffect, useState } from 'react';
import { api } from '@/lib/api';
import { clock, flag, GROUPS, plural } from '@/lib/format';
import type { Block, Evidence, HeatPiece, Incident, Status } from '@/lib/types';
import { LevelBadge } from './IncidentList';

interface Props {
  incident: Incident;
  others: Incident[];
  block: Block | undefined;
  serverName: string;
  sampleHeat: HeatPiece[] | null; // null when connected to a real server
  onClose: () => void;
  onChanged: () => void;
  onSelect: (incident: Incident) => void;
}

const HOW = { rule: 'a known attack pattern', behaviour: 'unusual behaviour', model: 'the statistical model' };
const OUTCOME = {
  succeeded: { icon: TriangleAlert, style: 'border-bad/50 bg-bad/10', title: 'It worked' },
  failed: { icon: ShieldCheck, style: 'border-good/40 bg-good/10', title: 'It did not work' },
  unknown: { icon: CircleHelp, style: 'border-line bg-raised', title: 'Can’t tell from the log' },
};

/** The request with the part that triggered the rule marked. */
function Marked({ item }: { item: Evidence }) {
  const at = item.matched ? item.request.toLowerCase().indexOf(item.matched.toLowerCase()) : -1;
  if (at < 0 || !item.matched) return <>{item.request}</>;
  return <>{item.request.slice(0, at)}<mark className="rounded-sm bg-accent px-0.5 text-ground">{item.request.slice(at, at + item.matched.length)}</mark>{item.request.slice(at + item.matched.length)}</>;
}

function Heat({ piece }: { piece: HeatPiece }) {
  const top = Math.max(0.001, ...piece.heat.map(Math.abs));
  return (
    <p className="break-all rounded-md bg-ground p-3 font-mono text-[13px] leading-6">
      {[...piece.text].map((char, i) => {
        const value = (piece.heat[i] ?? 0) / top;
        return <span key={i} style={{ background: value > 0 ? `rgba(227,73,72,${value * 0.8})` : `rgba(76,195,138,${-value * 0.5})` }}>{char}</span>;
      })}
      <span className="mt-1 block font-sans text-muted">Score {(piece.score * 100).toFixed(1)} of 100</span>
    </p>
  );
}

export default function IncidentPanel({ incident, others, block, serverName, sampleHeat, onClose, onChanged, onSelect }: Props) {
  const sample = sampleHeat !== null;
  const [hours, setHours] = useState('24');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [heat, setHeat] = useState<HeatPiece[]>(sampleHeat ?? []);
  const usesModel = incident.how.includes('model');

  useEffect(() => {
    if (sample || !usesModel) return;
    let current = true;
    api<HeatPiece[]>(`/api/incidents/${incident.id}/model`).then(h => { if (current) setHeat(h); }).catch(() => {});
    return () => { current = false; };
  }, [incident.id, sample, usesModel]);

  const act = async (work: () => Promise<unknown>) => {
    setBusy(true); setError('');
    try { await work(); onChanged(); } catch (e) { setError(e instanceof Error ? e.message : 'That did not work.'); }
    setBusy(false);
  };
  const setStatus = (status: Status) => act(() => api(`/api/incidents/${incident.id}`, { method: 'PATCH', body: { status } }));
  const outcome = OUTCOME[incident.outcome];

  return (
    <section className="absolute inset-y-0 right-0 z-20 flex w-full max-w-[460px] flex-col border-l border-line bg-panel" aria-label="Attack details">
      <header className="flex items-start gap-3 border-b border-line px-5 py-4">
        <div className="min-w-0 flex-1">
          <p className="flex items-center gap-2 text-[13px] text-muted">
            <span className="h-2.5 w-2.5 rounded-full" style={{ background: GROUPS[incident.group].color }} aria-hidden />{GROUPS[incident.group].label}
          </p>
          <h2 className="mt-1 text-lg font-semibold leading-snug">{incident.label}</h2>
          <p className="mt-1 break-all font-mono text-sm">{incident.ip} <span className="font-sans text-muted">{flag(incident.place.code)} {incident.place.country ?? 'Place unknown'}</span></p>
        </div>
        <LevelBadge incident={incident} />
        <button onClick={onClose} className="-m-1 p-1 text-muted hover:text-ink" aria-label="Close details"><X size={20} /></button>
      </header>

      <div className="flex-1 space-y-6 overflow-y-auto px-5 py-5 text-sm leading-relaxed">
        <p className="break-words text-[15px]">{incident.summary}</p>

        <div className={`flex gap-3 rounded-md border p-3 ${outcome.style}`}>
          <outcome.icon size={18} className="mt-0.5 shrink-0" aria-hidden />
          <div><p className="font-semibold">{outcome.title}</p><p className="break-words">{incident.outcome_text}</p></div>
        </div>

        <div><h3 className="font-semibold">What this is</h3><p className="mt-1 text-muted">{incident.meaning}</p></div>
        <div><h3 className="font-semibold">What to do</h3><p className="mt-1 text-muted">{incident.advice}</p></div>

        {usesModel && heat.length > 0 && (
          <div>
            <h3 className="font-semibold">Why the model flagged it</h3>
            <p className="mb-2 mt-1 text-muted">Red text raised the score and green text lowered it.</p>
            <div className="space-y-2">{heat.slice(0, 3).map((piece, i) => <Heat key={i} piece={piece} />)}</div>
          </div>
        )}

        <div>
          <h3 className="font-semibold">Evidence from the log</h3>
          <p className="mt-1 text-muted">Found by {incident.how.map(h => HOW[h]).join(' and ')} on {serverName}. Showing {incident.evidence.length} of {plural(incident.count, 'line')}.</p>
          <ol className="mt-2 space-y-2">
            {incident.evidence.map((e, i) => (
              <li key={i} className="rounded-md bg-ground p-3">
                <p className="max-h-40 overflow-y-auto whitespace-pre-wrap break-all font-mono text-[13px]">{e.method && <span className="text-muted">{e.method} </span>}<Marked item={e} /></p>
                <p className="mt-1.5 text-[13px] text-muted">{e.reason}{e.status ? `. Answered with ${e.status}` : ''}, {clock(e.ts)}</p>
              </li>
            ))}
          </ol>
        </div>

        {others.length > 0 && (
          <div>
            <h3 className="font-semibold">Also from this address</h3>
            <ul className="mt-1">{others.slice(0, 8).map(o => (
              <li key={o.id}><button className="py-1 text-left text-accent hover:underline" onClick={() => onSelect(o)}>{o.label}, severity {o.severity}, {clock(o.last_seen)}</button></li>
            ))}</ul>
          </div>
        )}

        <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-[13px]">
          <dt className="text-muted">First seen</dt><dd>{clock(incident.first_seen)}</dd>
          <dt className="text-muted">Last seen</dt><dd>{clock(incident.last_seen)}</dd>
          <dt className="text-muted">Severity</dt><dd>{incident.severity} of 100</dd>
          <dt className="text-muted">MITRE ATT&amp;CK</dt><dd><a className="text-accent hover:underline" target="_blank" rel="noreferrer" href={`https://attack.mitre.org/techniques/${incident.mitre.id.replace('.', '/')}/`}>{incident.mitre.id} {incident.mitre.name}</a></dd>
        </dl>
      </div>

      <footer className="space-y-3 border-t border-line px-5 py-4 text-sm">
        {error && <p role="alert" className="text-bad">{error}</p>}
        {sample ? <p className="text-muted">This is recorded data. Connect a server to block attackers.</p>
          : block ? (
            <div className="flex items-center gap-3">
              <p className="flex-1"><b>Blocked{block.expires ? ` until ${clock(block.expires)}` : ' until you unblock it'}.</b>{' '}
                <span className="text-muted">{block.active_on.length ? `In force on ${block.active_on.join(', ')}.` : block.waiting_on.length ? `Waiting for ${block.waiting_on.join(', ')}.` : 'No connected server has blocking turned on.'}</span></p>
              <button className="btn" disabled={busy} onClick={() => act(() => api(`/api/blocks/${block.id}`, { method: 'DELETE' }))}>Unblock</button>
            </div>
          ) : incident.refuse_block ? <p className="text-muted">Can’t be blocked. {incident.refuse_block}</p>
          : (
            <div className="flex gap-2">
              <button className="btn btn-main flex-1" disabled={busy}
                onClick={() => act(() => api('/api/blocks', { method: 'POST', body: { ip: incident.ip, hours: hours === 'forever' ? null : Number(hours), incident_id: incident.id } }))}>
                <Ban size={16} aria-hidden /> Block this address
              </button>
              <select className="field w-auto" value={hours} onChange={e => setHours(e.target.value)} aria-label="How long to block">
                <option value="1">1 hour</option><option value="24">1 day</option><option value="168">1 week</option><option value="720">30 days</option><option value="forever">Forever</option>
              </select>
            </div>
          )}
        {!sample && (incident.status === 'open' ? (
          <div className="flex gap-2">
            <button className="btn flex-1" disabled={busy} onClick={() => setStatus('handled')}><Check size={16} aria-hidden /> Mark as handled</button>
            <button className="btn flex-1" disabled={busy} onClick={() => setStatus('false_alarm')}>False alarm</button>
          </div>
        ) : <button className="btn w-full" disabled={busy} onClick={() => setStatus('open')}>Reopen</button>)}
      </footer>
    </section>
  );
}
