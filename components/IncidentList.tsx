'use client';

import { Search, X } from 'lucide-react';
import { useMemo, useState } from 'react';
import { ago, flag, GROUPS, LEVELS, plural } from '@/lib/format';
import type { Group, Incident, Server } from '@/lib/types';
import { useNow } from '@/lib/useNow';

interface Props {
  incidents: Incident[];
  servers: Server[];
  blocked: Set<string>;
  selectedId: number | null;
  country: { code: string; name: string } | null;
  onCountry: (value: null) => void;
  onSelect: (incident: Incident) => void;
  empty: React.ReactNode;
}

const LEVEL_STYLE = { critical: 'bg-bad text-ground', high: 'bg-bad/20 text-bad', medium: 'bg-accent/15 text-accent', low: 'bg-raised text-muted' };

export function LevelBadge({ incident }: { incident: Incident }) {
  return (
    <span className={`inline-block w-[4.5rem] shrink-0 rounded px-1.5 py-0.5 text-center text-xs font-semibold ${LEVEL_STYLE[incident.level]}`}
      title={`Severity ${incident.severity} of 100`}>
      {LEVELS[incident.level]}
    </span>
  );
}

export default function IncidentList({ incidents, servers, blocked, selectedId, country, onCountry, onSelect, empty }: Props) {
  const now = useNow();
  const names = useMemo(() => new Map(servers.length > 1 ? servers.map(s => [s.id, s.name]) : []), [servers]);
  const [text, setText] = useState('');
  const [group, setGroup] = useState<Group | 'all'>('all');
  const [closed, setClosed] = useState(false);
  const [sort, setSort] = useState<'time' | 'severity'>('severity');

  const shown = useMemo(() => {
    const query = text.trim().toLowerCase();
    const list = incidents.filter(i =>
      (closed || i.status === 'open') && (group === 'all' || i.group === group) && (!country || i.place.code === country.code)
      && (!query || `${i.ip} ${i.label} ${i.place.country} ${i.evidence.map(e => e.request).join(' ')}`.toLowerCase().includes(query)));
    return sort === 'severity' ? [...list].sort((a, b) => b.severity - a.severity || b.last_seen - a.last_seen) : list;
  }, [incidents, text, group, closed, sort, country]);

  if (!incidents.length) return <div className="flex-1 overflow-y-auto">{empty}</div>;

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div className="space-y-2 border-b border-line px-5 py-3">
        <label className="relative block">
          <Search size={15} className="absolute left-3 top-1/2 -translate-y-1/2 text-muted" aria-hidden />
          <input className="field pl-9" placeholder="Search address, country or request" value={text} onChange={e => setText(e.target.value)} aria-label="Search attacks" />
        </label>
        <div className="flex gap-2">
          <select className="field" value={group} onChange={e => setGroup(e.target.value as Group | 'all')} aria-label="Kind of attack">
            <option value="all">All kinds</option>
            {Object.entries(GROUPS).map(([key, g]) => <option key={key} value={key}>{g.label}</option>)}
          </select>
          <select className="field" value={sort} onChange={e => setSort(e.target.value as 'time' | 'severity')} aria-label="Order">
            <option value="severity">Most serious first</option>
            <option value="time">Newest first</option>
          </select>
        </div>
        <div className="flex items-center justify-between text-[13px] text-muted">
          <label className="flex items-center gap-2"><input type="checkbox" className="accent-accent" checked={closed} onChange={e => setClosed(e.target.checked)} />Show handled</label>
          {country
            ? <button className="flex items-center gap-1 text-ink" onClick={() => onCountry(null)}>{country.name} only <X size={14} aria-label="Show all countries" /></button>
            : <span>{plural(shown.length, 'incident')}</span>}
        </div>
      </div>
      <ul className="flex-1 overflow-y-auto">
        {shown.length === 0 && <li className="px-5 py-8 text-sm text-muted">Nothing matches. Change the search or the filters above.</li>}
        {shown.map(i => (
          <li key={i.id}>
            <button onClick={() => onSelect(i)} aria-current={i.id === selectedId}
              className={`block w-full border-b border-line px-5 py-3 text-left hover:bg-raised ${i.id === selectedId ? 'bg-raised' : ''} ${i.status !== 'open' ? 'opacity-60' : ''}`}>
              <span className="flex items-center gap-2.5">
                <span className="h-2.5 w-2.5 shrink-0 rounded-full" style={{ background: GROUPS[i.group].color }} aria-hidden />
                <span className="truncate text-sm font-medium">{i.label}</span>
                <span className="ml-auto"><LevelBadge incident={i} /></span>
              </span>
              <span className="mt-1.5 flex items-center gap-2 pl-5 text-[13px] text-muted">
                <span className="truncate font-mono text-ink">{i.ip}</span>
                <span className="truncate">{flag(i.place.code)} {[i.place.country, names.get(i.server_id)].filter(Boolean).join(', ')}</span>
                <span className="ml-auto shrink-0">{blocked.has(i.ip) ? 'Blocked' : i.status === 'handled' ? 'Handled' : i.status === 'false_alarm' ? 'False alarm' : now ? ago(i.last_seen, now) : ''}</span>
              </span>
            </button>
          </li>
        ))}
      </ul>
    </div>
  );
}
