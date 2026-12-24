'use client';

import { Ban, ChartNoAxesColumn, Server as ServerIcon, Settings as SettingsIcon, ShieldAlert, Siren } from 'lucide-react';
import { useMemo, useState } from 'react';
import Activity from '@/components/Activity';
import Blocks from '@/components/Blocks';
import CountryCard from '@/components/CountryCard';
import Globe from '@/components/Globe';
import IncidentList from '@/components/IncidentList';
import IncidentPanel from '@/components/IncidentPanel';
import Legend from '@/components/Legend';
import Login from '@/components/Login';
import Replay from '@/components/Replay';
import Servers, { UploadButton } from '@/components/Servers';
import Settings from '@/components/Settings';
import Totals from '@/components/Totals';
import { api } from '@/lib/api';
import { groupAttackers } from '@/lib/attackers';
import { matches, NO_FILTERS } from '@/lib/filters';
import { clock } from '@/lib/format';
import { useMonitor } from '@/lib/useMonitor';
import { useNow } from '@/lib/useNow';
import { type Recording, useReplay } from '@/lib/useReplay';

type Tab = 'attacks' | 'blocked' | 'servers' | 'totals' | 'settings';
const TABS: { key: Tab; label: string; icon: typeof Siren }[] = [
  { key: 'attacks', label: 'Attacks', icon: Siren }, { key: 'blocked', label: 'Blocked', icon: Ban },
  { key: 'servers', label: 'Servers', icon: ServerIcon }, { key: 'totals', label: 'Totals', icon: ChartNoAxesColumn },
  { key: 'settings', label: 'Settings', icon: SettingsIcon },
];

function Stat({ value, label, strong }: { value: number; label: string; strong?: boolean }) {
  return <div><p className={`text-xl font-semibold tabular-nums ${strong ? 'text-bad' : ''}`}>{value.toLocaleString('en')}</p><p className="text-[13px] text-muted">{label}</p></div>;
}

export default function Home() {
  const monitor = useMonitor();
  const { mode, incidents, servers, blocks, overview, connected } = monitor;
  const [tab, setTab] = useState<Tab>('attacks');
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [filters, setFilters] = useState(NO_FILTERS);
  const replay = useReplay();
  const now = useNow();
  const [note, setNote] = useState('');

  const selected = incidents.find(i => i.id === selectedId) ?? null;
  const blocked = useMemo(() => new Map(blocks.map(b => [b.ip, b])), [blocks]);
  const blockedIps = useMemo(() => new Set(blocked.keys()), [blocked]);
  const sample = mode === 'sample';

  // The globe and the list always show the same incidents: the filtered ones, up to the moment of a replay.
  const { recording, at } = replay.state ?? { recording: null, at: 0 };
  const inTime = useMemo(() => (recording
    ? incidents.filter(i => i.first_seen <= at && i.last_seen >= recording.from && (recording.serverId === null || i.server_id === recording.serverId))
    : incidents), [incidents, recording, at]);
  const allKinds = useMemo(() => inTime.filter(i => matches(i, { ...filters, group: 'all' })), [inTime, filters]);
  const shown = useMemo(() => allKinds.filter(i => matches(i, filters)), [allKinds, filters]);
  const legend = useMemo(() => groupAttackers(allKinds), [allKinds]);

  const recordings = useMemo<Recording[]>(() => {
    const placed = incidents.filter(i => i.place.lat !== null);
    if (!sample) return now && placed.some(i => i.last_seen > now - 86400) ? [{ key: 'day', label: 'The last 24 hours', serverId: null, from: now - 86400, to: now }] : [];
    // The recorded logs are years apart, so each one is played on its own.
    return servers.flatMap(s => {
      const own = placed.filter(i => i.server_id === s.id);
      return own.length < 2 ? [] : [{ key: String(s.id), label: s.name, serverId: s.id, from: Math.min(...own.map(i => i.first_seen)) - 60, to: Math.max(...own.map(i => i.last_seen)) + 60 }];
    });
  }, [incidents, servers, sample, now]);

  if (mode === 'loading') return <main className="grid min-h-dvh place-items-center text-sm text-muted">Loading…</main>;
  if (mode === 'login') return <Login onDone={() => void monitor.start()} onSample={() => void monitor.showSample()} />;

  const watching = servers.filter(s => s.kind === 'agent' && s.online).length;
  const agents = servers.filter(s => s.kind === 'agent').length;
  const fromCountry = filters.country ? allKinds.filter(i => i.place.code) : [];
  const movingSince = recording ? at - (recording.to - recording.from) / 24 : sample ? undefined : now - 3600;

  return (
    <div className="flex h-dvh flex-col">
      {sample && (
        <p className="flex flex-wrap items-center justify-center gap-x-3 border-b border-line bg-raised px-4 py-2 text-center text-sm">
          <span><b>Sample data, not live.</b> ThreatMapX found these attacks in public log files and in a test lab.</span>
          {monitor.hasServer
            ? <button className="text-accent hover:underline" onClick={() => void monitor.start()}>Back to login</button>
            : <a className="text-accent hover:underline" href="https://github.com/lakshya-pm/ThreatMapX#start-it">Run it on your own server</a>}
        </p>
      )}
      {mode === 'live' && !connected && <p role="status" className="border-b border-line bg-raised px-4 py-2 text-center text-sm">Connecting to the server. What you see may be out of date.</p>}

      <div className="flex min-h-0 flex-1 flex-col md:flex-row">
        <section className="relative h-[34dvh] shrink-0 overflow-hidden md:h-auto md:flex-1" aria-label="Map of attackers">
          <Globe incidents={shown} servers={servers} blocked={blockedIps} selected={selected} country={filters.country} movingSince={movingSince} focus={recording?.serverId}
            onSelect={i => setSelectedId(i.id)} onCountry={code => { setFilters(f => ({ ...f, country: f.country === code ? null : code })); setSelectedId(null); setTab('attacks'); }} />
          <div className="pointer-events-none absolute inset-x-3 bottom-3 flex items-end justify-center gap-4 md:inset-x-4 md:bottom-4 md:justify-between">
            <div className="pointer-events-auto hidden md:block">
              <Legend attackers={legend} group={filters.group} anyBlocked={blocked.size > 0} onGroup={group => setFilters({ ...filters, group })}
                movement={recording ? 'Moving lights: attacks at this moment.' : sample ? '' : 'Moving lights: seen in the last hour.'} />
            </div>
            <div className="pointer-events-auto flex min-w-0 flex-1 justify-center md:justify-end"><Replay recordings={recordings} replay={replay} /></div>
          </div>
        </section>

        <aside className="relative flex min-h-0 w-full flex-1 flex-col border-line bg-panel md:w-[460px] md:flex-none md:border-l">
          <header className="flex items-center gap-3 px-5 pb-3 pt-4">
            <ShieldAlert size={22} className="text-accent" aria-hidden />
            <h1 className="text-lg font-semibold">ThreatMapX</h1>
            <p className="ml-auto text-[13px] text-muted">{sample ? 'Sample data' : agents ? `${watching} of ${agents} server${agents === 1 ? '' : 's'} online` : 'No server connected'}</p>
          </header>
          <div className="grid grid-cols-4 gap-2 border-b border-line px-5 pb-4">
            <Stat value={overview.serious} label="Serious" strong={overview.serious > 0} />
            <Stat value={overview.attackers} label="Attackers" />
            <Stat value={overview.blocked} label="Blocked" />
            <Stat value={overview.lines} label="Lines read" />
          </div>
          <nav className="flex border-b border-line px-3" aria-label="Sections">
            {TABS.map(t => (
              <button key={t.key} onClick={() => setTab(t.key)} aria-current={tab === t.key ? 'page' : undefined}
                className={`-mb-px flex items-center gap-1.5 border-b-2 px-2 py-2.5 text-sm ${tab === t.key ? 'border-accent text-ink' : 'border-transparent text-muted hover:text-ink'}`}>
                <t.icon size={15} className="hidden sm:block" aria-hidden />{t.label}
              </button>
            ))}
          </nav>
          {tab === 'attacks' && <>
            {recording && <p role="status" className="border-b border-line bg-raised px-5 py-2 text-[13px]">Replay: only attacks that began before {clock(at)}.</p>}
            {fromCountry.length > 0 && <CountryCard key={filters.country} incidents={fromCountry} blocks={blocked} sample={sample} onClose={() => setFilters({ ...filters, country: null })} onChanged={() => void monitor.reload()} />}
            {filters.country && fromCountry.length === 0 && (
              <p className="border-b border-line bg-raised px-5 py-3 text-sm">Nothing here from this country. <button className="text-accent hover:underline" onClick={() => setFilters({ ...filters, country: null })}>Show all countries</button></p>
            )}
            {!recording && !filters.country && overview.hours.some(h => h.flagged > 0) && <Activity hours={overview.hours} />}
            <IncidentList incidents={shown} total={incidents.length} servers={servers} blocked={blockedIps} selectedId={selectedId} onSelect={i => setSelectedId(i.id)}
              filters={filters} onFilters={setFilters}
              empty={
                <div className="space-y-4 px-5 py-8 text-sm">
                  <h2 className="text-base font-semibold">{agents ? 'No attacks so far' : 'Nothing to watch yet'}</h2>
                  <p className="text-muted">{agents ? 'New attacks appear here within seconds. A server that is open to the internet usually gets its first probe within an hour.' : 'Connect a server to see attacks as they happen, or check a log file you already have.'}</p>
                  <div className="flex flex-wrap gap-2">{!agents && <button className="btn btn-main" onClick={() => setTab('servers')}>Connect a server</button>}<UploadButton onDone={m => { setNote(m); void monitor.reload(); }} /></div>
                  {note && <p role="status">{note}</p>}
                </div>} />
          </>}
          {tab === 'blocked' && <Blocks blocks={blocks} sample={sample} onChanged={() => void monitor.reload()} />}
          {tab === 'servers' && <Servers servers={servers} sources={sample ? monitor.sources : null} onChanged={() => void monitor.reload()} />}
          {tab === 'totals' && <Totals sample={sample} />}
          {tab === 'settings' && <Settings sample={sample} onLogout={async () => { await api('/api/logout', { method: 'POST' }).catch(() => {}); void monitor.start(); }} />}
          {selected && (
            <IncidentPanel key={selected.id} incident={selected} block={blocked.get(selected.ip)} serverName={servers.find(s => s.id === selected.server_id)?.name ?? 'this server'}
              others={incidents.filter(i => i.ip === selected.ip && i.id !== selected.id)} sampleHeat={sample ? monitor.sampleHeat[selected.id] ?? [] : null}
              onClose={() => setSelectedId(null)} onChanged={() => void monitor.reload()} onSelect={i => setSelectedId(i.id)} />
          )}
        </aside>
      </div>
    </div>
  );
}
