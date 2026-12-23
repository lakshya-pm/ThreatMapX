'use client';

import { Ban, Server as ServerIcon, Settings as SettingsIcon, ShieldAlert, Siren } from 'lucide-react';
import { useMemo, useState } from 'react';
import Activity from '@/components/Activity';
import Blocks from '@/components/Blocks';
import Globe from '@/components/Globe';
import IncidentList from '@/components/IncidentList';
import IncidentPanel from '@/components/IncidentPanel';
import Login from '@/components/Login';
import Servers, { UploadButton } from '@/components/Servers';
import Settings from '@/components/Settings';
import { api } from '@/lib/api';
import { GROUPS } from '@/lib/format';
import type { Group } from '@/lib/types';
import { useMonitor } from '@/lib/useMonitor';

type Tab = 'attacks' | 'blocked' | 'servers' | 'settings';
const TABS: { key: Tab; label: string; icon: typeof Siren }[] = [
  { key: 'attacks', label: 'Attacks', icon: Siren }, { key: 'blocked', label: 'Blocked', icon: Ban },
  { key: 'servers', label: 'Servers', icon: ServerIcon }, { key: 'settings', label: 'Settings', icon: SettingsIcon },
];

function Stat({ value, label, strong }: { value: number; label: string; strong?: boolean }) {
  return <div><p className={`text-xl font-semibold tabular-nums ${strong ? 'text-bad' : ''}`}>{value.toLocaleString('en')}</p><p className="text-[13px] text-muted">{label}</p></div>;
}

export default function Home() {
  const monitor = useMonitor();
  const { mode, incidents, servers, blocks, overview, connected } = monitor;
  const [tab, setTab] = useState<Tab>('attacks');
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [country, setCountry] = useState<string | null>(null);
  const [note, setNote] = useState('');

  const selected = incidents.find(i => i.id === selectedId) ?? null;
  const open = useMemo(() => incidents.filter(i => i.status === 'open'), [incidents]);
  const blocked = useMemo(() => new Map(blocks.map(b => [b.ip, b])), [blocks]);
  const sample = mode === 'sample';

  if (mode === 'loading') return <main className="grid min-h-dvh place-items-center text-sm text-muted">Loading…</main>;
  if (mode === 'login') return <Login onDone={() => void monitor.start()} onSample={() => void monitor.showSample()} />;

  const watching = servers.filter(s => s.kind === 'agent' && s.online).length;
  const agents = servers.filter(s => s.kind === 'agent').length;
  const countryName = incidents.find(i => i.place.code === country)?.place.country ?? country;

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
          <Globe incidents={open} servers={servers} selected={selected} onSelect={i => setSelectedId(i.id)} onCountry={code => { setCountry(code); setTab('attacks'); }} />
          <ul className="pointer-events-none absolute bottom-4 left-4 hidden space-y-1 text-[13px] md:block">
            {(Object.keys(GROUPS) as Group[]).map(g => <li key={g} className="flex items-center gap-2"><span className="h-2.5 w-2.5 rounded-full" style={{ background: GROUPS[g].color }} />{GROUPS[g].label}</li>)}
            <li className="pt-1 text-muted">Places are accurate to the country</li>
          </ul>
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
                className={`-mb-px flex items-center gap-1.5 border-b-2 px-2.5 py-2.5 text-sm ${tab === t.key ? 'border-accent text-ink' : 'border-transparent text-muted hover:text-ink'}`}>
                <t.icon size={15} aria-hidden />{t.label}
              </button>
            ))}
          </nav>
          {tab === 'attacks' && <>
            {overview.hours.some(h => h.flagged > 0) && <Activity hours={overview.hours} />}
            <IncidentList incidents={incidents} servers={servers} blocked={new Set(blocked.keys())} selectedId={selectedId} onSelect={i => setSelectedId(i.id)}
              country={country ? { code: country, name: countryName ?? '' } : null} onCountry={setCountry}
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
