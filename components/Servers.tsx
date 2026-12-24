'use client';

import { Check, Copy, FileUp, Plus, Trash2 } from 'lucide-react';
import { useRef, useState } from 'react';
import { api } from '@/lib/api';
import { ago, plural } from '@/lib/format';
import type { Server, Source } from '@/lib/types';
import { useNow } from '@/lib/useNow';

function CopyBox({ text }: { text: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <div className="rounded-md bg-ground p-3">
      <pre className="max-h-56 overflow-auto whitespace-pre-wrap break-all font-mono text-[13px] leading-relaxed">{text}</pre>
      <button className="btn mt-3" onClick={async () => { await navigator.clipboard.writeText(text); setCopied(true); setTimeout(() => setCopied(false), 2000); }}>
        {copied ? <Check size={16} aria-hidden /> : <Copy size={16} aria-hidden />}{copied ? 'Copied' : 'Copy command'}
      </button>
    </div>
  );
}

function Connect({ onDone, onAdded }: { onDone: () => void; onAdded: () => void }) {
  const [name, setName] = useState('');
  const [web, setWeb] = useState('/var/log/nginx/access.log');
  const [ssh, setSsh] = useState('journal');
  const [block, setBlock] = useState(true);
  const [test, setTest] = useState(false);
  const [token, setToken] = useState('');
  const [error, setError] = useState('');

  const create = async (e: React.FormEvent) => {
    e.preventDefault(); setError('');
    try {
      const made = await api<{ token: string }>('/api/servers', { method: 'POST', body: { name, test } });
      setToken(made.token); onAdded();
    } catch (problem) { setError(problem instanceof Error ? problem.message : 'That did not work.'); }
  };

  if (token) {
    const here = location.origin;
    const local = ['localhost', '127.0.0.1'].includes(location.hostname);
    const insecure = location.protocol === 'http:' && !local;
    const quote = (s: string) => (/^[\w./*:-]+$/.test(s) ? s : `'${s.replaceAll("'", `'\\''`)}'`);
    const options = [`--server ${here}`, `--token ${token}`, web && `--web ${quote(web)}`, ssh && `--ssh ${quote(ssh)}`, block && '--block', '--history', insecure && '--allow-http'].filter(Boolean);
    return (
      <div className="space-y-3 p-5 text-sm">
        <h3 className="text-base font-semibold">Run this on “{name}”</h3>
        <p className="text-muted">It installs a small background service. The token is shown only once.</p>
        <CopyBox text={`curl -fsSL ${here}/agent.py -o threatmapx_agent.py\nsudo python3 threatmapx_agent.py install \\\n  ${options.join(' \\\n  ')}`} />
        {local && <p className="text-accent">You opened ThreatMapX at {here}, so this command only works on the same computer. For another server, open ThreatMapX at its public HTTPS address first.</p>}
        {insecure && <p className="text-bad">This page is not on HTTPS, so log lines would travel unencrypted. Use this only on a private network.</p>}
        <p className="text-muted">The server appears as online here within a few seconds.</p>
        <button className="btn" onClick={onDone}>Done</button>
      </div>
    );
  }
  return (
    <form onSubmit={create} className="space-y-4 p-5 text-sm">
      <h3 className="text-base font-semibold">Connect a server</h3>
      <label className="block">Name<input className="field mt-1" required maxLength={60} value={name} onChange={e => setName(e.target.value)} placeholder="Shop website" autoFocus /></label>
      <label className="block">Web access log<input className="field mt-1 font-mono" value={web} onChange={e => setWeb(e.target.value)} />
        <span className="mt-1 block text-[13px] text-muted">For Apache on Ubuntu, use /var/log/apache2/access.log. Caddy’s JSON logs work too. Leave empty to skip.</span></label>
      <label className="block">SSH log<select className="field mt-1" value={ssh} onChange={e => setSsh(e.target.value)}>
        <option value="journal">System journal (most servers since 2023)</option><option value="/var/log/auth.log">/var/log/auth.log (Debian, Ubuntu)</option>
        <option value="/var/log/secure">/var/log/secure (Red Hat, Fedora)</option><option value="">Don’t watch SSH</option></select></label>
      <label className="flex items-start gap-2.5"><input type="checkbox" className="mt-0.5 accent-accent" checked={block} onChange={e => setBlock(e.target.checked)} />
        <span>Allow blocking from this dashboard<span className="block text-[13px] text-muted">Uses the server’s own firewall (nftables). Nothing is blocked until you say so.</span></span></label>
      <label className="flex items-start gap-2.5"><input type="checkbox" className="mt-0.5 accent-accent" checked={test} onChange={e => setTest(e.target.checked)} />
        <span>This is a test server<span className="block text-[13px] text-muted">Its attacks are left out of your totals.</span></span></label>
      {error && <p role="alert" className="text-bad">{error}</p>}
      <div className="flex gap-2"><button className="btn btn-main" type="submit">Get the command</button><button className="btn" type="button" onClick={onDone}>Cancel</button></div>
    </form>
  );
}

export function UploadButton({ onDone, main }: { onDone: (message: string) => void; main?: boolean }) {
  const input = useRef<HTMLInputElement>(null);
  const [busy, setBusy] = useState(false);
  const send = async (file: File) => {
    setBusy(true);
    try {
      const r = await api<{ read: number; incidents: number }>(`/api/upload?name=${encodeURIComponent(file.name)}`, { method: 'POST', raw: file });
      onDone(`Read ${plural(r.read, 'line')} of ${file.name} and found ${plural(r.incidents, 'incident')}.`);
    } catch (e) { onDone(e instanceof Error ? e.message : 'The upload failed.'); }
    setBusy(false);
  };
  return (
    <>
      <input ref={input} type="file" accept=".log,.txt,.gz,.1" className="hidden" onChange={e => { const f = e.target.files?.[0]; e.target.value = ''; if (f) void send(f); }} />
      <button className={`btn ${main ? 'btn-main' : ''}`} disabled={busy} onClick={() => input.current?.click()}><FileUp size={16} aria-hidden />{busy ? 'Reading the file…' : 'Check a log file'}</button>
    </>
  );
}

export default function Servers({ servers, sources, onChanged }: { servers: Server[]; /** Only for sample data. */ sources: Source[] | null; onChanged: () => void }) {
  const sample = sources !== null;
  const now = useNow();
  const [adding, setAdding] = useState(false);
  const [note, setNote] = useState('');
  if (adding) return <div className="flex-1 overflow-y-auto"><Connect onDone={() => setAdding(false)} onAdded={onChanged} /></div>;

  const state = (s: Server) => {
    if (s.kind === 'upload') return `Log file, ${plural(s.lines, 'line')}`;
    if (!s.last_seen) return 'Waiting for the agent’s first message';
    return `${s.online ? 'Online' : `Offline, last seen ${ago(s.last_seen, now)}`}, ${plural(s.lines, 'line')} read`;
  };
  return (
    <div className="flex-1 overflow-y-auto">
      {!sample && <div className="flex flex-wrap gap-2 border-b border-line px-5 py-4"><button className="btn btn-main" onClick={() => setAdding(true)}><Plus size={16} aria-hidden />Connect a server</button><UploadButton onDone={m => { setNote(m); onChanged(); }} /></div>}
      {note && <p role="status" className="border-b border-line px-5 py-3 text-sm">{note}</p>}
      {servers.length === 0 && <p className="px-5 py-6 text-sm text-muted">No servers yet. Connect one to watch it live, or check a log file you already have.</p>}
      <ul>{servers.map(s => (
        <li key={s.id} className="flex items-start gap-3 border-b border-line px-5 py-4 text-sm">
          <span className={`mt-1.5 h-2.5 w-2.5 shrink-0 rounded-full ${s.kind === 'upload' ? 'bg-muted' : s.online ? 'bg-good' : 'bg-bad'}`} aria-hidden />
          <div className="min-w-0 flex-1">
            <p className="break-words font-medium">{s.name}{s.test && <span className="font-normal text-muted"> (test, not in your totals)</span>}</p>
            <p className="text-muted">{state(s)}</p>
            {sources?.filter(x => x.name === s.name).map(x => <p key={x.name} className="mt-1 text-muted">{x.about} <a className="text-accent hover:underline" href={x.url} target="_blank" rel="noreferrer">Source</a></p>)}
            {s.kind === 'agent' && s.blocking && <p className={s.blocking === 'error' ? 'text-bad' : 'text-muted'}>{s.blocking === 'active' ? 'Blocking is on' : s.blocking === 'off' ? 'Blocking is off. Reinstall the agent with --block to turn it on.' : `Blocking failed: ${s.blocking_detail}`}</p>}
            {s.unread_lines > 0 && s.unread_lines > s.lines / 20 && <p className="text-bad">{plural(s.unread_lines, 'line')} could not be read. Check that the log uses the common or combined format.</p>}
          </div>
          {!sample && <button className="p-1 text-muted hover:text-bad" aria-label={`Remove ${s.name}`}
            onClick={async () => { if (confirm(`Remove “${s.name}” and everything found on it?`)) { await api(`/api/servers/${s.id}`, { method: 'DELETE' }).catch(() => {}); onChanged(); } }}><Trash2 size={17} /></button>}
        </li>
      ))}</ul>
    </div>
  );
}
