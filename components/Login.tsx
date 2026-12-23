'use client';

import { useState } from 'react';
import { api } from '@/lib/api';

export default function Login({ onDone, onSample }: { onDone: () => void; onSample: () => void }) {
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const submit = async (e: React.FormEvent) => {
    e.preventDefault(); setError('');
    try { await api('/api/login', { method: 'POST', body: { password } }); onDone(); }
    catch (problem) { setError(problem instanceof Error ? problem.message : 'That did not work.'); }
  };
  return (
    <main className="grid min-h-dvh place-items-center px-5">
      <form onSubmit={submit} className="w-full max-w-sm">
        <h1 className="text-2xl font-semibold">ThreatMapX</h1>
        <p className="mt-2 text-sm text-muted">See who is attacking your website and block them.</p>
        <label className="mt-6 block text-sm">Password<input className="field mt-1" type="password" autoComplete="current-password" autoFocus required value={password} onChange={e => setPassword(e.target.value)} /></label>
        {error && <p role="alert" className="mt-2 text-sm text-bad">{error}</p>}
        <button className="btn btn-main mt-4 w-full">Log in</button>
        <p className="mt-4 text-[13px] text-muted">The first password is printed in the server’s log when it starts for the first time.</p>
        <button type="button" className="mt-4 text-sm text-accent hover:underline" onClick={onSample}>Look at sample data instead</button>
      </form>
    </main>
  );
}
