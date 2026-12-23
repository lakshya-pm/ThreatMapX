'use client';

import { useMemo } from 'react';
import Globe from '@/components/Globe';
import { useNow } from '@/lib/useNow';
import { useMonitor } from '@/lib/useMonitor';

/** The globe alone, for a spare screen or a live wallpaper. Shows your data when you are logged in on this browser. */
export default function Wallpaper() {
  const { mode, incidents, servers, blocks } = useMonitor();
  const now = useNow();
  const open = useMemo(() => incidents.filter(i => i.status === 'open'), [incidents]);
  const blocked = useMemo(() => new Set(blocks.map(b => b.ip)), [blocks]);
  return (
    <main className="relative h-dvh w-full">
      <Globe incidents={open} servers={servers} blocked={blocked} movingSince={mode === 'live' ? now - 3600 : undefined} still />
      {mode !== 'live' && mode !== 'loading' && (
        <p className="absolute bottom-4 left-4 text-[13px] text-muted">{mode === 'sample' ? 'Sample data, not live' : 'Log in on the main page to see your data here'}</p>
      )}
    </main>
  );
}
