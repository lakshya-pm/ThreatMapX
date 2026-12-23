'use client';

import Globe from '@/components/Globe';
import { useMonitor } from '@/lib/useMonitor';

/** The globe alone, for a spare screen or a live wallpaper. Shows your data when you are logged in on this browser. */
export default function Wallpaper() {
  const { mode, incidents, servers } = useMonitor();
  return (
    <main className="relative h-dvh w-full">
      <Globe incidents={incidents.filter(i => i.status === 'open')} servers={servers} still />
      {mode !== 'live' && mode !== 'loading' && (
        <p className="absolute bottom-4 left-4 text-[13px] text-muted">{mode === 'sample' ? 'Sample data, not live' : 'Log in on the main page to see your data here'}</p>
      )}
    </main>
  );
}
