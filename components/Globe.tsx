'use client';

import dynamic from 'next/dynamic';

const Globe = dynamic(() => import('./GlobeScene'), {
  ssr: false,
  loading: () => <div className="grid h-full place-items-center text-sm text-muted">Loading the map…</div>,
});

export default Globe;
