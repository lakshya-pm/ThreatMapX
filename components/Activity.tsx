'use client';

import { useState } from 'react';
import { clock, plural } from '@/lib/format';
import type { Overview } from '@/lib/types';


/** Attack lines in each of the last 24 hours. One series, so the title names it and there is no legend. */
export default function Activity({ hours }: { hours: Overview['hours'] }) {
  const [active, setActive] = useState<number | null>(null);
  const top = Math.max(1, ...hours.map(h => h.flagged));
  const shown = active === null ? null : hours[active];
  const total = hours.reduce((sum, h) => sum + h.flagged, 0);

  return (
    <figure className="border-b border-line px-5 py-4">
      <figcaption className="mb-2 flex items-baseline justify-between text-[13px] text-muted">
        <span>Attack lines per hour, 24 hours</span>
        <span className="tabular-nums" aria-live="polite">
          {shown ? `${clock(shown.hour)}: ${shown.flagged.toLocaleString('en')} of ${plural(shown.lines, 'line')}` : `${total.toLocaleString('en')} in total`}
        </span>
      </figcaption>
      <div className="flex h-14 items-end border-b border-line" onMouseLeave={() => setActive(null)} role="img"
        aria-label={`${plural(total, 'attack line')} in the last 24 hours, at most ${top} in one hour.`}>
        {hours.map((h, i) => (
          <div key={h.hour} className="flex h-full flex-1 items-end px-px" onMouseEnter={() => setActive(i)}>
            <div className={`w-full rounded-t-[3px] ${active === i ? 'bg-ink' : 'bg-accent'}`}
              style={{ height: h.flagged ? `${Math.max(5, (h.flagged / top) * 100)}%` : 0 }} />
          </div>
        ))}
      </div>
      <table className="sr-only">
        <caption>Attack lines per hour</caption>
        <tbody>{hours.map(h => <tr key={h.hour}><th>{clock(h.hour)}</th><td>{h.flagged}</td><td>{h.lines}</td></tr>)}</tbody>
      </table>
    </figure>
  );
}
