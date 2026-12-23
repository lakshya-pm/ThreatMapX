'use client';

import { BLOCKED_COLOR, GROUPS } from '@/lib/format';
import type { Attacker } from '@/lib/attackers';
import type { Group } from '@/lib/types';

interface Props {
  /** Attackers before the filter on kinds, so that each kind keeps its own number. */
  attackers: Attacker[];
  group: Group | 'all';
  anyBlocked: boolean;
  movement: string;
  onGroup: (group: Group | 'all') => void;
}

/** Explains the colours. Each one is also a filter for the globe and the list. */
export default function Legend({ attackers, group, anyBlocked, movement, onGroup }: Props) {
  return (
    <div className="space-y-1.5 text-[13px]">
      <ul className="-ml-2">
        {(Object.keys(GROUPS) as Group[]).map(g => {
          const count = attackers.filter(a => a.incidents.some(i => i.group === g)).length;
          return (
            <li key={g}>
              <button aria-pressed={group === g} disabled={!count && group !== g} onClick={() => onGroup(group === g ? 'all' : g)}
                className={`flex items-center gap-2 rounded px-2 py-1 enabled:hover:bg-raised ${group === g ? 'bg-raised' : ''} ${group !== 'all' && group !== g ? 'text-muted' : ''}`}>
                <span className="h-2.5 w-2.5 rounded-full" style={{ background: GROUPS[g].color }} aria-hidden />{GROUPS[g].label}
                <span className="tabular-nums text-muted">{count}</span>
              </button>
            </li>
          );
        })}
        {anyBlocked && <li className="flex items-center gap-2 px-2 py-1"><span className="h-2.5 w-2.5 rounded-full" style={{ background: BLOCKED_COLOR }} aria-hidden />Blocked</li>}
      </ul>
      <p className="max-w-[15rem] text-muted">Thicker lines are more serious. {movement}</p>
      <p className="max-w-[15rem] text-muted">Places are approximate. An address only shows its country, and attackers often use someone else’s computer.</p>
    </div>
  );
}
