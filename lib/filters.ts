import type { Group, Incident } from './types';

/** One set of filters for the globe and the list, so both always show the same attacks. */
export interface Filters {
  text: string;
  group: Group | 'all';
  country: string | null;
  closed: boolean;
}

export const NO_FILTERS: Filters = { text: '', group: 'all', country: null, closed: false };

export function matches(i: Incident, f: Filters): boolean {
  const query = f.text.trim().toLowerCase();
  return (f.closed || i.status === 'open') && (f.group === 'all' || i.group === f.group) && (!f.country || i.place.code === f.country)
    && (!query || `${i.ip} ${i.label} ${i.place.country} ${i.evidence.map(e => e.request).join(' ')}`.toLowerCase().includes(query));
}
