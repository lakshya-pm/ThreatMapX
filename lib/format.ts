import type { Group, Level } from './types';

/** Checked for colour-blind separation on the dark background. Always shown next to a text label. */
export const GROUPS: Record<Group, { label: string; color: string }> = {
  injection: { label: 'Break-in attempt', color: '#e34948' },
  probing: { label: 'Probing', color: '#c98500' },
  password: { label: 'Password guessing', color: '#9085e9' },
  flood: { label: 'Flood', color: '#199e70' },
};

export const LEVELS: Record<Level, string> = { low: 'Low', medium: 'Medium', high: 'High', critical: 'Critical' };

export const plural = (n: number, word: string) => `${n.toLocaleString('en')} ${word}${n === 1 ? '' : 's'}`;

export function ago(ts: number, now: number): string {
  const s = Math.max(0, now - ts);
  if (s < 60) return 'just now';
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  if (s < 60 * 86400) return plural(Math.floor(s / 86400), 'day') + ' ago';
  return day(ts);
}

export const day = (ts: number) =>
  new Date(ts * 1000).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' });

/** The year is only written when it isn't this year. */
export const clock = (ts: number) =>
  new Date(ts * 1000).toLocaleString('en-GB', { day: 'numeric', month: 'short', year: new Date(ts * 1000).getFullYear() === new Date().getFullYear() ? undefined : 'numeric', hour: '2-digit', minute: '2-digit' });

export function flag(code: string | null): string {
  return code && /^[A-Z]{2}$/.test(code) ? String.fromCodePoint(...[...code].map(c => 0x1f1a5 + c.charCodeAt(0))) : '';
}

/** Spread addresses from one country around its middle, always at the same spot for the same address. */
export function spread(ip: string, lat: number, lng: number): [number, number] {
  let h = 2166136261;
  for (const c of ip) h = Math.imul(h ^ c.charCodeAt(0), 16777619) >>> 0;
  return [lat + ((h % 1000) / 1000 - 0.5) * 4, lng + (((h >>> 10) % 1000) / 1000 - 0.5) * 6];
}
