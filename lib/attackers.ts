import type { Block, Incident } from './types';

/** Everything one address did to one server. The globe draws one line for each of these. */
export interface Attacker {
  key: string;
  ip: string;
  serverId: number;
  /** The most serious incident: it decides the colour and thickness, and opens on a click. */
  worst: Incident;
  incidents: Incident[];
  lastSeen: number;
}

export function groupAttackers(incidents: Incident[]): Attacker[] {
  const out = new Map<string, Attacker>();
  for (const incident of incidents) {
    const key = `${incident.server_id}|${incident.ip}`;
    const known = out.get(key);
    if (!known) {
      out.set(key, { key, ip: incident.ip, serverId: incident.server_id, worst: incident, incidents: [incident], lastSeen: incident.last_seen });
      continue;
    }
    known.incidents.push(incident);
    known.lastSeen = Math.max(known.lastSeen, incident.last_seen);
    if (incident.severity > known.worst.severity) known.worst = incident;
  }
  return [...out.values()];
}

/** The addresses that can still be blocked, once each. */
export function blockable(incidents: Incident[], blocks: Map<string, Block>): Incident[] {
  return groupAttackers(incidents).map(a => a.worst).filter((i, n, all) =>
    !i.refuse_block && !blocks.has(i.ip) && all.findIndex(other => other.ip === i.ip) === n);
}
