export type Group = 'injection' | 'probing' | 'password' | 'flood';
export type Level = 'low' | 'medium' | 'high' | 'critical';
export type Status = 'open' | 'handled' | 'false_alarm';

export interface Place {
  code: string | null;
  country: string | null;
  lat: number | null;
  lng: number | null;
}

export interface Evidence {
  ts: number;
  request: string;
  reason: string;
  method?: string;
  raw?: string;
  status?: number;
  size?: number;
  agent?: string;
  matched?: string;
  note?: string;
  piece?: string;
  model_score?: number;
}

export interface Incident {
  id: number;
  server_id: number;
  ip: string;
  category: string;
  label: string;
  group: Group;
  severity: number;
  level: Level;
  status: Status;
  first_seen: number;
  last_seen: number;
  count: number;
  place: Place;
  how: ('rule' | 'behaviour' | 'model')[];
  reasons: Record<string, number>;
  statuses: Record<string, number>;
  users: string[];
  evidence: Evidence[];
  mitre: { id: string; name: string };
  refuse_block: string | null;
  summary: string;
  meaning: string;
  advice: string;
  outcome: 'failed' | 'succeeded' | 'unknown';
  outcome_text: string;
}

export interface Server {
  id: number;
  name: string;
  kind: 'agent' | 'upload';
  created: number;
  last_seen: number | null;
  agent_version: string | null;
  blocking: 'active' | 'off' | 'error' | null;
  blocking_detail: string | null;
  lines: number;
  unread_lines: number;
  online: boolean;
  test?: boolean;
  place: Place;
}

export interface Block {
  id: number;
  ip: string;
  reason: string;
  made_by: 'you' | 'policy';
  created: number;
  expires: number | null;
  incident_id: number | null;
  active_on: string[];
  waiting_on: string[];
  place: Place;
}

export interface Overview {
  open: number;
  attackers: number;
  serious: number;
  blocked: number;
  lines: number;
  unread_lines: number;
  hours: { hour: number; lines: number; flagged: number }[];
}

/** Lifetime figures from real traffic only. */
export interface Totals {
  since: number | null;
  days: number;
  hours: number;
  attacks: number;
  attackers: number;
  blocked: number;
  reviewed: number;
  false_alarms: number;
  lines: number;
  kinds: { label: string; count: number }[];
}

export interface Policy {
  auto_block: boolean;
  min_severity: number;
  hours: number;
  never_block: string[];
  your_address?: string;
}

export interface Headline {
  title: string;
  link: string;
  source: string;
  ts: number;
}

export interface HeatPiece {
  text: string;
  score: number;
  bias: number;
  heat: number[];
}

export interface Sample {
  overview: Overview;
  incidents: Incident[];
  servers: Server[];
  heat: Record<string, HeatPiece[]>;
  sources: Source[];
}

/** Where a recorded log came from. */
export interface Source {
  name: string;
  about: string;
  url: string;
}
