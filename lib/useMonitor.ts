'use client';

import { useCallback, useEffect, useRef, useState } from 'react';
import { api, ApiError } from './api';
import type { Block, HeatPiece, Incident, Overview, Sample, Server, Source } from './types';

export type Mode = 'loading' | 'login' | 'live' | 'sample';

const EMPTY: Overview = { open: 0, attackers: 0, serious: 0, blocked: 0, lines: 0, unread_lines: 0, hours: [] };
const KEEP = 500;

/** All data for the dashboard: live from the server, or the recorded sample when there is no server. */
export function useMonitor() {
  const [mode, setMode] = useState<Mode>('loading');
  const [connected, setConnected] = useState(false);
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [servers, setServers] = useState<Server[]>([]);
  const [blocks, setBlocks] = useState<Block[]>([]);
  const [overview, setOverview] = useState<Overview>(EMPTY);
  const [sampleHeat, setSampleHeat] = useState<Record<string, HeatPiece[]>>({});
  const [sources, setSources] = useState<Source[]>([]);
  const [hasServer, setHasServer] = useState(false);
  const refreshTimer = useRef<ReturnType<typeof setTimeout> | null>(null);

  const fail = useCallback((error: unknown) => {
    if (error instanceof ApiError && error.status === 401) setMode('login');
  }, []);

  const reload = useCallback(async () => {
    try {
      const [o, i, s, b] = await Promise.all([
        api<Overview>('/api/overview'), api<Incident[]>('/api/incidents?limit=300'),
        api<Server[]>('/api/servers'), api<Block[]>('/api/blocks'),
      ]);
      setOverview(o); setIncidents(i); setServers(s); setBlocks(b);
    } catch (error) { fail(error); }
  }, [fail]);

  /** Counters and block states change with almost every message, so fetch them at most every 2 seconds. */
  const refreshSoon = useCallback(() => {
    if (refreshTimer.current) return;
    refreshTimer.current = setTimeout(async () => {
      refreshTimer.current = null;
      try {
        const [o, s, b] = await Promise.all([api<Overview>('/api/overview'), api<Server[]>('/api/servers'), api<Block[]>('/api/blocks')]);
        setOverview(o); setServers(s); setBlocks(b);
      } catch (error) { fail(error); }
    }, 2000);
  }, [fail]);

  const showSample = useCallback(async () => {
    const sample = (await (await fetch('/sample.json')).json()) as Sample;
    setOverview(sample.overview); setIncidents(sample.incidents); setServers(sample.servers); setBlocks([]); setSampleHeat(sample.heat); setSources(sample.sources);
    setMode('sample');
  }, []);

  const start = useCallback(async () => {
    try {
      const session = await api<{ app: string; logged_in: boolean }>('/api/session');
      if (session.app !== 'threatmapx') throw new ApiError(404, '');
      setHasServer(true);
      setMode(session.logged_in ? 'live' : 'login');
    } catch {
      await showSample();
    }
  }, [showSample]);

  // eslint-disable-next-line react-hooks/set-state-in-effect -- the first request happens after mount by design
  useEffect(() => { void start(); }, [start]);

  useEffect(() => {
    if (mode !== 'live') return;
    let socket: WebSocket | null = null;
    let retry: ReturnType<typeof setTimeout> | undefined;
    let wait = 1000;
    let closed = false;

    const connect = () => {
      socket = new WebSocket(`${location.protocol === 'https:' ? 'wss' : 'ws'}://${location.host}/api/live`);
      socket.onopen = () => { setConnected(true); wait = 1000; void reload(); };
      socket.onmessage = event => {
        const message = JSON.parse(event.data as string);
        if (message.type === 'incident') {
          setIncidents(list => [message.incident as Incident, ...list.filter(i => i.id !== message.incident.id)]
            .sort((a, b) => b.last_seen - a.last_seen).slice(0, KEEP));
          refreshSoon();
        } else if (message.type === 'refresh') void reload();
        else if (message.type !== 'ping') refreshSoon();
      };
      socket.onclose = () => {
        if (closed) return;
        setConnected(false);
        retry = setTimeout(connect, wait);
        wait = Math.min(wait * 2, 30_000);
      };
    };
    connect();
    const poll = setInterval(refreshSoon, 30_000); // "online" and expiry change without any message
    return () => { closed = true; clearTimeout(retry); clearInterval(poll); socket?.close(); };
  }, [mode, reload, refreshSoon]);

  return { mode, connected, hasServer, incidents, servers, blocks, overview, sampleHeat, sources, start, reload, refreshSoon, showSample };
}

export type Monitor = ReturnType<typeof useMonitor>;
