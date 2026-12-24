'use client';

import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { FrontSide, MeshBasicMaterial } from 'three';
import Globe, { type GlobeMethods } from 'react-globe.gl';
import { groupAttackers, type Attacker } from '@/lib/attackers';
import { BLOCKED_COLOR, clock, GROUPS, plural } from '@/lib/format';
import { Flight, type FlightLook } from '@/lib/flight';
import { countries, spot } from '@/lib/places';
import type { Incident, Server } from '@/lib/types';

/** Something drawn on the globe. The same object is kept while it is shown, so that it is never drawn anew. */
interface Drawn {
  key: string;
  attacker: Attacker;
  from: [number, number];
  to: [number, number] | null;
  object: Flight | null;
}
interface Home { id: number; name: string; lat: number; lng: number }

export interface GlobeProps {
  incidents: Incident[];
  servers: Server[];
  blocked?: ReadonlySet<string>;
  selected?: Incident | null;
  country?: string | null;
  /** Attackers seen after this moment get a moving light. Leave out to move all. */
  movingSince?: number;
  /** Turn to this server. */
  focus?: number | null;
  onSelect?: (incident: Incident) => void;
  onCountry?: (code: string | null) => void;
  /** Wallpaper mode: only the turning globe, no controls. */
  still?: boolean;
}

const MAX_ATTACKERS = 200;
const iso = (feature: unknown) => (feature as { properties: { iso: string } }).properties.iso;
const escape = (text: string) => text.replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
const tip = (html: string) =>
  `<div style="font:13px/1.45 sans-serif;background:#0b0f16;color:#e6eaf1;padding:8px 10px;border-radius:6px;border:1px solid #222b3a">${html}</div>`;

// These never change. A new function on every render would make the globe rebuild its layers.
const invisible = new MeshBasicMaterial({ visible: false });
const noSide = () => invisible;
// One-sided materials, shared by countries of the same colour. The globe's own are two-sided, which makes
// three.js draw every country twice and set up its shader again each time.
const paints = new Map<string, MeshBasicMaterial>();
function paint(color: string, opacity: number): MeshBasicMaterial {
  const key = `${color}|${opacity.toFixed(2)}`;
  let material = paints.get(key);
  if (!material) paints.set(key, (material = new MeshBasicMaterial({ color, opacity: Number(opacity.toFixed(2)), transparent: true, depthWrite: false, side: FrontSide })));
  return material;
}
/** How each one should look. Known before the globe creates its line, and changed without creating it again. */
const looks = new WeakMap<Drawn, FlightLook>();
const makeFlight = (d: object) => {
  const f = d as Drawn;
  f.object = new Flight(f.key, f.from, f.to);
  const look = looks.get(f);
  if (look) f.object.setLook(look);
  return f.object;
};
const keepFlight = () => {};
const flightTip = (d: object) => {
  const { attacker: a } = d as Drawn;
  const kinds = [...new Set(a.incidents.map(i => i.label))];
  const size = a.incidents.length === 1 ? plural(a.worst.count, 'log line') : plural(a.incidents.length, 'incident');
  return tip(`<b>${escape(a.ip)}</b> ${escape(a.worst.place.country ?? '')}<br>${escape(kinds.slice(0, 3).join(', '))}${kinds.length > 3 ? ` and ${kinds.length - 3} more` : ''}`
    + `<br>${size}, last seen ${clock(a.lastSeen)}<br><span style="color:#98a3b5">Click for details</span>`);
};
const ringColor = () => (t: number) => `rgba(230,234,241,${0.7 * (1 - t)})`;

/** Remember objects by key, so the globe receives the same object again when only the data around it changed. */
function useKept<T>() {
  const [kept] = useState(() => new Map<string, T>());
  return useCallback((key: string, make: () => T): T => {
    let item = kept.get(key);
    if (item === undefined && kept.size > 1000) kept.clear(); // weeks of attackers would fill the memory
    if (item === undefined) kept.set(key, (item = make()));
    return item;
  }, [kept]);
}

export default function GlobeScene({ incidents, servers, blocked, selected, country, movingSince, focus, onSelect, onCountry, still }: GlobeProps) {
  const globe = useRef<GlobeMethods | undefined>(undefined);
  const box = useRef<HTMLDivElement>(null);
  const [size, setSize] = useState({ width: 0, height: 0 });
  const [ready, setReady] = useState(false);
  const keepHome = useKept<Home>();
  const keepDrawn = useKept<Drawn>();

  useEffect(() => {
    if (!box.current) return;
    const observer = new ResizeObserver(([entry]) =>
      setSize({ width: Math.round(entry.contentRect.width), height: Math.round(entry.contentRect.height) }));
    observer.observe(box.current);
    return () => observer.disconnect();
  }, []);

  const homes = useMemo(() => servers.flatMap(s => (s.place.lat === null || s.place.lng === null ? []
    : [keepHome(`${s.id}|${s.place.code}`, () => ({ id: s.id, name: s.name, lat: s.place.lat!, lng: s.place.lng! }))])), [servers, keepHome]);

  const attackers = useMemo(() => groupAttackers(incidents).filter(a => a.worst.place.lat !== null).slice(0, MAX_ATTACKERS), [incidents]);
  const drawn = useMemo(() => attackers.map(attacker => {
    const { code, lat, lng } = attacker.worst.place;
    const home = homes.find(h => h.id === attacker.serverId);
    const item = keepDrawn(`${attacker.key}|${code}|${home?.lat},${home?.lng}`, () => ({
      key: attacker.key, attacker, from: spot(attacker.ip, code, lat!, lng!), to: home ? [home.lat, home.lng] : null, object: null,
    }));
    item.attacker = attacker;
    return item;
  }), [attackers, homes, keepDrawn]);

  // Colours and thickness change on the lines that exist. New ones start with this look in makeFlight.
  useEffect(() => {
    for (const item of drawn) {
      const { worst, incidents: all, ip, lastSeen } = item.attacker;
      const isBlocked = blocked?.has(ip) ?? false;
      const isSelected = selected ? all.some(i => i.id === selected.id) : false;
      const look: FlightLook = {
        color: isBlocked ? BLOCKED_COLOR : GROUPS[worst.group].color,
        width: (0.16 + 0.44 * (worst.severity / 100)) * (isSelected ? 1.7 : 1),
        moving: !isBlocked && (isSelected || movingSince === undefined || lastSeen >= movingSince),
        dimmed: !!selected && !isSelected,
      };
      looks.set(item, look);
      item.object?.setLook(look);
    }
  }, [drawn, blocked, selected, movingSince]);

  // Keep the same Map while the numbers stay the same, so 190 country shapes are not coloured again.
  const counts = useMemo(() => {
    const byCountry = new Map<string, Set<string>>();
    for (const a of attackers) if (a.worst.place.code) byCountry.set(a.worst.place.code, (byCountry.get(a.worst.place.code) ?? new Set()).add(a.ip));
    return JSON.stringify([...byCountry].map(([code, ips]) => [code, ips.size]).sort());
  }, [attackers]);
  const perCountry = useMemo(() => new Map(JSON.parse(counts) as [string, number][]), [counts]);
  const fill = useCallback((feature: unknown) => {
    const code = iso(feature), count = perCountry.get(code) ?? 0;
    if (code === country) return paint('#ff8a3d', 0.55);
    return count ? paint('#ff8a3d', 0.12 + 0.28 * (count / Math.max(...perCountry.values()))) : paint('#7896be', 0.05);
  }, [perCountry, country]);
  const stroke = useCallback((feature: unknown) => (iso(feature) === country ? 'rgba(255,190,140,0.9)' : 'rgba(180,200,230,0.2)'), [country]);
  const countryTip = useCallback((feature: object) => {
    const count = perCountry.get(iso(feature));
    const name = (feature as { properties: { name: string } }).properties.name;
    return count ? tip(`<b>${escape(name)}</b><br>${count === 1 ? '1 attacking address' : `${count} attacking addresses`}`) : '';
  }, [perCountry]);

  const clickCountry = useCallback((feature: object) => { if (perCountry.has(iso(feature))) onCountry?.(iso(feature)); }, [perCountry, onCountry]);
  const clickFlight = useCallback((d: object) => onSelect?.((d as Drawn).attacker.worst), [onSelect]);

  // Stand still while someone points at a line or reads about an attack, so it can be clicked.
  const turning = !selected && !country;
  const setTurning = useCallback((on: boolean) => {
    if (!globe.current) return;
    globe.current.controls().autoRotate = on && !window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  }, []);
  const hoverFlight = useCallback((d: object | null) => setTurning(!d && turning), [setTurning, turning]);
  useEffect(() => {
    if (!ready || !globe.current) return;
    const controls = globe.current.controls();
    controls.autoRotateSpeed = 0.3;
    controls.enableZoom = controls.enableRotate = !still;
    setTurning(turning);
  }, [ready, turning, still, setTurning]);

  // Start on the first server, so the lines are in view.
  const home = (focus ? homes.find(h => h.id === focus) : undefined) ?? homes[0];
  useEffect(() => {
    if (ready && home) globe.current?.pointOfView({ lat: Math.min(home.lat, 40) * 0.8, lng: home.lng, altitude: 2.1 }, 1200);
  }, [ready, home]);

  // Look at the middle of the way, so both the attacker and the server are visible where possible.
  const target = selected ? drawn.find(d => d.attacker.incidents.some(i => i.id === selected.id)) : undefined;
  useEffect(() => {
    if (!ready || !target) return;
    globe.current?.pointOfView({ ...middle(target.from, target.to), altitude: 1.9 }, 1000);
  }, [ready, target]);

  return (
    <div ref={box} className="h-full w-full overflow-hidden">
      {size.width > 0 && (
        <Globe
          ref={globe} width={size.width} height={size.height} onGlobeReady={() => setReady(true)}
          globeImageUrl="/textures/earth-night.jpg" backgroundImageUrl="/textures/night-sky.png"
          backgroundColor="rgba(0,0,0,0)" atmosphereColor="#5b86b8" atmosphereAltitude={0.14} animateIn={false}
          polygonsData={countries} polygonCapMaterial={fill} polygonSideMaterial={noSide} polygonStrokeColor={stroke}
          polygonAltitude={0.004} polygonsTransitionDuration={0} polygonLabel={countryTip} onPolygonClick={clickCountry}
          customLayerData={drawn} customThreeObject={makeFlight} customThreeObjectUpdate={keepFlight}
          customLayerLabel={flightTip} onCustomLayerClick={clickFlight} onCustomLayerHover={hoverFlight}
          ringsData={homes} ringColor={ringColor} ringMaxRadius={3} ringPropagationSpeed={1.2} ringRepeatPeriod={1600}
        />
      )}
    </div>
  );
}

function middle(a: [number, number], b: [number, number] | null): { lat: number; lng: number } {
  if (!b) return { lat: a[0], lng: a[1] };
  const rad = Math.PI / 180;
  const v = [a, b].map(([lat, lng]) => [Math.cos(lat * rad) * Math.cos(lng * rad), Math.cos(lat * rad) * Math.sin(lng * rad), Math.sin(lat * rad)]);
  const [x, y, z] = [0, 1, 2].map(i => v[0][i] + v[1][i]);
  return { lat: Math.atan2(z, Math.hypot(x, y)) / rad, lng: Math.atan2(y, x) / rad };
}
