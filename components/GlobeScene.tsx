'use client';

import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import Globe, { type GlobeMethods } from 'react-globe.gl';
import countries from './countries.geojson.json';
import { GROUPS, spread } from '@/lib/format';
import type { Incident, Server } from '@/lib/types';

interface Mark {
  incident: Incident;
  lat: number;
  lng: number;
  toLat: number | null;
  toLng: number | null;
}

interface Props {
  incidents: Incident[];
  servers: Server[];
  selected?: Incident | null;
  onSelect?: (incident: Incident) => void;
  onCountry?: (code: string) => void;
  /** Wallpaper mode: only the turning globe, no controls. */
  still?: boolean;
}

const MAX_ARCS = 40;
const polygons = (countries as unknown as { features: object[] }).features;
const iso = (feature: unknown) => (feature as { properties: { iso: string } }).properties.iso;
const escape = (text: string) => text.replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
const tip = (html: string) =>
  `<div style="font:13px/1.4 sans-serif;background:#0b0f16;color:#e6eaf1;padding:8px 10px;border-radius:6px;border:1px solid #222b3a">${html}</div>`;

export default function GlobeScene({ incidents, servers, selected, onSelect, onCountry, still }: Props) {
  const globe = useRef<GlobeMethods | undefined>(undefined);
  const box = useRef<HTMLDivElement>(null);
  const [size, setSize] = useState({ width: 0, height: 0 });
  const [ready, setReady] = useState(false);

  useEffect(() => {
    if (!box.current) return;
    const observer = new ResizeObserver(([entry]) =>
      setSize({ width: Math.round(entry.contentRect.width), height: Math.round(entry.contentRect.height) }));
    observer.observe(box.current);
    return () => observer.disconnect();
  }, []);

  const homes = useMemo(() => servers.filter(s => s.place.lat !== null), [servers]);

  const marks = useMemo<Mark[]>(() => {
    const byServer = new Map(homes.map(s => [s.id, s.place]));
    const seen = new Set<string>();
    const out: Mark[] = [];
    for (const incident of incidents) {
      const key = `${incident.server_id}|${incident.ip}`;
      if (incident.place.lat === null || incident.place.lng === null || seen.has(key)) continue;
      seen.add(key); // one arc for each attacker, for their most recent incident
      const [lat, lng] = spread(incident.ip, incident.place.lat, incident.place.lng);
      const home = byServer.get(incident.server_id);
      out.push({ incident, lat, lng, toLat: home?.lat ?? null, toLng: home?.lng ?? null });
      if (out.length >= 200) break;
    }
    return out;
  }, [incidents, homes]);
  const arcs = useMemo(() => marks.filter(m => m.toLat !== null).slice(0, MAX_ARCS), [marks]);

  const perCountry = useMemo(() => {
    const counts = new Map<string, number>();
    for (const m of marks) if (m.incident.place.code) counts.set(m.incident.place.code, (counts.get(m.incident.place.code) ?? 0) + 1);
    return counts;
  }, [marks]);
  const most = Math.max(1, ...perCountry.values());

  useEffect(() => {
    if (!ready || !globe.current) return;
    const controls = globe.current.controls();
    const calm = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    controls.autoRotate = !selected && !calm;
    controls.autoRotateSpeed = 0.35;
    controls.enableZoom = controls.enableRotate = !still;
  }, [ready, selected, still]);

  // Start on the first server, so the arcs are in view.
  const home = homes[0]?.place;
  useEffect(() => {
    if (ready && home?.lat != null && home.lng != null) globe.current?.pointOfView({ lat: home.lat * 0.6, lng: home.lng, altitude: 2.1 }, 800);
  }, [ready, home?.lat, home?.lng]);

  useEffect(() => {
    if (ready && selected && selected.place.lat !== null && selected.place.lng !== null)
      globe.current?.pointOfView({ lat: selected.place.lat, lng: selected.place.lng, altitude: 1.7 }, 900);
  }, [ready, selected]);

  const fill = useCallback((feature: unknown) => {
    const count = perCountry.get(iso(feature)) ?? 0;
    return count ? `rgba(255,138,61,${0.14 + 0.36 * (count / most)})` : 'rgba(120,150,190,0.05)';
  }, [perCountry, most]);

  const color = (m: object) => GROUPS[(m as Mark).incident.group].color;
  const label = (m: object) => {
    const i = (m as Mark).incident;
    return tip(`<b>${escape(i.ip)}</b> ${escape(i.place.country ?? '')}<br>${escape(i.label)}, severity ${i.severity}`);
  };
  const strong = (m: object) => (m as Mark).incident.id === selected?.id;

  return (
    <div ref={box} className="h-full w-full overflow-hidden">
      {size.width > 0 && (
        <Globe
          ref={globe} width={size.width} height={size.height} onGlobeReady={() => setReady(true)}
          globeImageUrl="/textures/earth-night.jpg" backgroundImageUrl="/textures/night-sky.png"
          backgroundColor="rgba(0,0,0,0)" atmosphereColor="#5b86b8" atmosphereAltitude={0.14} animateIn={false}
          polygonsData={polygons} polygonCapColor={fill} polygonSideColor={() => 'rgba(0,0,0,0)'}
          polygonStrokeColor={() => 'rgba(180,200,230,0.18)'} polygonAltitude={0.004}
          polygonLabel={f => {
            const count = perCountry.get(iso(f));
            const name = (f as { properties: { name: string } }).properties.name;
            return count ? tip(`<b>${escape(name)}</b><br>${count === 1 ? '1 attacking address' : `${count} attacking addresses`}`) : '';
          }}
          onPolygonClick={f => { if (perCountry.has(iso(f))) onCountry?.(iso(f)); }}
          arcsData={arcs} arcStartLat="lat" arcStartLng="lng" arcEndLat="toLat" arcEndLng="toLng"
          arcColor={(m: object) => [color(m), `${color(m)}33`]} arcStroke={(m: object) => (strong(m) ? 0.9 : 0.35)}
          arcAltitudeAutoScale={0.4} arcDashLength={0.5} arcDashGap={0.25} arcDashInitialGap={(m: object) => ((m as Mark).incident.id % 10) / 10}
          arcDashAnimateTime={2600} arcLabel={label} onArcClick={m => onSelect?.((m as Mark).incident)}
          pointsData={marks} pointLat="lat" pointLng="lng" pointColor={color} pointAltitude={0.008} pointLabel={label}
          pointRadius={(m: object) => (strong(m) ? 0.75 : 0.25 + (m as Mark).incident.severity / 300)}
          onPointClick={m => onSelect?.((m as Mark).incident)}
          ringsData={homes} ringLat={(s: object) => (s as Server).place.lat!} ringLng={(s: object) => (s as Server).place.lng!}
          ringColor={() => (t: number) => `rgba(230,234,241,${0.7 * (1 - t)})`} ringMaxRadius={3} ringPropagationSpeed={1.2} ringRepeatPeriod={1600}
        />
      )}
    </div>
  );
}
