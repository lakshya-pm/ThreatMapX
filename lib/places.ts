import shapes from '@/components/countries.geojson.json';

type Ring = [number, number][];
interface Shape { properties: { iso: string; name: string }; geometry: { type: string; coordinates: Ring[] | Ring[][] } }

export const countries = (shapes as unknown as { features: Shape[] }).features;

const width = (ring: Ring) => Math.max(...ring.map(p => p[0])) - Math.min(...ring.map(p => p[0]));
const height = (ring: Ring) => Math.max(...ring.map(p => p[1])) - Math.min(...ring.map(p => p[1]));
const mainland = new Map<string, Ring | null>();

/** The outline of the largest part of a country. */
function outline(iso: string): Ring | null {
  if (!mainland.has(iso)) {
    const g = countries.find(c => c.properties.iso === iso)?.geometry;
    const rings = !g ? [] : g.type === 'Polygon' ? [(g.coordinates as Ring[])[0]] : (g.coordinates as Ring[][]).map(part => part[0]);
    mainland.set(iso, rings.sort((a, b) => width(b) * height(b) - width(a) * height(a))[0] ?? null);
  }
  return mainland.get(iso) ?? null;
}

function inside([x, y]: [number, number], ring: Ring): boolean {
  let result = false;
  for (let i = 0, j = ring.length - 1; i < ring.length; j = i++) {
    const [xi, yi] = ring[i], [xj, yj] = ring[j];
    if (yi > y !== yj > y && x < ((xj - xi) * (y - yi)) / (yj - yi) + xi) result = !result;
  }
  return result;
}

/** A number from 0 to 1 that is always the same for the same text. */
export function hash(text: string): number {
  let h = 2166136261;
  for (const c of text) h = Math.imul(h ^ c.charCodeAt(0), 16777619) >>> 0;
  h = Math.imul(h ^ (h >>> 15), 2246822507) >>> 0;
  return ((h ^ (h >>> 13)) >>> 0) / 4294967296;
}

/**
 * Where to draw an address. Only the country is known, so addresses are spread around its middle to stay
 * apart: always on land, inside the country, and always at the same spot for the same address.
 */
export function spot(ip: string, iso: string | null, lat: number, lng: number): [number, number] {
  const ring = iso ? outline(iso) : null;
  if (!ring) return [lat, lng];
  const [reachX, reachY] = [Math.min(9, width(ring) * 0.3), Math.min(6, height(ring) * 0.3)];
  for (let n = 0; n < 12; n++) {
    const point: [number, number] = [lng + (hash(`${ip}x${n}`) - 0.5) * 2 * reachX, lat + (hash(`${ip}y${n}`) - 0.5) * 2 * reachY];
    if (inside(point, ring)) return [point[1], point[0]];
  }
  return [lat, lng];
}
