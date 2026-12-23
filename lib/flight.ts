import * as THREE from 'three';
import { hash } from './places';

const RADIUS = 100; // of the globe, in three-globe's units
const SURFACE = 1.008; // just above the country shapes
const HIT_WIDTH = 1.3; // the line is drawn thinner than it can be clicked
const TRAIL = 0.3; // length of the moving light, as a share of the path
const GROW_MS = 1100;

export interface FlightLook {
  color: string;
  width: number;
  moving: boolean;
  dimmed: boolean;
}

const toVector = (lat: number, lng: number) => {
  const phi = THREE.MathUtils.degToRad(90 - lat), theta = THREE.MathUtils.degToRad(90 - lng);
  return new THREE.Vector3(Math.sin(phi) * Math.cos(theta), Math.cos(phi), Math.sin(phi) * Math.sin(theta));
};

/**
 * The shortest way over the surface, lifted off the ground in between. three-globe's own arcs are Bézier
 * curves with four points, which leave this route on long distances.
 */
export class GreatCircle extends THREE.Curve<THREE.Vector3> {
  readonly from: THREE.Vector3;
  readonly to: THREE.Vector3;
  readonly angle: number;
  readonly lift: number;

  constructor(from: [number, number], to: [number, number]) {
    super();
    this.from = toVector(...from);
    this.to = toVector(...to);
    this.angle = Math.max(1e-4, this.from.angleTo(this.to));
    this.lift = 0.015 + 0.16 * this.angle;
  }

  getPoint(t: number, target = new THREE.Vector3()): THREE.Vector3 {
    const s = Math.sin(this.angle);
    return target.copy(this.from).multiplyScalar(Math.sin((1 - t) * this.angle) / s)
      .addScaledVector(this.to, Math.sin(t * this.angle) / s)
      .normalize().multiplyScalar(RADIUS * (SURFACE + this.lift * Math.sin(Math.PI * t)));
  }
}

const vertexShader = `
  attribute float along; // 0 at the attacker, 1 at the server
  uniform float width;
  varying float place;
  void main() {
    place = along;
    vec3 shrunk = position - normal * (${HIT_WIDTH.toFixed(1)} - width);
    gl_Position = projectionMatrix * modelViewMatrix * vec4(shrunk, 1.0);
  }`;

const fragmentShader = `
  uniform vec3 color;
  uniform float head;    // where the light is, 0 to 1 + trail
  uniform float grown;   // how much of the path has been drawn since it appeared
  uniform float moving;
  uniform float strength;
  varying float place;
  void main() {
    if (place > grown) discard;
    float behind = (head - place) / ${TRAIL.toFixed(2)};
    float light = behind >= 0.0 && behind <= 1.0 ? pow(1.0 - behind, 1.6) * moving : 0.0;
    vec3 shade = mix(color, vec3(1.0), 0.65 * smoothstep(0.75, 1.0, light));
    gl_FragColor = vec4(shade, (0.34 + 0.66 * light) * strength);
    #include <colorspace_fragment>
  }`;

/** A dot at the attacker and, when the server's place is known, a line to it with a light moving along. */
export class Flight extends THREE.Group {
  private readonly line: THREE.Mesh<THREE.TubeGeometry, THREE.ShaderMaterial> | null = null;
  private readonly dot: THREE.Mesh<THREE.SphereGeometry, THREE.MeshBasicMaterial>;

  constructor(key: string, from: [number, number], to: [number, number] | null) {
    super();
    this.dot = new THREE.Mesh(new THREE.SphereGeometry(1, 12, 8), new THREE.MeshBasicMaterial({ transparent: true }));
    this.dot.position.copy(toVector(...from)).multiplyScalar(RADIUS * SURFACE);
    this.add(this.dot);
    if (!to) return;

    const route = new GreatCircle(from, to);
    const segments = Math.round(24 + route.angle * 28);
    const sides = 6;
    const geometry = new THREE.TubeGeometry(route, segments, HIT_WIDTH, sides);
    const along = new Float32Array((segments + 1) * (sides + 1));
    for (let i = 0; i < along.length; i++) along[i] = Math.floor(i / (sides + 1)) / segments;
    geometry.setAttribute('along', new THREE.BufferAttribute(along, 1));
    const material = new THREE.ShaderMaterial({
      vertexShader, fragmentShader, transparent: true, depthWrite: false,
      uniforms: {
        color: { value: new THREE.Color() }, width: { value: 0.3 }, head: { value: 0 },
        grown: { value: 0 }, moving: { value: 1 }, strength: { value: 1 },
      },
    });
    this.line = new THREE.Mesh(geometry, material);
    this.line.renderOrder = 2;
    // The position depends only on the clock and the address. New data can redraw or even rebuild
    // this line without making the light jump. Longer routes take longer, so all lights move at a similar speed.
    const duration = 1500 + 1500 * route.angle;
    const phase = hash(key);
    const born = performance.now();
    this.line.onBeforeRender = () => {
      const now = performance.now();
      material.uniforms.head.value = ((now / duration + phase) % 1) * (1 + TRAIL);
      material.uniforms.grown.value = Math.min(1, (now - born) / GROW_MS);
      material.uniformsNeedUpdate = true;
    };
    this.add(this.line);
  }

  setLook({ color, width, moving, dimmed }: FlightLook) {
    this.dot.material.color.set(color);
    this.dot.material.opacity = dimmed ? 0.35 : 1;
    this.dot.scale.setScalar(0.55 + width);
    if (!this.line) return;
    const u = this.line.material.uniforms;
    (u.color.value as THREE.Color).set(color);
    u.width.value = width;
    u.moving.value = moving ? 1 : 0;
    u.strength.value = dimmed ? 0.35 : 1;
  }
}
