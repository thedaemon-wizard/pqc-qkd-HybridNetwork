/**
 * A span of an aerial line that swings from side to side, and what that would do to the light in it: a model of this project's reading of the measured sway
 * (/bb84, checklist row 4.4d.19). The line hangs in the curve of its own weight and turns about the line between its two holders, as a whole. How far it hangs
 * through belongs to the pace, g / (32 f^2), and is to scale with the poles; how long the span is and how far it swings are not known, and are drawn so that they can be seen.
 */
import * as THREE from "three";
import { arrow, floorOf, litScene, mat, mesh } from "./isometric";

/** Metres in a unit of the scene, the height of the holders, half the span (not to scale), and the largest swing that is drawn (degrees). */
export const METRES = 5, HIGH = 5.2, HALF = 5.2, LARGEST = 32;
const FLOOR = floorOf([0, 0], 100, 20);
export const { frameCamera } = FLOOR;
export const SHAPE = 0.68;
/** Seen from above its middle. */
const DOWN = 2.9;
/** How far beyond the holders the light is shown that is sent and that arrives. */
export const REACH = 1.7;

export interface SpanColours { pole: string; fibre: string; light: string; floor: string; past: string }
export interface SpanScene { scene: THREE.Scene; swing: THREE.Group; ghosts: THREE.Group[]; arriving: THREE.Object3D; sent: THREE.Object3D; pulse: THREE.Mesh; curve: THREE.Curve<THREE.Vector3> }

/** The line from one holder to the other, `sag` metres below them at its middle. */
export function spanCurve(sag: number): THREE.Curve<THREE.Vector3> {
  return new THREE.CatmullRomCurve3(Array.from({ length: 41 }, (_, i) => { const x = i / 20 - 1; return new THREE.Vector3(x * HALF, -(sag / METRES) * (1 - x * x), 0); }));
}
/** The direction in which the light swings: a bar with two heads, standing across the line. */
function polarisation(colour: string, x: number): THREE.Group {
  const o = new THREE.Group(), up = new THREE.Vector3(0, 1, 0);
  o.add(mesh(new THREE.CylinderGeometry(0.05, 0.05, 1.3, 12), mat(colour, { emissive: colour, emissiveIntensity: 0.5 })), arrow(new THREE.Vector3(0, 0.95, 0), up, 0.42, colour), arrow(new THREE.Vector3(0, -0.95, 0), up.clone().negate(), 0.42, colour));
  o.position.set(x, HIGH - DOWN, 0);
  return o;
}

export function buildSpanScene(sag: number, c: SpanColours): SpanScene {
  const scene = litScene(), curve = spanCurve(sag), grid = new THREE.GridHelper(13, 13, c.floor, c.floor);
  grid.position.y = -DOWN; scene.add(grid);
  const hung = (colour: string, thick: number, extra = {}) => { const g = new THREE.Group(); g.position.y = HIGH - DOWN; g.add(mesh(new THREE.TubeGeometry(curve, 60, thick, 10), mat(colour, extra))); scene.add(g); return g; };
  for (const x of [-HALF, HALF]) {
    scene.add(mesh(new THREE.CylinderGeometry(0.11, 0.15, HIGH + 0.4, 16), mat(c.pole), x, HIGH / 2 + 0.2 - DOWN, 0.35), mesh(new THREE.BoxGeometry(0.12, 0.12, 1.1), mat(c.pole), x, HIGH + 0.06 - DOWN, 0));
    // The line goes on to the next pole on either side.
    scene.add(mesh(new THREE.TubeGeometry(new THREE.LineCurve3(new THREE.Vector3(x, HIGH - DOWN, 0), new THREE.Vector3(x + Math.sign(x) * REACH, HIGH - DOWN - Math.min(1.1, sag / METRES / 2), 0)), 1, 0.05, 10), mat(c.fibre)));
  }
  const ghosts = [0, 1, 2, 3].map((i) => hung(c.past, 0.02, { transparent: true, opacity: 0.55 - 0.12 * i }));
  const swing = hung(c.fibre, 0.06), pulse = mesh(new THREE.SphereGeometry(0.14, 16, 12), mat("#ffffff", { emissive: c.light, emissiveIntensity: 0.9 }));
  swing.add(pulse);
  const sent = polarisation(c.light, -HALF - REACH), arriving = polarisation(c.light, HALF + REACH);
  scene.add(sent, arriving);
  return { scene, swing, ghosts, arriving, sent, pulse, curve };
}

/**
 * Puts the span where it is at `s` seconds: `state` from -1 to 1 is the swing, and the light that arrives is turned by half of `turned` degrees of the sphere at its largest. The
 * faint lines are where the span was in the last quarter of a swing. The dot runs along the line twice in a swing, far slower than light.
 */
export function placeSpan(span: SpanScene, state: (s: number) => number, hz: number, s: number, turned: number): void {
  const angle = (at: number) => (state(Math.max(0, at)) * LARGEST * Math.PI) / 180;
  span.swing.rotation.x = angle(s);
  span.ghosts.forEach((g, i) => { g.rotation.x = angle(s - (i + 1) / (16 * hz)); });
  span.arriving.rotation.x = (state(s) * turned * Math.PI) / 360;
  span.pulse.position.copy(span.curve.getPointAt((((s * hz * 2) % 1) + 1) % 1));
}
