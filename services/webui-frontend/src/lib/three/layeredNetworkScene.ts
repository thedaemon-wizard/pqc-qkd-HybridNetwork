/**
 * A QKD network in three dimensions, one layer above the other: the QKD modules and the light between neighbouring
 * nodes below; the key managers, the key store of each link and the key relayed from node to node in the middle; the two
 * ends that use the key on top. The Tokyo QKD Network's paper draws its three layers so (Sasaki et al., arXiv:1103.3566,
 * Fig. 2: quantum, key management and communication layer), and ITU-T Y.3800 has the same three among its layers, with
 * the service layer in the users' network. The nodes stand where this page's map has them, on every layer. Simple
 * shapes, and built without a renderer so that they can be checked without WebGL.
 */
import * as THREE from "three";
import type { TopologyPreset } from "../sim/protocolLab/publishedNetworks";

export const LAYERS = ["Quantum layer", "Key management layer", "Service layer"] as const;
/** From where the network is seen, in degrees round it and above the horizon, and how far the reader can turn it either way. */
const ROUND = 20, ABOVE = 18, WIDE = 14, RIM = 1.2;
export const TURN = 60;
const rad = (d: number) => (d * Math.PI) / 180;

export interface LayeredLayout { place: (id: string, layer: number) => THREE.Vector3; onMap: (x: number, y: number, layer: number) => THREE.Vector3; floor: readonly [number, number]; gap: number; view: readonly [number, number] }
/** Where the map's nodes stand in the scene, how far apart the layers are, and how much a view has to hold however it is turned. */
export function layeredLayout(preset: TopologyPreset): LayeredLayout {
  const xs = preset.nodes.map((n) => n.x), ys = preset.nodes.map((n) => n.y), mid = (v: number[]) => (Math.min(...v) + Math.max(...v)) / 2, span = (v: number[]) => Math.max(...v) - Math.min(...v);
  const unit = WIDE / span(xs), floor = [WIDE + 2 * RIM, Math.max(4, span(ys) * unit) + 2 * RIM] as const;
  // As tall as a floor looks, so that no floor hides another in the first view.
  const looks = (turn: number) => (floor[0] * Math.abs(Math.sin(rad(turn))) + floor[1] * Math.abs(Math.cos(rad(turn)))) * Math.sin(rad(ABOVE));
  const gap = (looks(ROUND) + 0.2) / Math.cos(rad(ABOVE)), tallest = Math.max(...[-TURN, 0, TURN].map((t) => looks(ROUND + t)));
  const onMap = (x: number, y: number, layer: number) => new THREE.Vector3((x - mid(xs)) * unit, (layer - 1) * gap, (y - mid(ys)) * unit);
  return { onMap, place: (id, layer) => { const n = preset.nodes.find((q) => q.id === id)!; return onMap(n.x, n.y, layer); }, floor, gap,
    view: [Math.hypot(...floor) + 0.8, 2 * gap * Math.cos(rad(ABOVE)) + tallest + 1.6] };
}

/** The camera that holds the whole network, turned by `degrees` from the first view. */
export function turnCamera(camera: THREE.OrthographicCamera, degrees: number): void {
  const a = rad(ROUND + degrees), e = rad(ABOVE);
  camera.position.set(Math.sin(a) * Math.cos(e), Math.sin(e), Math.cos(a) * Math.cos(e)).multiplyScalar(60);
  camera.lookAt(0, 0, 0);
  camera.updateMatrixWorld();
}
export function frameCamera(camera: THREE.OrthographicCamera, { view }: LayeredLayout, width: number, height: number): void {
  const half = Math.max(view[0] / 2, (view[1] / 2) * (width / height)), high = (half * height) / width;
  Object.assign(camera, { left: -half, right: half, top: high, bottom: -high, near: 0.1, far: 160 });
  camera.updateProjectionMatrix();
}

/** What the page's run says of the network at one moment. */
export interface LayeredState {
  down: ReadonlySet<string>; downNodes: ReadonlySet<string>;
  /** The links that make key in this run while they are up: only there does light move. */ making: ReadonlySet<string>;
  /** The links of the route in use. */ route: readonly string[];
  /** How full each link's key store is, 0 to 1, where the run counts it. */ fills: ReadonlyMap<string, number | null>;
  ends: readonly [string, string];
  /** The relayed key: where it is on the map, the node that has it in the clear, whether it is there, and how much of its stay at a node is over. */
  key: { x: number; y: number; atNode: string | null; arrived: boolean; stay: number } | null;
}
export interface LayeredColours { floor: string; module: string; light: string; manager: string; line: string; route: string; store: string; key: string; clear: string; down: string }
export interface LayeredScene {
  scene: THREE.Scene;
  layout: LayeredLayout;
  /** Every part by its name: `quantum:NODE`, `manager:NODE`, `user:NODE`, `light:LINK`, `keys:LINK`, `store:LINK`, `key`, `key at the other end`. */
  parts: Map<string, THREE.Object3D>;
  /** Puts the scene in the run's state, after `moved` seconds of motion. */
  show: (state: LayeredState, moved: number) => void;
}

/** Photons on each link, and how many units of the scene they go in a second. Which way they go means nothing: the map does not say which end sends. */
const PHOTONS = 3, SPEED = 2.4, GAUGE = 1.1;
export function buildLayeredNetwork(preset: TopologyPreset, c: LayeredColours): LayeredScene {
  const scene = new THREE.Scene(), sun = new THREE.DirectionalLight(0xffffff, 1.6), layout = layeredLayout(preset), { place, floor } = layout, parts = new Map<string, THREE.Object3D>();
  sun.position.set(4, 12, 9);
  scene.add(new THREE.HemisphereLight(0xffffff, 0x475569, 1.5), sun);
  const mat = (color: string, extra: Partial<THREE.MeshStandardMaterialParameters> = {}) => new THREE.MeshStandardMaterial({ color, roughness: 0.65, metalness: 0.05, emissive: color, emissiveIntensity: 0.15, ...extra });
  const mesh = (g: THREE.BufferGeometry, m: THREE.Material, at?: THREE.Vector3, name?: string) => { const o = new THREE.Mesh(g, m); if (at) o.position.copy(at); if (name) { o.name = name; parts.set(name, o); } scene.add(o); return o; };
  const tint = (o: THREE.Object3D | undefined, colour: string, glow = 0.15) => { const m = (o as THREE.Mesh).material as THREE.MeshStandardMaterial; m.color.set(colour); m.emissive.set(colour); m.emissiveIntensity = glow; };
  /** A round line from one point to another. */
  const line = (from: THREE.Vector3, to: THREE.Vector3, radius: number, m: THREE.Material, name?: string) => {
    const along = to.clone().sub(from), o = mesh(new THREE.CylinderGeometry(radius, radius, along.length(), 10), m, from.clone().lerp(to, 0.5), name);
    o.quaternion.setFromUnitVectors(new THREE.Vector3(0, 1, 0), along.normalize());
    return o;
  };
  LAYERS.forEach((layer, i) => mesh(new THREE.BoxGeometry(floor[0], 0.06, floor[1]), mat(c.floor, { transparent: true, opacity: 0.5, emissiveIntensity: 0.05, depthWrite: false }), new THREE.Vector3(0, (i - 1) * layout.gap - 0.05, 0), `floor:${layer}`));
  const lift = (p: THREE.Vector3, up: number) => p.clone().add(new THREE.Vector3(0, up, 0));
  // A node that no QKD link reaches has nothing in the quantum layer.
  const lit = new Set(preset.links.filter((l) => l.kind === "qkd").flatMap((l) => [l.a, l.b]));
  for (const n of preset.nodes) {
    if (lit.has(n.id)) mesh(new THREE.CylinderGeometry(0.62, 0.62, 0.08, 32), mat(c.module), lift(place(n.id, 0), 0.04), `quantum:${n.id}`);
    // A four-sided cone with a flat side to the front, the key manager.
    mesh(new THREE.ConeGeometry(0.5, 0.62, 4, 1, false, Math.PI / 4), mat(c.manager), lift(place(n.id, 1), 0.31), `manager:${n.id}`);
    if (lit.has(n.id)) line(lift(place(n.id, 0), 0.1), place(n.id, 1), 0.035, mat(c.line, { transparent: true, opacity: 0.6 }), `supply:${n.id}`);
  }
  const links = preset.links.map((l) => {
    const [a, b] = [place(l.a, 0), place(l.b, 0)], along = b.clone().sub(a).normalize(), low = 0.24, light = l.kind === "qkd";
    // Each end of a QKD link is a module of its own at the node. A hop that only stands for a store of keys has no light.
    const ends = [a.clone().addScaledVector(along, 0.42), b.clone().addScaledVector(along, -0.42)].map((p) => lift(p, low));
    if (light) {
      for (const p of ends) mesh(new THREE.BoxGeometry(0.34, 0.26, 0.34), mat(c.manager), p).quaternion.setFromUnitVectors(new THREE.Vector3(1, 0, 0), along);
      line(ends[0], ends[1], 0.05, mat(c.light), `light:${l.id}`);
    }
    const photons = Array.from({ length: light ? PHOTONS : 0 }, () => mesh(new THREE.SphereGeometry(0.12, 14, 10), mat("#ffffff", { emissive: c.light, emissiveIntensity: 0.9 })));
    const [ka, kb] = [place(l.a, 1), place(l.b, 1)].map((p) => lift(p, 0.12));
    line(ka, kb, 0.05, mat(c.line), `keys:${l.id}`);
    const foot = ka.clone().lerp(kb, 0.5);
    const shell = mesh(new THREE.CylinderGeometry(0.2, 0.2, GAUGE, 20, 1, true), mat(c.store, { transparent: true, opacity: 0.25, side: THREE.DoubleSide, depthWrite: false }), lift(foot, GAUGE / 2), `shell:${l.id}`);
    const store = mesh(new THREE.CylinderGeometry(0.17, 0.17, 1, 20), mat(c.store), foot, `store:${l.id}`);
    return { id: l.id, light, from: ends[0], to: ends[1], photons, foot, shell, store };
  });
  const user = (name: string) => mesh(new THREE.BoxGeometry(0.95, 0.5, 0.6), mat(c.manager), undefined, name), users = [user("user:a"), user("user:b")];
  const wire = mesh(new THREE.CylinderGeometry(0.06, 0.06, 1, 10), mat(c.route), undefined, "service"), rises = [0, 1].map((i) => mesh(new THREE.CylinderGeometry(0.035, 0.035, 1, 8), mat(c.route, { transparent: true, opacity: 0.7 }), undefined, `delivery:${i ? "b" : "a"}`));
  const key = mesh(new THREE.SphereGeometry(0.27, 24, 16), mat(c.key, { emissiveIntensity: 0.7 }), undefined, "key"), twin = mesh(new THREE.SphereGeometry(0.27, 24, 16), mat(c.key, { emissiveIntensity: 0.7 }), undefined, "key at the other end");
  /** Stretches a line of length 1 between two points. */
  const span = (o: THREE.Object3D, from: THREE.Vector3, to: THREE.Vector3) => { const along = to.clone().sub(from); o.position.copy(from).addScaledVector(along, 0.5); o.scale.set(1, along.length(), 1); o.quaternion.setFromUnitVectors(new THREE.Vector3(0, 1, 0), along.normalize()); };
  return {
    scene, layout, parts,
    show: (state, moved) => {
      for (const n of preset.nodes) for (const [what, colour] of [["quantum", c.module], ["manager", c.manager]] as const) if (parts.has(`${what}:${n.id}`)) tint(parts.get(`${what}:${n.id}`), state.downNodes.has(n.id) ? c.down : colour, state.downNodes.has(n.id) ? 0.5 : 0.15);
      for (const l of links) {
        const down = state.down.has(l.id), fill = state.fills.get(l.id) ?? null, on = state.route.includes(l.id), length = l.from.distanceTo(l.to);
        if (l.light) tint(parts.get(`light:${l.id}`), down ? c.down : c.light, !down && state.making.has(l.id) ? 0.35 : 0.05);
        l.photons.forEach((p, i) => { p.visible = !down && state.making.has(l.id); p.position.copy(l.from).lerp(l.to, ((moved * SPEED) / length + i / PHOTONS) % 1); });
        tint(parts.get(`keys:${l.id}`), down ? c.down : on ? c.route : c.line, on ? 0.6 : 0.1);
        l.shell.visible = fill !== null;
        l.store.visible = fill !== null && fill > 0;
        l.store.scale.y = Math.max(1e-3, (fill ?? 0) * GAUGE);
        l.store.position.copy(lift(l.foot, l.store.scale.y / 2));
      }
      const [from, to] = state.ends, tops = [from, to].map((id) => lift(place(id, 2), 0.25)), feet = [from, to].map((id) => lift(place(id, 1), 0.6)), working = state.route.length > 0;
      users.forEach((u, i) => u.position.copy(tops[i]));
      span(wire, tops[0], tops[1]); tint(wire, working ? c.route : c.down, working ? 0.4 : 0.1);
      rises.forEach((r, i) => { span(r, feet[i], tops[i]); tint(r, working ? c.route : c.down, 0.3); });
      const k = state.key, up = k?.arrived ? k.stay : 0;
      key.visible = !!k; twin.visible = !!k?.arrived;
      if (!k) return;
      // At the far end both ends have the key, and hand it up to the two that use it.
      key.position.copy(k.arrived ? feet[1].clone().lerp(tops[1], up) : lift(layout.onMap(k.x, k.y, 1), k.atNode ? 0.88 : 0.35));
      twin.position.copy(feet[0].clone().lerp(tops[0], up));
      tint(key, k.atNode ? c.clear : c.key, 0.7);
    },
  };
}
