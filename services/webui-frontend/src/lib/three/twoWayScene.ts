/**
 * Tab C's layout in three dimensions, in simple shapes: Bob's laser (right) sends along the fibre to Alice's beam
 * splitter (left); Alice keeps one output for her homodyne detector and returns the other along the same fibre to
 * Bob's T_B = 1/2 splitter and two detectors (Sun et al., Symmetry 18, 382, 2026, Fig. 1). Boxes, cylinders and a tube,
 * not a model of any device. The scene is built here without a renderer, so it can be checked without WebGL; the view
 * (src/components/TwoWay3dView.tsx) only draws it.
 */
import * as THREE from "three";

export const TWO_WAY_3D_PARTS = [
  "alice", "bob", "bobLaser", "aliceSplitter", "aliceHomodyne", "bobSplitter", "bobDetectorX", "bobDetectorP", "fibre", "spool",
  "forwardPulse", "returnPulse",
] as const;
export type TwoWay3dPart = (typeof TWO_WAY_3D_PARTS)[number];

/** Where the pulses run: the fibre from Bob's laser to Alice's splitter (forward) and back to Bob's splitter (return). */
export function fibreCurve(): THREE.CatmullRomCurve3 {
  return new THREE.CatmullRomCurve3([
    new THREE.Vector3(3.1, 0, 0), new THREE.Vector3(1.4, 0, 0.6), new THREE.Vector3(0, 0, 0.9),
    new THREE.Vector3(-1.4, 0, 0.6), new THREE.Vector3(-3.0, 0, 0),
  ]);
}

export function buildTwoWayScene(accent = "#5b8def", body = "#64748b", detector = "#cbd5e1"): {
  scene: THREE.Scene; parts: Record<TwoWay3dPart, THREE.Object3D>; curve: THREE.CatmullRomCurve3;
} {
  const scene = new THREE.Scene();
  scene.add(new THREE.HemisphereLight(0xffffff, 0x334155, 1.4));
  const sun = new THREE.DirectionalLight(0xffffff, 1.6);
  sun.position.set(3, 6, 5);
  scene.add(sun);
  const mat = (c: string, extra: Partial<THREE.MeshStandardMaterialParameters> = {}) =>
    new THREE.MeshStandardMaterial({ color: c, roughness: 0.6, metalness: 0.1, ...extra });
  const named = <T extends THREE.Object3D>(o: T, name: TwoWay3dPart): T => { o.name = name; scene.add(o); return o; };
  const curve = fibreCurve();
  const parts = {
    alice: named(new THREE.Mesh(new THREE.BoxGeometry(1.4, 0.8, 1.2), mat(body)), "alice"),
    bob: named(new THREE.Mesh(new THREE.BoxGeometry(1.4, 0.8, 1.2), mat(body)), "bob"),
    bobLaser: named(new THREE.Mesh(new THREE.CylinderGeometry(0.12, 0.12, 0.5, 16), mat("#f59e0b")), "bobLaser"),
    aliceSplitter: named(new THREE.Mesh(new THREE.BoxGeometry(0.45, 0.45, 0.45), mat(accent, { transparent: true, opacity: 0.55 })), "aliceSplitter"),
    aliceHomodyne: named(new THREE.Mesh(new THREE.CylinderGeometry(0.16, 0.16, 0.22, 16), mat(detector)), "aliceHomodyne"),
    bobSplitter: named(new THREE.Mesh(new THREE.BoxGeometry(0.35, 0.35, 0.35), mat(accent, { transparent: true, opacity: 0.55 })), "bobSplitter"),
    bobDetectorX: named(new THREE.Mesh(new THREE.CylinderGeometry(0.14, 0.14, 0.2, 16), mat(detector)), "bobDetectorX"),
    bobDetectorP: named(new THREE.Mesh(new THREE.CylinderGeometry(0.14, 0.14, 0.2, 16), mat(detector)), "bobDetectorP"),
    fibre: named(new THREE.Mesh(new THREE.TubeGeometry(curve, 64, 0.04, 8, false), mat(accent, { emissive: accent, emissiveIntensity: 0.2 })), "fibre"),
    spool: named(new THREE.Mesh(new THREE.TorusGeometry(0.55, 0.12, 12, 40), mat(accent, { transparent: true, opacity: 0.35 })), "spool"),
    forwardPulse: named(new THREE.Mesh(new THREE.SphereGeometry(0.11, 16, 12), mat("#f59e0b", { emissive: "#f59e0b", emissiveIntensity: 0.6 })), "forwardPulse"),
    returnPulse: named(new THREE.Mesh(new THREE.SphereGeometry(0.11, 16, 12), mat(accent, { emissive: accent, emissiveIntensity: 0.6 })), "returnPulse"),
  } satisfies Record<TwoWay3dPart, THREE.Object3D>;
  parts.alice.position.set(-4, 0, 0);
  parts.bob.position.set(4, 0, 0);
  parts.bobLaser.rotation.z = Math.PI / 2; parts.bobLaser.position.set(3.25, 0.25, 0);
  parts.aliceSplitter.rotation.y = Math.PI / 4; parts.aliceSplitter.position.set(-3.0, 0, 0);
  parts.aliceHomodyne.position.set(-3.0, 0, -0.75); parts.aliceHomodyne.rotation.x = Math.PI / 2;
  parts.bobSplitter.rotation.y = Math.PI / 4; parts.bobSplitter.position.set(3.1, -0.25, 0);
  parts.bobDetectorX.position.set(3.1, -0.25, -0.6); parts.bobDetectorX.rotation.x = Math.PI / 2;
  parts.bobDetectorP.position.set(3.65, -0.25, 0); parts.bobDetectorP.rotation.z = Math.PI / 2;
  parts.spool.position.set(0, 0, 0.9); parts.spool.rotation.x = Math.PI / 2;
  movePulses(parts, curve, 0);
  return { scene, parts, curve };
}

/** The two pulses at phase u (0 to 1): forward from Bob to Alice, return from Alice to Bob, each along the fibre. */
export function movePulses(parts: Record<TwoWay3dPart, THREE.Object3D>, curve: THREE.CatmullRomCurve3, u: number): void {
  const f = ((u % 1) + 1) % 1;
  parts.forwardPulse.position.copy(curve.getPointAt(f));
  parts.returnPulse.position.copy(curve.getPointAt(1 - f));
}

/**
 * Where the two pulses are at a stage of tab C's stage run (lib/sim/cvqkdTwoWayStages.ts), `progress` (0 to 1) of the
 * way through the stage's motion: along the fibre from Bob's end (0) to Alice's (1) for the forward pulse, and from
 * Alice's end (0) to Bob's (1) for the return pulse; null where a pulse is not drawn. Before the first stage both
 * stand at their starts. The forward pulse waits at Bob while he prepares it, crosses in the forward leg and waits at
 * Alice's splitter; the return pulse waits at her output, crosses in the return leg and waits at Bob's receiver; in
 * parameter estimation and the key rate no pulse is in the fibre.
 */
export function pulsesAtStage(stage: string | null, progress: number): { forward: number | null; back: number | null } {
  const p = Math.min(1, Math.max(0, progress));
  switch (stage) {
    case null: return { forward: 0, back: 0 };
    case "bob-prepares": return { forward: 0, back: null };
    case "forward-leg": return { forward: p, back: null };
    case "alice-interferes": return { forward: 1, back: null };
    case "alice-homodyne": return { forward: null, back: 0 };
    case "return-leg": return { forward: null, back: p };
    case "bob-heterodyne": return { forward: null, back: 1 };
    default: return { forward: null, back: null };
  }
}

/** The pulses where pulsesAtStage puts them: the forward one at `forward` of the way from Bob, the return one at
 * `back` of the way from Alice, each hidden when null. */
export function placePulses(parts: Record<TwoWay3dPart, THREE.Object3D>, curve: THREE.CatmullRomCurve3,
                            at: { forward: number | null; back: number | null }): void {
  parts.forwardPulse.visible = at.forward !== null;
  parts.returnPulse.visible = at.back !== null;
  if (at.forward !== null) parts.forwardPulse.position.copy(curve.getPointAt(at.forward));
  if (at.back !== null) parts.returnPulse.position.copy(curve.getPointAt(1 - at.back));
}

/** Where the camera stands t seconds in: it sways ±0.3 rad about the front view at 8.4 units, looking at the middle,
 * so Alice stays on the left and Bob on the right, every part stays inside the frame (within 0.89 of its half-width
 * at a 880 × 370 canvas, src/lib/three/twoWayScene.test.ts) and neither box comes near the lens. */
export function cameraAt(camera: THREE.PerspectiveCamera, t: number): void {
  const a = 0.3 * Math.sin(t * 0.3);
  camera.position.set(Math.sin(a) * 8.4, 2.6, Math.cos(a) * 8.4);
  camera.lookAt(0, -0.1, 0.3);
}

/** Frees every geometry and material the scene holds. */
export function disposeScene(scene: THREE.Scene): void {
  scene.traverse((o) => {
    const m = o as THREE.Mesh;
    if (m.geometry) m.geometry.dispose();
    const mats = m.material ? (Array.isArray(m.material) ? m.material : [m.material]) : [];
    for (const x of mats) x.dispose();
  });
}
