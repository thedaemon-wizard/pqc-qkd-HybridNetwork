/**
 * What the two isometric drawings share (eightUsersScene.ts, manyUsersScene.ts): both articles' figures have edges and cables at
 * 30 degrees, so every place read from their print can be put back on the floor it was drawn from, and from the figure's own
 * corner the scene is the figure again. Simple shapes, built without a renderer so that they can be checked without WebGL.
 */
import * as THREE from "three";

export type Px = readonly [number, number];
/** How far a drawing can be turned either way, in degrees. */
export const TURN = 45;
const [R2, R6] = [Math.SQRT2, Math.sqrt(6)];

/** The floor of one figure: `middle` of the drawing and one `unit` of the scene in pixels of its print, and the width of the view in units. */
export function floorOf(middle: Px, unit: number, viewWidth: number) {
  return {
    /** The point at a height that the figure's corner view shows at a place of the print. */
    placed([px, py]: Px, height = 0): THREE.Vector3 {
      const right = (px - middle[0]) / unit, up = (middle[1] - py) / unit;
      return new THREE.Vector3((2 * height - R6 * up + R2 * right) / 2, height, (2 * height - R6 * up - R2 * right) / 2);
    },
    /** Where a camera shows a point, in pixels of the print. */
    printed(p: THREE.Vector3, camera: THREE.OrthographicCamera): Px {
      const v = p.clone().applyMatrix4(camera.matrixWorldInverse);
      return [middle[0] + v.x * unit, middle[1] - v.y * unit];
    },
    frameCamera(camera: THREE.OrthographicCamera, width: number, height: number): void {
      const half = viewWidth / 2, high = (half * height) / width;
      Object.assign(camera, { left: -half, right: half, top: high, bottom: -high, near: 0.1, far: 80 });
      camera.updateProjectionMatrix();
    },
  };
}
/** The figure's corner view, turned by `degrees` about the middle of the floor. */
export function turnCamera(camera: THREE.OrthographicCamera, degrees: number): void {
  camera.position.set(1, 1, 1).multiplyScalar(30).applyAxisAngle(new THREE.Vector3(0, 1, 0), (degrees * Math.PI) / 180);
  camera.lookAt(0, 0, 0);
  camera.updateMatrixWorld();
}

/** Where the figure's line of sight through a point of the floor meets a part, or null where it passes it by. */
export const seenOn = (at: THREE.Vector3, part: THREE.Object3D): THREE.Vector3 | null =>
  new THREE.Raycaster(at.clone().addScaledVector(new THREE.Vector3(1, 1, 1), 9), new THREE.Vector3(-1, -1, -1).normalize()).intersectObject(part, true)[0]?.point ?? null;

/** A way with its corners rounded off. */
export function way(ps: readonly THREE.Vector3[], round = 0.22): THREE.CurvePath<THREE.Vector3> {
  const path = new THREE.CurvePath<THREE.Vector3>();
  let from = ps[0];
  ps.slice(1, -1).forEach((corner, i) => {
    const near = (to: THREE.Vector3) => corner.clone().lerp(to, Math.min(0.45, round / corner.distanceTo(to)));
    const [into, out] = [near(ps[i]), near(ps[i + 2])];
    path.add(new THREE.LineCurve3(from, into));
    path.add(new THREE.QuadraticBezierCurve3(into, corner, out));
    from = out;
  });
  path.add(new THREE.LineCurve3(from, ps[ps.length - 1]));
  return path;
}

export const mat = (color: string, extra: Partial<THREE.MeshStandardMaterialParameters> = {}) => new THREE.MeshStandardMaterial({ color, roughness: 0.65, metalness: 0.05, ...extra });
export const mesh = (g: THREE.BufferGeometry, m: THREE.Material, x = 0, y = 0, z = 0) => { const o = new THREE.Mesh(g, m); o.position.set(x, y, z); return o; };
/** An empty scene with its light. */
export function litScene(): THREE.Scene {
  const scene = new THREE.Scene(), sun = new THREE.DirectionalLight(0xffffff, 1.7);
  sun.position.set(2, 9, 5);
  return scene.add(new THREE.HemisphereLight(0xffffff, 0x475569, 1.5), sun);
}
/** An arrowhead with its point at `tip`. */
export function arrow(tip: THREE.Vector3, along: THREE.Vector3, size: number, colour: string): THREE.Mesh {
  const o = mesh(new THREE.ConeGeometry(size * 0.45, size, 16), mat(colour)), to = along.clone().normalize();
  o.quaternion.setFromUnitVectors(new THREE.Vector3(0, 1, 0), to);
  o.position.copy(tip).addScaledVector(to, -size / 2);
  return o;
}
/** A computer: its keyboard, and its screen at the far edge. `high` is its height. */
export function computer(colour: string): THREE.Group {
  const screen = mesh(new THREE.BoxGeometry(0.05, 0.62, 0.85), mat(colour), -0.42, 0.02, 0);
  screen.rotation.z = 0.25;
  return new THREE.Group().add(mesh(new THREE.BoxGeometry(0.7, 0.06, 0.85), mat(colour), 0, -0.3, 0), screen);
}
export const COMPUTER_HIGH = 0.7;

export interface Link { name: string; curve: THREE.CurvePath<THREE.Vector3>; material: THREE.MeshStandardMaterial; pulse: THREE.Object3D }
/** The part of a figure as it stands in the scene, and where its name is written. */
export interface Part { name: string; node: string; object: THREE.Object3D; top: THREE.Vector3 }
/** The dot that runs along a link while its step is lit. */
export const pulseOf = (colour: string) => { const o = mesh(new THREE.SphereGeometry(0.13, 16, 12), mat("#ffffff", { emissive: colour, emissiveIntensity: 0.9 })); o.visible = false; return o; };
/** Lights the links of a step, and puts a pulse `progress` (0 to 1) of the way along each. */
export function lightLinks({ links }: { links: readonly Link[] }, lights: readonly string[], progress: number): void {
  for (const l of links) {
    const on = lights.includes(l.name);
    l.material.emissiveIntensity = on ? 0.95 : 0.1;
    l.pulse.visible = on;
    if (on) l.pulse.position.copy(l.curve.getPointAt(Math.min(1, Math.max(0, progress))));
  }
}
