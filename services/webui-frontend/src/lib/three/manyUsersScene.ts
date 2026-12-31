/**
 * One provider and many users in three dimensions (Hajomer et al., Light: Science & Applications 13, 291, 2024, Fig. 1a), an
 * isometric drawing: seen from its own corner the scene is the figure, which manyUsersScene.test.ts holds to the places typed in
 * from the print (QPON_FIG1A); turned, it shows the network from another side. See isometric.ts.
 */
import * as THREE from "three";
import { QPON_FIG1A } from "../figures/sourceFigures";
import { arrow, computer, COMPUTER_HIGH, floorOf, litScene, mat, mesh, pulseOf, way, type Link, type Part, type Px } from "./isometric";

/** The middle of the figure, and one unit of the scene, in pixels of the print the places were read from. */
const FLOOR = floorOf([833, 375], 100, 18.6);
export const { placed, printed, frameCamera } = FLOOR;
/** The drawing's height over its width. */
export const SHAPE = 0.57;

/** What runs in a link: light, numbers in a cable, messages on the ordinary channel, or what the eavesdropper may take. */
export type Run = "light" | "wire" | "message" | "eve";
/** One line of the figure: its name in the replay and its way through the print. Light, taps and most cables run at the middle of the devices, `low` ones and messages on the floor. */
export const ROUTES: readonly { name: string; run: Run; low?: boolean; ps: Px[] }[] = [
  { name: "computer>laser", run: "wire", low: true, ps: [[144, 572], [46, 628], [240, 742]] },
  { name: "computer>Modulation", run: "wire", ps: [[273, 499], [320, 472], [483, 567]] },
  { name: "laser>Modulation", run: "light", ps: [[365, 716], [531, 620]] },
  { name: "Modulation>Splitter", run: "light", ps: [[607, 575], [774, 480]] },
  { name: "Splitter>user 1", run: "light", ps: [[833, 425], [879, 398], [703, 297], [820, 229]] },
  { name: "Splitter>user 2", run: "light", ps: [[840, 441], [1019, 338]] },
  { name: "Splitter>user N", run: "light", ps: [[840, 455], [910, 415], [1238, 604], [1332, 549]] },
  { name: "Heterodyne>computer", run: "wire", ps: [[897, 184], [992, 129]] },
  { name: "Heterodyne>computer", run: "wire", ps: [[1091, 296], [1186, 241]] },
  { name: "Heterodyne>computer", run: "wire", ps: [[1431, 492], [1526, 437]] },
  { name: "authenticated channel", run: "message", ps: [[128, 469], [25, 409], [896, -95], [1138, 45], [1094, 70]] },
  { name: "authenticated channel", run: "message", ps: [[128, 469], [25, 409], [896, -95], [1332, 157], [1288, 183]] },
  { name: "authenticated channel", run: "message", ps: [[128, 469], [25, 409], [896, -95], [1667, 354], [1628, 378]] },
  { name: "Eve>fibre to the splitter", run: "eve", ps: [[412, 352], [701, 519]] },
  { name: "Eve>fibre to a user", run: "eve", ps: [[633, 225], [681, 252], [740, 217], [788, 246]] },
  { name: "Eve>fibre to a user", run: "eve", ps: [[633, 225], [827, 337], [846, 327], [944, 383]] },
  { name: "Eve>fibre to a user", run: "eve", ps: [[633, 225], [1264, 589]] },
];
/** The floors with their grids, by their corners in the print from the left one clockwise. */
export const FLOORS: readonly Px[][] = [[[-42, 626], [305, 425], [776, 697], [429, 898]], [[796, 178], [1034, 40], [1427, 267], [1190, 405]], [[1231, 517], [1510, 356], [1655, 440], [1376, 601]]];
/** The edge of a device, the eavesdropper's sign, its width and height, and how far a fibre goes on behind what the print shows of it. */
const CUBE = 0.7, SIGN = [1.15, 1.8] as const, INSIDE = 0.55;

export interface Colours { part: string; light: string; wire: string; floor: string; eve: string }
export interface ManyUsersScene { scene: THREE.Scene; parts: Part[]; links: Link[] }

export function buildManyUsersScene(c: Colours): ManyUsersScene {
  const scene = litScene(), colour: Record<Run, string> = { light: c.light, wire: c.wire, message: c.wire, eve: c.eve };
  for (const corners of FLOORS) {
    const [left, far, right] = corners.map((p) => placed(p, -0.03)), at = (x: number, z: number) => new THREE.Vector3(x, -0.03, z), lines: THREE.Vector3[] = [];
    for (let x = far.x; x <= right.x + 0.01; x += CUBE) lines.push(at(x, far.z), at(x, left.z));
    for (let z = far.z; z <= left.z + 0.01; z += CUBE) lines.push(at(far.x, z), at(right.x, z));
    scene.add(new THREE.LineSegments(new THREE.BufferGeometry().setFromPoints(lines), new THREE.LineBasicMaterial({ color: c.floor })));
  }
  const parts = QPON_FIG1A.parts.map(([name, node, px, py]): Part => {
    const object = new THREE.Group();
    let high = CUBE;
    if (name === "computer") { object.add(computer(c.wire)); high = COMPUTER_HIGH; }
    else if (name === "Eavesdropper") { high = SIGN[1]; object.add(mesh(new THREE.BoxGeometry(0.06, high, SIGN[0]), mat(c.eve))); }
    else object.add(mesh(name === "Splitter 1:N" ? new THREE.CylinderGeometry(CUBE * 0.58, CUBE * 0.58, CUBE, 40) : new THREE.BoxGeometry(CUBE, CUBE, CUBE), mat(c.part)));
    // The place in the print is the middle of the part as drawn, so the part's middle stands behind it.
    object.position.copy(placed([px, py], high / 2)); object.name = `${node}:${name}`; scene.add(object);
    return { name, node, object, top: new THREE.Vector3(0, high / 2, 0).add(object.position) };
  });
  const links = ROUTES.map(({ name, run, low, ps }): Link => {
    const material = mat(colour[run], { emissive: colour[run], emissiveIntensity: 0.1 }), points = ps.map((q) => placed(q, low || run === "message" ? 0.02 : CUBE / 2)), last = points.length - 1;
    const toward = (a: number, b: number) => points[b].clone().sub(points[a]).normalize();
    // The print shows a fibre up to the edge of a device; it goes on to the middle, which the device hides from every side.
    if (run === "light") { const [out, into] = [toward(1, 0), toward(last - 1, last)]; points[0].addScaledVector(out, INSIDE); points[last].addScaledVector(into, INSIDE); }
    if (run === "wire") { // An arrow, whose line ends where its head begins.
      const along = toward(last - 1, last);
      scene.add(arrow(points[last], along, 0.26, c.wire));
      points[last].addScaledVector(along, -0.24);
    }
    const curve = way(points, run === "light" ? 0.3 : 0.05), thick = run === "light" ? 0.05 : 0.028;
    const tube = (piece: THREE.Curve<THREE.Vector3>, along: number) => scene.add(mesh(new THREE.TubeGeometry(piece, along, thick, 8), material));
    if (run !== "message") tube(curve, 60);
    else for (let from = 0, long = curve.getLength(); from < long; from += 0.42) tube(new THREE.LineCurve3(curve.getPointAt(from / long), curve.getPointAt(Math.min(1, (from + 0.26) / long))), 1); // dashes
    const pulse = pulseOf(colour[run]); scene.add(pulse);
    return { name, curve, material, pulse };
  });
  return { scene, parts, links };
}
