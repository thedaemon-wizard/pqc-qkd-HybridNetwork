/**
 * The experiment with eight users in three dimensions (Hajomer et al., Light: Science & Applications 13, 291, 2024,
 * Fig. 4). The figure is an isometric drawing: its edges and cables run at 30 degrees. So every place read from its
 * print can be put back on the floor it was drawn from. Seen from the figure's own corner the scene is the figure
 * again, which eightUsersScene.test.ts holds to the places typed in from the print (QPON_FIG4); turned, it shows the
 * set-up from another side. Simple shapes, not models of the devices, and built without a renderer so that it can be
 * checked without WebGL.
 */
import * as THREE from "three";
import { QPON_FIG4 } from "../figures/sourceFigures";
import { arrow as arrowhead, computer, COMPUTER_HIGH, floorOf, litScene, mat, mesh, pulseOf, seenOn, way, type Link, type Part, type Px } from "./isometric";

/** The middle of the figure, and one unit of the scene, in pixels of the print the places were read from. */
const FLOOR = floorOf([1146, 482], 100, 20.6);
export const { placed, printed, frameCamera } = FLOOR;
/** The drawing's height over its width. */
export const SHAPE = 0.52;

const COIL = 0.47;
/** Length along the figure's rising edge, breadth along its falling one, and height. */
const BOX: Record<string, [number, number, number]> = {
  "CW laser": [1.8, 0.95, 0.34], "IQ Modulator": [1.75, 0.85, 0.34], ABC: [1, 1, 0.34], VOA: [0.5, 0.34, 0.4], FI: [0.5, 0.34, 0.4], CLK: [1.3, 0.5, 0.3], DAC: [1, 1, 0.34], ADC: [1, 1, 0.34],
  "Splitter 1:8": [2.7, 0.45, 0.3], PC: [1.3, 0.5, 0.3], BD: [2, 0.95, 0.34], "User 8": [2.15, 1, 0.05],
};
export type Cable = "light" | "wire";
/** Each link of the figure: what runs in it, and its way through the print, from the end its name begins with. Links of two lines have two. */
export const ROUTES: Record<string, { cable: Cable; ways: Px[][] }> = {
  "CW laser>IQ Modulator": { cable: "light", ways: [[[383, 542], [490, 603], [547, 575]]] },
  "IQ Modulator>ABC": { cable: "light", ways: [[[668, 484], [686, 454], [608, 411]]] },
  "ABC>IQ Modulator": { cable: "wire", ways: [[[602, 428], [630, 448], [570, 482], [590, 500]]] },
  "ABC>VOA": { cable: "light", ways: [[[600, 361], [656, 329]]] }, "VOA>FI": { cable: "light", ways: [[[709, 300], [764, 268]]] },
  "FI>fibre": { cable: "light", ways: [[[818, 236], [1162, 38], [1270, 98]]] }, "fibre>Splitter 1:8": { cable: "light", ways: [[[1346, 145], [1384, 167]]] },
  "Splitter 1:8>fibre": { cable: "light", ways: [[[1430, 192], [1470, 215]], [[1575, 108], [1617, 132]]] },
  "fibre>PC": { cable: "light", ways: [[[1548, 260], [1650, 320], [1565, 373]]] }, "fibre>User 8": { cable: "light", ways: [[[1692, 177], [1774, 224]]] },
  "PC>coupler": { cable: "light", ways: [[[1455, 437], [1402, 464], [1500, 520], [1492, 541]]] },
  "CW laser>Splitter 1:8": { cable: "light", ways: [[[1980, 615], [2080, 555], [1990, 492]]] },
  "Splitter 1:8>coupler": { cable: "light", ways: [[[1912, 488], [1765, 404], [1528, 541], [1492, 541]]] },
  "Splitter 1:8>User 8": { cable: "light", ways: [[[2072, 395], [1892, 292]]] },
  "coupler>BD": { cable: "light", ways: [[[1425, 580], [1398, 594], [1378, 584], [1343, 605]], [[1425, 586], [1412, 594], [1418, 608], [1384, 628]]] },
  "BD>ADC": { cable: "wire", ways: [[[1200, 710], [1145, 742], [1084, 700], [1152, 652], [1120, 612], [1155, 590]]] },
  "ADC>computer": { cable: "wire", ways: [[[1135, 578], [1038, 635]]] },
  "CLK>ADC": { cable: "wire", ways: [[[970, 276], [1020, 246], [1354, 446], [1218, 530]]] }, "CLK>DAC": { cable: "wire", ways: [[[862, 340], [824, 362], [916, 424], [893, 452]]] },
  "computer>DAC": { cable: "wire", ways: [[[980, 415], [908, 460]]] },
  "DAC>IQ Modulator": { cable: "wire", ways: [[[820, 500], [708, 564], [672, 540]], [[837, 510], [692, 596], [637, 562]]] },
};
/** The blue floors, by their four corners in the print, from the left one clockwise. */
const FLOORS: Px[][] = [[[150, 545], [872, 118], [1235, 335], [513, 762]], [[797, 700], [1515, 278], [1877, 490], [1159, 912]]];

/** The height at which the cables run. */
const LOW = 0.12;
/** A cable's end at a part: where the figure's line of sight through that place of the print meets the part, or, where it passes it by, the part's nearest point. */
function endAt(at: Px, part: THREE.Object3D): THREE.Vector3 {
  const hit = seenOn(placed(at), part);
  if (hit) return hit;
  const low = placed(at, LOW), near = new THREE.Box3().setFromObject(part).clampPoint(low, new THREE.Vector3());
  if (!part.name.endsWith(":fibre")) return near;
  // A coil is round.
  const out = low.sub(part.position).setY(0), r = Math.min(COIL, out.length());
  return out.setLength(r).add(part.position).setY(near.y);
}

export interface Colours { part: string; light: string; wire: string; floor: string; coil: string }
export interface EightUsersScene {
  scene: THREE.Scene;
  /** The figure's parts, in the order of QPON_FIG4, and where a name is written. */
  parts: Part[];
  links: Link[];
}
export function buildEightUsersScene(c: Colours): EightUsersScene {
  const scene = litScene();
  for (const corners of FLOORS) {
    const [left, far, right] = corners.map((p) => placed(p, -0.03)), size = [right.distanceTo(far), left.distanceTo(far)];
    scene.add(mesh(new THREE.BoxGeometry(size[0], 0.05, size[1]), mat(c.floor), (left.x + right.x) / 2, -0.03, (left.z + right.z) / 2));
  }
  const arrow = (tip: THREE.Vector3, along: THREE.Vector3, size: number) => { const o = arrowhead(tip, along, size, c.light); scene.add(o); return o; };
  const parts = QPON_FIG4.parts.map(([name, node, px, py]) => {
    const object = new THREE.Group(), box = BOX[name];
    let high = 0.9;
    if (box) { high = box[2]; object.add(mesh(new THREE.BoxGeometry(box[1], box[2], box[0]), mat(name === "User 8" ? c.floor : c.part))); }
    else if (name === "fibre") for (const [r, h, y, colour] of [[COIL, 0.14, -0.38, c.part], [0.39, 0.62, 0, c.coil], [COIL, 0.14, 0.38, c.part]] as const) object.add(mesh(new THREE.CylinderGeometry(r, r, h, 40), mat(colour), 0, y, 0));
    else if (name === "coupler") { high = 0.3; const o = mesh(new THREE.CylinderGeometry(0.16, 0.16, 0.7, 24), mat(c.part)); o.rotation.x = Math.PI / 2; object.add(o); }
    else { object.add(computer(c.wire)); high = COMPUTER_HIGH; }
    // The place in the print is the middle of the part as drawn, so the part's middle stands behind it.
    object.position.copy(placed([px, py], high / 2)); object.name = `${node}:${name}`; scene.add(object);
    return { name, node, object, top: new THREE.Vector3(0, high / 2, 0).add(object.position) };
  });
  // The outputs of the two splitters to the six users who are not drawn: down to the right from the one, up to the left from the other.
  for (const { name, node, object } of parts) if (name === "Splitter 1:8") for (let i = 0; i < 6; i++) {
    const out = new THREE.Vector3(node === "signal" ? 1 : -1, 0, 0);
    arrow(object.position.clone().add(new THREE.Vector3(0, 0, 0.75 - i * 0.3)).addScaledVector(out, 0.55), out, 0.24).name = `one more output, ${node}`;
  }
  scene.updateMatrixWorld(true);   // the rays below are cast before anything is drawn
  const links = Object.entries(ROUTES).flatMap(([name, { cable, ways }]) => ways.map((points) => {
    const colour = cable === "light" ? c.light : c.wire, material = mat(colour, { emissive: colour, emissiveIntensity: 0.1 }), last = points.length - 1, ps = points.map((q) => placed(q, LOW));
    // Of parts with the same name the nearest is meant.
    const [from, to] = name.split(">").map((n, i) => parts.filter((q) => q.name === n).map((q) => ({ q, d: q.object.position.distanceTo(ps[i ? last : 0]) })).sort((a, b) => a.d - b.d)[0].q.object);
    ps[0] = endAt(points[0], from);
    if (name.endsWith(">User 8")) { // The print's two arrows to user 8 stop short of the plate; the fibre ends where the arrowhead begins.
      const along = ps[last].clone().sub(ps[last - 1]).normalize();
      arrow(ps[last], along, 0.32).name = "arrowhead";
      ps[last].addScaledVector(along, -0.3);
    } else ps[last] = endAt(points[last], to);
    const curve = way(ps);
    scene.add(mesh(new THREE.TubeGeometry(curve, 60, cable === "light" ? 0.045 : 0.035, 8), material));
    const pulse = pulseOf(colour); scene.add(pulse);
    return { name, curve, material, pulse };
  }));
  return { scene, parts, links };
}
