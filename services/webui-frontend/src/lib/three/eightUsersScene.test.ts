import { describe, expect, it } from "vitest";
import * as THREE from "three";
import { EIGHT_USERS_STEPS } from "../figures/eightUsersFigure";
import { QPON_FIG4 } from "../figures/sourceFigures";
import { buildEightUsersScene, frameCamera, placed, printed, ROUTES, SHAPE } from "./eightUsersScene";
import { lightLinks, TURN, turnCamera } from "./isometric";

const C = { part: "#111", light: "#222", wire: "#333", floor: "#444", coil: "#555" };
const camera = new THREE.OrthographicCamera();
const look = (degrees: number) => { turnCamera(camera, degrees); frameCamera(camera, 1000, 1000 * SHAPE); };
const built = buildEightUsersScene(C);

describe("the experiment with eight users in 3D", () => {
  it("is the article's figure when it is seen from the figure's corner: every part within a pixel of its place in the print", () => {
    look(0);
    expect(built.parts.map((p) => [p.name, p.node])).toEqual(QPON_FIG4.parts.map(([name, node]) => [name, node]));
    built.parts.forEach((p, i) => { const [x, y] = printed(p.object.position, camera), [, , px, py] = QPON_FIG4.parts[i]; expect(Math.hypot(x - px, y - py), p.name).toBeLessThan(1); });
    // And not from another corner: the check can fail.
    look(30);
    expect(built.parts.some((p, i) => { const [x, y] = printed(p.object.position, camera), [, , px, py] = QPON_FIG4.parts[i]; return Math.hypot(x - px, y - py) > 100; })).toBe(true);
  });
  it("stands on one floor: the figure's long edges and straight cables run along the floor's two directions", () => {
    // An isometric drawing shows both directions of the floor at 30 degrees; a cable's straight stretch must lie along one of them.
    for (const [name, { ways }] of Object.entries(ROUTES)) for (const w of ways) {
      const long = w.slice(1).map((p, i) => ({ d: placed(p).sub(placed(w[i])), px: Math.hypot(p[0] - w[i][0], p[1] - w[i][1]) })).filter((s) => s.px > 60);
      for (const { d } of long) expect(Math.min(Math.abs(d.x), Math.abs(d.z)) / d.length(), name).toBeLessThan(0.13);
    }
  });
  it("has the figure's links, each from one of its parts to another", () => {
    const names = new Set(built.links.map((l) => l.name));
    expect([...names].sort()).toEqual(Object.keys(QPON_FIG4.links).sort());
    for (const [name, [lines]] of Object.entries(QPON_FIG4.links)) expect(built.links.filter((l) => l.name === name).length, name).toBe(lines);
    // A cable ends at its part's surface, from whichever side it is looked at. The print's two arrows to user 8 stop short of the plate with that name.
    built.scene.updateMatrixWorld(true);
    const box = new THREE.Box3(), near = (p: THREE.Vector3, part: string) => built.parts.some((q) => q.name === part && box.setFromObject(q.object).expandByScalar(part === "User 8" ? 1.1 : 0.03).containsPoint(p));
    for (const l of built.links) {
      const [from, to] = l.name.split(">");
      expect(near(l.curve.getPoint(0), from), `${l.name} starts at ${from}`).toBe(true);
      expect(near(l.curve.getPoint(1), to), `${l.name} ends at ${to}`).toBe(true);
    }
  });
  it("has the figure's twelve further outputs, six at each splitter, and an arrowhead at each way to user 8", () => {
    const count = (name: string) => built.scene.children.filter((o) => o.name === name).length;
    expect([count("one more output, signal"), count("one more output, local oscillator"), count("arrowhead")]).toEqual([6, 6, 2]);
    expect(QPON_FIG4.marks["six more outputs"]).toBe(2);
  });
  it("still shows a cable's ends within 27 pixels of the 2,200 of the print where they are drawn there", () => {
    look(0);
    const off = Object.entries(ROUTES).flatMap(([name, { ways }]) => ways.flatMap((w, i) => { const l = built.links.filter((x) => x.name === name)[i]; return ([[0, w[0]], [1, w.at(-1)!]] as const).filter(([k]) => !(k && name.endsWith(">User 8")))
      .map(([k, px]) => { const [x, y] = printed(l.curve.getPoint(k), camera); return Math.hypot(x - px[0], y - px[1]); }); }));
    expect(off.length).toBe(46);
    expect(Math.max(...off)).toBeLessThan(27);
    expect(off.filter((d) => d < 1).length).toBeGreaterThan(25);
  });
  it("lights the links of each step, and moves a pulse from one end of each to the other", () => {
    for (const s of EIGHT_USERS_STEPS) {
      lightLinks(built, s.lights, 0);
      const lit = built.links.filter((l) => l.pulse.visible), starts = lit.map((l) => l.pulse.position.clone());
      expect(new Set(lit.map((l) => l.name))).toEqual(new Set(s.lights));
      lightLinks(built, s.lights, 1);
      lit.forEach((l, i) => { expect(l.pulse.position.distanceTo(l.curve.getPoint(1))).toBeLessThan(1e-6); expect(l.pulse.position.distanceTo(starts[i])).toBeGreaterThan(0.2); });
    }
  });
  it("keeps every part and name in the frame however far the reader turns it", () => {
    for (let t = -TURN; t <= TURN; t += 5) {
      look(t);
      for (const p of built.parts) for (const q of [p.object.position, p.top]) { const v = q.clone().project(camera); expect(Math.max(Math.abs(v.x), Math.abs(v.y)), `${p.name} at ${t}`).toBeLessThan(0.97); }
    }
  });
});
