import { describe, expect, it } from "vitest";
import * as THREE from "three";
import { manyUsersSteps } from "../figures/manyUsersFigure";
import { QPON_FIG1A } from "../figures/sourceFigures";
import { lightLinks, TURN, turnCamera } from "./isometric";
import { buildManyUsersScene, FLOORS, frameCamera, placed, printed, ROUTES, SHAPE } from "./manyUsersScene";

const camera = new THREE.OrthographicCamera();
const look = (degrees: number) => { turnCamera(camera, degrees); frameCamera(camera, 1000, 1000 * SHAPE); };
const built = buildManyUsersScene({ part: "#111", light: "#222", wire: "#333", floor: "#444", eve: "#555" });

describe("one provider and many users in 3D", () => {
  it("is the article's figure when it is seen from the figure's corner: every part within a pixel of its place in the print", () => {
    const off = () => built.parts.map((p, i) => { const [x, y] = printed(p.object.position, camera), [, , px, py] = QPON_FIG1A.parts[i]; return Math.hypot(x - px, y - py); });
    look(0);
    expect(built.parts.map((p) => [p.name, p.node])).toEqual(QPON_FIG1A.parts.map(([name, node]) => [name, node]));
    expect(Math.max(...off())).toBeLessThan(1);
    // And not from another corner: the check can fail.
    look(30);
    expect(Math.max(...off())).toBeGreaterThan(100);
  });
  it("stands on one floor: lines and floors run along its two directions, but for the eavesdropper's bends", () => {
    const along = (a: THREE.Vector3, b: THREE.Vector3) => { const d = b.clone().sub(a); return Math.min(Math.abs(d.x), Math.abs(d.z)) / d.length(); };
    for (const { name, ps } of ROUTES) ps.slice(1).forEach((p, i) => { if (Math.hypot(p[0] - ps[i][0], p[1] - ps[i][1]) > 60) expect(along(placed(ps[i]), placed(p)), name).toBeLessThan(0.05); });
    for (const f of FLOORS) f.forEach((p, i) => expect(along(placed(p), placed(f[(i + 1) % 4]))).toBeLessThan(0.02));
  });
  it("has the figure's links, as often as the figure, and its light from inside one device to inside another", () => {
    const count = (name: string) => built.links.filter((l) => l.name === name).length;
    expect([...new Set(built.links.map((l) => l.name))].sort()).toEqual(Object.keys(QPON_FIG1A.links).sort());
    for (const [name, [lines]] of Object.entries(QPON_FIG1A.links)) expect(count(name), name).toBe(lines);
    built.scene.updateMatrixWorld(true);
    const box = new THREE.Box3(), at = (p: THREE.Vector3) => built.parts.find((q) => box.setFromObject(q.object).containsPoint(p)), light = built.links.filter((_, i) => ROUTES[i].run === "light");
    expect(light.map((l) => [0, 1].map((k) => { const q = at(l.curve.getPoint(k)); return q && `${q.name}, ${q.node}`; }))).toEqual([
      ["laser, Provider", "Modulation, Provider"], ["Modulation, Provider", "Splitter 1:N, between"], ["Splitter 1:N, between", "Heterodyne, user 1"], ["Splitter 1:N, between", "Heterodyne, user 2"], ["Splitter 1:N, between", "Heterodyne, user N"]]);
  });
  it("taps a fibre where the eavesdropper's lines end, from whichever side it is looked at", () => {
    const fibre = (name: string) => built.links.find((l) => l.name === name)!.curve.getSpacedPoints(400), taps = built.links.filter((l) => l.name.startsWith("Eve"));
    const near = taps.map((l) => { const end = l.curve.getPoint(1); return Math.min(...["Modulation>Splitter", "Splitter>user 1", "Splitter>user 2", "Splitter>user N"].flatMap(fibre).map((q) => q.distanceTo(end))); });
    expect(near.length).toBe(4);
    expect(Math.max(...near)).toBeLessThan(0.12);
  });
  it("shows both ends of every line within 4 pixels of the 1,700 of the print where they are drawn there, an arrow's to its point", () => {
    look(0);
    const off = ROUTES.flatMap(({ ps, run }, i) => {
      const shown = built.links[i].curve.getSpacedPoints(600).map((q) => printed(q, camera)), nearest = (p: readonly [number, number]) => Math.min(...shown.map(([x, y]) => Math.hypot(x - p[0], y - p[1])));
      return [nearest(ps[0]), Math.max(0, nearest(ps.at(-1)!) - (run === "wire" ? 20 : 0))];
    });
    expect(off.length).toBe(34);
    expect(Math.max(...off)).toBeLessThan(4);
  });
  it("lights the links of each step, and moves a pulse from one end of each to the other", () => {
    for (const trust of [true, false]) for (const s of manyUsersSteps(trust)) {
      lightLinks(built, s.lights, 0);
      const lit = built.links.filter((l) => l.pulse.visible), starts = lit.map((l) => l.pulse.position.clone());
      expect(new Set(lit.map((l) => l.name))).toEqual(new Set(s.lights));
      lightLinks(built, s.lights, 1);
      lit.forEach((l, i) => { expect(l.pulse.position.distanceTo(l.curve.getPoint(1))).toBeLessThan(1e-6); expect(l.pulse.position.distanceTo(starts[i])).toBeGreaterThan(0.2); });
    }
  });
  it("keeps every part and line in the frame however far the reader turns it", () => {
    for (let t = -TURN; t <= TURN; t += 5) {
      look(t);
      const ends = [...built.parts.flatMap((p) => [p.object.position, p.top]), ...built.links.flatMap((l) => l.curve.getSpacedPoints(12))];
      for (const q of ends) { const v = q.clone().project(camera); expect(Math.max(Math.abs(v.x), Math.abs(v.y)), `at ${t}`).toBeLessThan(1); }
    }
  });
});
