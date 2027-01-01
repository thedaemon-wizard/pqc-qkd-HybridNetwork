import * as THREE from "three";
import { describe, expect, it } from "vitest";
import data, { LINES, sagOf, swayAt, swingIn } from "../sim/polarisationDrift";
import { turnCamera } from "./isometric";
import { buildSpanScene, frameCamera, HALF, HIGH, LARGEST, METRES, placeSpan, SHAPE, spanCurve } from "./spanScene";

const colours = { pole: "#111", fibre: "#222", light: "#333", floor: "#444", past: "#555" };
/** The lowest point of the span that is drawn, below its holders, in metres. */
const hangs = (sag: number) => { const ys = spanCurve(sag).getPoints(400).map((p) => p.y); return -Math.min(...ys) * METRES; };

describe("a span that swings (checklist row 4.4d.19)", () => {
  it("hangs through by as much as its pace asks for, to scale with the poles, and never touches the floor", () => {
    for (const l of LINES) for (const hz of data.lines[l].sway.peaks) expect(hangs(sagOf(hz))).toBeCloseTo(sagOf(hz), 2);
    expect(sagOf(0.172)).toBeCloseTo(10.4, 1);
    expect(hangs(Math.max(...LINES.flatMap((l) => data.lines[l].sway.peaks.map(sagOf))))).toBeLessThan(HIGH * METRES);
  });
  it("swings with the part of the measured minute at its pace, as a whole, about the line between its holders", () => {
    for (const l of LINES) for (const hz of data.lines[l].sway.peaks) {
      const part = swayAt(l, hz), span = buildSpanScene(sagOf(hz), colours);
      // The most of a swing, a quarter of it later the middle, and half of it later the other side.
      const top = Array.from({ length: 4000 }, (_, i) => i / (4000 * hz)).reduce((a, b) => (part.at(b) > part.at(a) ? b : a));
      for (const [later, angle] of [[0, LARGEST], [0.25, 0], [0.5, -LARGEST]] as const) {
        placeSpan(span, part.at, hz, top + later / hz, part.size);
        expect((span.swing.rotation.x * 180) / Math.PI).toBeCloseTo(angle, 0);
        expect((span.arriving.rotation.x * 180) / Math.PI).toBeCloseTo(((angle / LARGEST) * part.size) / 2, 0);
      }
      expect(span.sent.rotation.x).toBe(0);
    }
  });
  it("finds a swing that was put there, its size and its beat, beside a slower one, and little where there is none", () => {
    const made = (size: number) => Array.from({ length: 480 }, (_, i) => 7 + size * Math.cos(2 * Math.PI * 0.44 * (i / 8) - 1) + 5 * Math.sin(2 * Math.PI * 0.1 * (i / 8)));
    const { size, at } = swingIn(made(3), 8, 0.44);
    expect(size).toBeCloseTo(3, 1);
    expect(at(1 / (2 * Math.PI * 0.44))).toBeCloseTo(1, 2); // at its most one radian after the start
    expect(swingIn(made(0), 8, 0.44).size).toBeLessThan(0.15);
  });
  it("fits into the view from every side, with what is sent and what arrives", () => {
    const camera = new THREE.OrthographicCamera(), span = buildSpanScene(sagOf(0.172), colours);
    frameCamera(camera, 1000, 1000 * SHAPE);
    for (const degrees of [-45, 0, 45]) {
      turnCamera(camera, degrees);
      for (const o of [span.sent, span.arriving]) for (const up of [-0.95, 0.95]) { const p = o.position.clone().add(new THREE.Vector3(0, up, 0)).project(camera); expect(Math.max(Math.abs(p.x), Math.abs(p.y)), `${degrees}`).toBeLessThan(1); }
      for (const x of [-HALF, HALF]) { const p = new THREE.Vector3(x, HIGH + 0.4 - 2.9, 0.35).project(camera); expect(Math.abs(p.y)).toBeLessThan(1); }
    }
  });
});
