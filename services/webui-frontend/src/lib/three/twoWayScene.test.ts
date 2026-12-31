/**
 * Tab C's 3D sketch (src/lib/three/twoWayScene.ts), built without WebGL: the parts it has and where they stand, the
 * two pulses along the fibre, and that disposing frees every geometry and material.
 */
import { describe, expect, it } from "vitest";
import * as THREE from "three";

import { TWO_WAY_3D_PARTS, buildTwoWayScene, cameraAt, movePulses, placePulses, pulsesAtStage } from "./twoWayScene";
import { disposeScene } from "./disposeScene";
import { TWO_WAY_STAGE_IDS } from "../sim/cvqkdTwoWayStages";
import { canUseWebGl2 } from "../../components/Scene3dView";

describe("tab C's 3D sketch", () => {
  it("has the paper's parts, Alice on the left and Bob on the right", () => {
    const { scene, parts } = buildTwoWayScene();
    for (const n of TWO_WAY_3D_PARTS) expect(scene.getObjectByName(n)).toBe(parts[n]);
    expect(TWO_WAY_3D_PARTS).toHaveLength(12);
    expect(parts.alice.position.x).toBeLessThan(0);
    expect(parts.bob.position.x).toBeGreaterThan(0);
    expect(parts.aliceSplitter.position.x).toBeLessThan(parts.bobSplitter.position.x);
    // Bob's heterodyne: one splitter and two detectors
    expect(parts.bobDetectorX.position.distanceTo(parts.bobSplitter.position)).toBeLessThan(1);
    expect(parts.bobDetectorP.position.distanceTo(parts.bobSplitter.position)).toBeLessThan(1);
  });

  it("the forward pulse leaves Bob's end and the return pulse Alice's, and they cross at the middle", () => {
    const { parts, curve } = buildTwoWayScene();
    movePulses(parts, curve, 0);
    expect(parts.forwardPulse.position.x).toBeGreaterThan(3);
    expect(parts.returnPulse.position.x).toBeLessThan(-2.9);
    movePulses(parts, curve, 0.5);
    expect(parts.forwardPulse.position.distanceTo(parts.returnPulse.position)).toBeLessThan(1e-9);
    movePulses(parts, curve, 1.25);
    expect(parts.forwardPulse.position.distanceTo(curve.getPointAt(0.25))).toBeLessThan(1e-9);
  });

  it("follows the stage run: the forward pulse crosses in the forward leg, the return pulse in the return leg", () => {
    const { parts, curve } = buildTwoWayScene();
    expect(pulsesAtStage(null, 0)).toEqual({ forward: 0, back: 0 });
    expect(pulsesAtStage("forward-leg", 0.5)).toEqual({ forward: 0.5, back: null });
    expect(pulsesAtStage("return-leg", 2)).toEqual({ forward: null, back: 1 });
    expect(pulsesAtStage("key-rate", 0.5)).toEqual({ forward: null, back: null });
    // Every stage has a place for the pulses, and each pulse is in the fibre only around its own leg.
    const forward = TWO_WAY_STAGE_IDS.filter((id) => pulsesAtStage(id, 0.5).forward !== null);
    const back = TWO_WAY_STAGE_IDS.filter((id) => pulsesAtStage(id, 0.5).back !== null);
    expect(forward).toEqual(["bob-prepares", "forward-leg", "alice-interferes"]);
    expect(back).toEqual(["alice-homodyne", "return-leg", "bob-heterodyne"]);
    placePulses(parts, curve, pulsesAtStage("forward-leg", 0));
    expect(parts.forwardPulse.position.x).toBeGreaterThan(3);
    expect(parts.returnPulse.visible).toBe(false);
    placePulses(parts, curve, pulsesAtStage("forward-leg", 1));
    expect(parts.forwardPulse.position.x).toBeLessThan(-2.9);
    placePulses(parts, curve, pulsesAtStage("return-leg", 1));
    expect(parts.returnPulse.position.x).toBeGreaterThan(3);
    expect(parts.forwardPulse.visible).toBe(false);
  });

  it("the camera sways about the front view: Alice stays left of Bob on screen and neither box comes near the lens", () => {
    const { parts } = buildTwoWayScene();
    const camera = new THREE.PerspectiveCamera(34, 880 / 370, 0.1, 100);
    for (let t = 0; t <= 60; t += 0.5) {
      cameraAt(camera, t);
      camera.updateMatrixWorld();
      const a = parts.alice.position.clone().project(camera), b = parts.bob.position.clone().project(camera);
      expect(a.x).toBeLessThan(b.x);
      // every corner of every part stays inside the frame, with a margin
      for (const part of [parts.alice, parts.bob, parts.bobLaser, parts.aliceHomodyne, parts.bobDetectorX, parts.bobDetectorP, parts.spool]) {
        const box = new THREE.Box3().setFromObject(part);
        for (const x of [box.min.x, box.max.x]) for (const y of [box.min.y, box.max.y]) for (const z of [box.min.z, box.max.z]) {
          const q = new THREE.Vector3(x, y, z).project(camera);
          expect(Math.abs(q.x), `${part.name} at t = ${t}`).toBeLessThan(0.94);
          expect(Math.abs(q.y), `${part.name} at t = ${t}`).toBeLessThan(0.9);
        }
      }
      expect(camera.position.distanceTo(parts.alice.position)).toBeGreaterThan(4);
      expect(camera.position.distanceTo(parts.bob.position)).toBeGreaterThan(4);
    }
  });

  it("asks whether WebGL 2 can start before three.js is asked", () => {
    const doc = (getContext: () => unknown) => ({ createElement: () => ({ getContext }) }) as unknown as Pick<Document, "createElement">;
    expect(canUseWebGl2(doc(() => ({})))).toBe(true);
    expect(canUseWebGl2(doc(() => null))).toBe(false);
    expect(canUseWebGl2(doc(() => { throw new Error("blocked"); }))).toBe(false);
  });

  it("disposing frees every geometry, material and texture", () => {
    const { scene } = buildTwoWayScene(), freed = { geometry: 0, material: 0, texture: 0 }, map = new THREE.Texture();
    scene.add(new THREE.Sprite(new THREE.SpriteMaterial({ map })));
    map.addEventListener("dispose", () => { freed.texture++; });
    scene.traverse((o) => {
      const m = o as THREE.Mesh;
      m.geometry?.addEventListener("dispose", () => { freed.geometry++; });
      (m.material as THREE.Material | undefined)?.addEventListener("dispose", () => { freed.material++; });
    });
    disposeScene(scene);
    const n = TWO_WAY_3D_PARTS.length + 1;
    expect(freed).toEqual({ geometry: n, material: n, texture: 1 });
  });
});
