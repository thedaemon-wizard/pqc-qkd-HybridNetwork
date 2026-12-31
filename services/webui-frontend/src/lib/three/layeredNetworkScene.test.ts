import * as THREE from "three";
import { describe, expect, it } from "vitest";
import { layeredState } from "../../components/LayeredNetwork3dView";
import { packetPose } from "../sim/protocolLab/playback";
import { PRESETS, presetById } from "../sim/protocolLab/publishedNetworks";
import { ProtocolLabSim, type ProtocolLabState } from "../sim/protocolLabSim";
import { buildLayeredNetwork, frameCamera, LAYERS, layeredLayout, TURN, turnCamera, type LayeredState } from "./layeredNetworkScene";

const C = { floor: "#111111", module: "#222222", light: "#facc15", manager: "#333333", line: "#444444", route: "#00ff00", store: "#ff8800", key: "#0000ff", clear: "#ffaa00", down: "#ff0000" };
const ALL = new Set(PRESETS.flatMap((p) => p.links.filter((l) => l.kind === "qkd").map((l) => l.id)));
const REST: LayeredState = { down: new Set(), downNodes: new Set(), making: ALL, route: [], fills: new Map(), ends: ["K1", "O2"], key: null };
const colour = (o?: THREE.Object3D) => `#${((o as THREE.Mesh).material as THREE.MeshStandardMaterial).color.getHexString()}`;
const cameraAt = (turn: number, id: string) => { const camera = new THREE.OrthographicCamera(), l = layeredLayout(presetById(id)); turnCamera(camera, turn); frameCamera(camera, l, l.view[0], l.view[1]); return camera; };

/** Sasaki et al., arXiv:1103.3566, Fig. 2, typed in by eye (2026-12-31): the systems between the nodes of its quantum layer, and the key managers it names in the layer above. */
const TOKYO_FIG2 = { layers: ["Quantum Layer", "Key Management Layer", "Communication Layer"], managers: ["Koganei-1", "Koganei-2", "Koganei-3", "Otemachi-1", "Otemachi-2", "Hongo"],
  systems: { "All Vienna": ["Koganei-3", "Koganei-2"], "NTT-NICT": ["Koganei-2", "Koganei-1"], TREL: ["Koganei-2", "Otemachi-2"], "NEC-NICT": ["Koganei-1", "Otemachi-1"], Mitsubishi: ["Otemachi-2", "Otemachi-1"], IDQ: ["Otemachi-2", "Hongo"] } };

describe("the network in three layers", () => {
  it("has the Tokyo paper's layers, managers and systems between the same nodes", () => {
    const tokyo = presetById("tokyo-2010"), name = (id: string) => tokyo.nodes.find((n) => n.id === id)!.label;
    expect(LAYERS.slice(0, 2).map((l) => l.toLowerCase())).toEqual(TOKYO_FIG2.layers.slice(0, 2).map((l) => l.toLowerCase()));
    expect(tokyo.nodes.map((n) => n.label).sort()).toEqual([...TOKYO_FIG2.managers].sort());
    expect(Object.fromEntries(tokyo.links.map((l) => [l.system, [name(l.a), name(l.b)].sort()]))).toEqual(Object.fromEntries(Object.entries(TOKYO_FIG2.systems).map(([s, e]) => [s, [...e].sort()])));
  });
  it("has every node's key manager straight above its modules, in the map's order, and every link's light and key store", () => {
    for (const p of PRESETS) {
      const net = buildLayeredNetwork(p, C), { place, gap } = net.layout;
      for (const n of p.nodes) {
        const [q, k, s] = [0, 1, 2].map((i) => place(n.id, i));
        expect([k.x - q.x, k.z - q.z, s.x - k.x, s.z - k.z].every((d) => Math.abs(d) < 1e-9)).toBe(true);
        expect([k.y - q.y, s.y - k.y]).toEqual([expect.closeTo(gap, 9), expect.closeTo(gap, 9)]);
        // Every node has a key manager, and the quantum layer has those that a QKD link reaches.
        const lit = p.links.some((l) => l.kind === "qkd" && [l.a, l.b].includes(n.id));
        for (const what of ["quantum", "manager", "supply"]) expect(net.parts.has(`${what}:${n.id}`), `${p.meta.id} ${what}:${n.id}`).toBe(what === "manager" || lit);
      }
      for (const a of p.nodes) for (const b of p.nodes) {
        expect(Math.sign(a.x - b.x)).toBe(Math.sign(Math.round((place(a.id, 1).x - place(b.id, 1).x) * 1e6)));
        expect(Math.sign(a.y - b.y)).toBe(Math.sign(Math.round((place(a.id, 1).z - place(b.id, 1).z) * 1e6)));
      }
      const links = p.links.map((l) => l.id), of = (what: string) => [...net.parts.keys()].filter((x) => x.startsWith(`${what}:`)).map((x) => x.slice(what.length + 1));
      for (const what of ["keys", "store", "shell"]) expect(of(what), p.meta.id).toEqual(links);
      // Light only where the source has a QKD link: Thuringia's last hop is a store of keys.
      expect(of("light"), p.meta.id).toEqual(p.links.filter((l) => l.kind === "qkd").map((l) => l.id));
    }
  });
  it("hides no floor behind another in the first view, and keeps every part in the picture however far it is turned", () => {
    for (const p of PRESETS) {
      const net = buildLayeredNetwork(p, C), box = new THREE.Box3();
      net.show({ ...REST, ends: [p.nodes[0].id, p.nodes[p.nodes.length - 1].id] }, 0);
      net.scene.updateMatrixWorld(true);
      const corners = (o: THREE.Object3D, camera: THREE.Camera) => { box.setFromObject(o); return [0, 1, 2, 3, 4, 5, 6, 7].map((i) => new THREE.Vector3(i & 1 ? box.max.x : box.min.x, i & 2 ? box.max.y : box.min.y, i & 4 ? box.max.z : box.min.z).project(camera)); };
      const first = cameraAt(0, p.meta.id), floors = LAYERS.map((l) => corners(net.parts.get(`floor:${l}`)!, first).map((v) => v.y));
      for (const i of [0, 1]) expect(Math.min(...floors[i + 1]), `${p.meta.id}, floor ${i + 1}`).toBeGreaterThan(Math.max(...floors[i]));
      for (let turn = -TURN; turn <= TURN; turn += 15) { const camera = cameraAt(turn, p.meta.id); for (const [name, o] of net.parts) for (const v of corners(o, camera)) expect(Math.max(Math.abs(v.x), Math.abs(v.y)), `${p.meta.id} ${name} at ${turn}`).toBeLessThanOrEqual(1); }
    }
  });
  it("draws each link's light and key line between that link's two nodes, the route in its colour, and the two users above the ends", () => {
    for (const p of PRESETS) {
      const net = buildLayeredNetwork(p, C), route = p.links.slice(0, 2).map((l) => l.id), [from, to] = [p.links[0].a, p.links[0].b];
      net.show({ ...REST, route, ends: [from, to] }, 0);
      const ends = (name: string) => { const o = net.parts.get(name) as THREE.Mesh, half = new THREE.Vector3(0, (o.geometry as THREE.CylinderGeometry).parameters.height / 2, 0).applyQuaternion(o.quaternion); return [o.position.clone().sub(half), o.position.clone().add(half)]; };
      const flat = (a: THREE.Vector3, b: THREE.Vector3) => Math.hypot(a.x - b.x, a.z - b.z);
      for (const l of p.links) for (const [what, layer, short] of [["light", 0, 0.42], ["keys", 1, 0]] as const) if (what === "keys" || l.kind === "qkd") {
        const [a, b] = ends(`${what}:${l.id}`);
        expect([flat(a, net.layout.place(l.a, layer)), flat(b, net.layout.place(l.b, layer))], `${p.meta.id} ${what}:${l.id}`).toEqual([expect.closeTo(short, 6), expect.closeTo(short, 6)]);
      }
      for (const l of p.links) expect(colour(net.parts.get(`keys:${l.id}`)), `${p.meta.id} ${l.id}`).toBe(route.includes(l.id) ? C.route : C.line);
      expect([flat(net.parts.get("user:a")!.position, net.layout.place(from, 2)), flat(net.parts.get("user:b")!.position, net.layout.place(to, 2))]).toEqual([expect.closeTo(0, 9), expect.closeTo(0, 9)]);
    }
  });
  it("moves light along every link that makes key and is up, and none along another", () => {
    const tokyo = presetById("tokyo-2010"), net = buildLayeredNetwork(tokyo, C), photons = () => net.scene.children.filter((o) => o instanceof THREE.Mesh && o.geometry instanceof THREE.SphereGeometry && !o.name) as THREE.Mesh[];
    net.show(REST, 0); const before = photons().map((o) => o.position.clone());
    net.show(REST, 0.1);
    expect(photons().length).toBe(3 * tokyo.links.length);
    photons().forEach((o, i) => { expect(o.visible).toBe(true); expect(o.position.distanceTo(before[i])).toBeGreaterThan(0.1); });
    net.show({ ...REST, making: new Set(["K1-O1"]) }, 0.15);
    expect(photons().filter((o) => o.visible).length).toBe(3);
    net.show({ ...REST, down: new Set(["K1-K2"]), downNodes: new Set(["O1"]) }, 0.2);
    expect(photons().filter((o) => !o.visible).length).toBe(3);
    expect([colour(net.parts.get("light:K1-K2")), colour(net.parts.get("light:K1-O1")), colour(net.parts.get("manager:O1")), colour(net.parts.get("manager:K1"))]).toEqual([C.down, C.light, C.down, C.manager]);
  });
  it("has the key where the map has it, amber where it is in the clear, and hands it up at both ends", () => {
    const vienna = presetById("secoqc-vienna-2008"), net = buildLayeredNetwork(vienna, C), key = net.parts.get("key")!, twin = net.parts.get("key at the other end")!, { place } = net.layout;
    const trace = { relay: { nodes: ["FRM", "ERD", "BRT"], linkIds: ["ERD-FRM", "ERD-BRT"] }, steps: [] } as unknown as Parameters<typeof packetPose>[1], at = (u: number) => packetPose(vienna, trace, u)!, state = { ...REST, ends: ["FRM", "BRT"] as const };
    for (const u of [0.01, 0.2, 0.3, 0.6, 0.8]) {
      const pose = at(u); net.show({ ...state, key: pose }, 0);
      const where = net.layout.onMap(pose.x, pose.y, 1);
      expect(Math.hypot(key.position.x - where.x, key.position.z - where.z), `at ${u}`).toBeLessThan(1e-9);
      expect(twin.visible).toBe(false);
    }
    net.show({ ...state, key: at(0.45) }, 0);   // its stay at ERD
    expect([at(0.45).atNode, colour(key)]).toEqual(["ERD", C.clear]);
    net.show({ ...state, key: at(0.2) }, 0); expect(colour(key)).toBe(C.key);
    const heights = [0.89, 0.95, 0.999].map((u) => { net.show({ ...state, key: at(u) }, 0); expect([at(u).arrived, twin.visible]).toEqual([true, true]); return [key.position.y, twin.position.y]; });
    expect(heights[0][0]).toBeLessThan(heights[1][0]); expect(heights[1][0]).toBeLessThan(heights[2][0]); expect(heights.every(([a, b]) => Math.abs(a - b) < 1e-9)).toBe(true);
    expect(heights[2][0]).toBeCloseTo(place("BRT", 2).y + 0.25, 1);
    expect([key.position.x, twin.position.x]).toEqual([expect.closeTo(place("BRT", 2).x, 9), expect.closeTo(place("FRM", 2).x, 9)]);
    net.show(state, 0); expect([key.visible, twin.visible]).toEqual([false, false]);
  });
  it("fills each store as the map's bar does, and draws none where the run counts none", () => {
    const vienna = presetById("secoqc-vienna-2008"), net = buildLayeredNetwork(vienna, C), store = (id: string) => net.parts.get(`store:${id}`)!, shell = (id: string) => net.parts.get(`shell:${id}`)!;
    net.show({ ...REST, ends: ["FRM", "BRT"], fills: new Map([["ERD-BRT", 0.5], ["ERD-FRM", 1], ["SIE-BRT", 0]]) }, 0);
    expect(store("ERD-BRT").scale.y / store("ERD-FRM").scale.y).toBeCloseTo(0.5, 9);
    // It stands on the link's line, whatever it holds.
    expect(store("ERD-BRT").position.y - store("ERD-BRT").scale.y / 2).toBeCloseTo(store("ERD-FRM").position.y - store("ERD-FRM").scale.y / 2, 9);
    expect([store("SIE-BRT").visible, shell("SIE-BRT").visible, shell("SIE-GUD").visible]).toEqual([false, true, false]);
  });
  it("takes what is down, the route, the stores and the ends from the page's own run", () => {
    const states: ProtocolLabState[] = [];
    const sim = new ProtocolLabSim((s) => states.push(s), { presetId: "tokyo-2010" });
    sim.step();
    sim.injectFailure({ kind: "link", id: "K1-K2", reason: "outage" });
    sim.step();
    const now = states.at(-1)!, s = layeredState(now, null, null);
    expect([...s.down]).toEqual(["K1-K2"]);
    expect(s.route).toEqual(now.route!.linkIds);
    expect(s.route.length).toBeGreaterThan(0);
    expect(s.route).not.toContain("K1-K2");
    expect(s.ends).toEqual([now.demand.from, now.demand.to]);
    // The links that make key are those with a reported rate; MadQCI's run only chooses routes, and none of its links does.
    expect([...s.making]).toEqual(now.accounting === "route-only" ? [] : presetById("tokyo-2010").links.filter((l) => l.rate).map((l) => l.id));
    const madrid = new ProtocolLabSim((x) => states.push(x), { presetId: "madqci-2024" }); madrid.step();
    expect([states.at(-1)!.accounting, layeredState(states.at(-1)!, null, null).making.size]).toEqual(["route-only", 0]);
    expect([...s.fills.keys()]).toEqual(presetById("tokyo-2010").links.map((l) => l.id));
  });
});
