import { useRef, useState, type RefObject } from "react";
import * as THREE from "three";
import ExportToolbar from "./ExportToolbar";
import Scene3dView, { type Scene3d } from "./Scene3dView";
import ScrollRegion from "./ScrollRegion";
import { colors } from "../lib/commonStyles";
import { FIGURE_MIN_PX } from "../lib/layout";
import type { FigureMotion } from "../lib/runMotion";
import type { PacketPose } from "../lib/sim/protocolLab/playback";
import type { TopologyPreset } from "../lib/sim/protocolLab/publishedNetworks";
import { storeFill } from "../lib/sim/protocolLab/view";
import type { ProtocolLabState } from "../lib/sim/protocolLabSim";
import { buildLayeredNetwork, frameCamera, LAYERS, layeredLayout, TURN, turnCamera, type LayeredState } from "../lib/three/layeredNetworkScene";
import { sign } from "../lib/three/sign";
import { canUseWebGl2 } from "../lib/webgl";

const COLOURS = { floor: "#23345f", module: "#4f6bb0", light: "#facc15", manager: "#8ea4dc", line: "#64748b", route: colors.success, store: colors.qkd, key: colors.accent, clear: colors.warn, down: colors.danger };

/** The run's state as the scene takes it, with the key where the map's drawing has it now. */
export function layeredState(state: ProtocolLabState, scaleBits: number | null, key: PacketPose | null): LayeredState {
  return {
    down: new Set(state.links.filter((l) => l.down).map((l) => l.id)), downNodes: new Set(state.down_nodes), making: new Set(state.links.filter((l) => l.makesKey).map((l) => l.id)), route: state.route?.linkIds ?? [],
    fills: new Map(state.links.map((l) => [l.id, storeFill(l, state.accounting, scaleBits)])), ends: [state.demand.from, state.demand.to], key,
  };
}

/** `/protocol-lab`: the network of the map in three layers, following the same run (checklist row 4.4c.51). */
export default function LayeredNetwork3dView({ preset, state, scaleBits, keyAt, redraw, motion, periodMs }: {
  preset: TopologyPreset; state: ProtocolLabState; scaleBits: number | null;
  /** Where the map's drawing has the relayed key, set on every frame. */ keyAt: RefObject<PacketPose | null>;
  /** Changes with what the map shows, so that a paused view follows. */ redraw: string;
  motion: FigureMotion; periodMs: number;
}) {
  const [turn, setTurn] = useState(0), [can] = useState(() => canUseWebGl2()), live = useRef({ state, scaleBits });
  live.current = { state, scaleBits };
  const routeOnly = state.accounting === "route-only", hasStores = state.accounting === "keys" || state.accounting === "stores";
  const make = (): Scene3d => {
    const net = buildLayeredNetwork(preset, COLOURS), camera = new THREE.OrthographicCamera(), { place, floor, gap } = net.layout, up = (p: THREE.Vector3, y: number) => p.add(new THREE.Vector3(0, y, 0));
    for (const n of preset.nodes) net.scene.add(sign(n.label, up(place(n.id, 1), 1.55), 0.62));
    // The Tokyo paper names the systems in this layer; the map has them, with more, for every network.
    if (preset.meta.id === "tokyo-2010") for (const l of preset.links) if (l.system) net.scene.add(sign(l.system, up(place(l.a, 0).lerp(place(l.b, 0), 0.5), 0.75), 0.5, colors.textSec));
    // Each layer's name begins at the front left corner of its floor.
    LAYERS.forEach((name, i) => { const s = sign(name, new THREE.Vector3(-floor[0] / 2, (i - 1) * gap - 0.95, floor[1] / 2), 0.72, colors.textSec); s.center.set(0, 0.5); net.scene.add(s); });
    return {
      scene: net.scene, camera, resized: (w, h) => frameCamera(camera, net.layout, w, h),
      place: (moved, _progress, _stage, turned) => { turnCamera(camera, turned); net.show(layeredState(live.current.state, live.current.scaleBits, keyAt.current), moved); },
    };
  };
  const [wide, high] = layeredLayout(preset).view, seen = turn ? `turned by ${Math.abs(turn)}\u00b0 to the ${turn < 0 ? "left" : "right"}` : "seen from its first side";
  const view = <Scene3dView name="layered-network" shape={high / wide} make={make} turn={turn} redraw={redraw} motion={motion} periodMs={periodMs} stageId={null} ticks={state.last_tick?.tick ?? 0}
    label={`${preset.meta.title} in three layers, ${seen}: below, light between neighbouring nodes; in the middle, the key managers, each link's key store and the relayed key; on top, the two ends that use it. A sketch of the simulation, drawn with three.js.`} />;
  if (!can) return view;
  return (
    <>
      <ScrollRegion aria-label="The network in three layers"><div id="layered-network-view" style={{ minWidth: FIGURE_MIN_PX, maxWidth: 880, background: colors.panelDark, borderRadius: 8 }}>
        <div style={{ textAlign: "center", fontSize: 14, fontWeight: 600, color: colors.warn, padding: "6px 8px 0" }}>Simulation, not the running stack. {preset.meta.title}</div>{view}</div></ScrollRegion>
      <label style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap", fontSize: 12, color: colors.textSec, margin: "6px 0" }}>Turn it
        <input type="range" min={-TURN} max={TURN} step={5} value={turn} onChange={(e) => setTurn(Number(e.target.value))} style={{ flex: "0 1 260px", minWidth: 0 }} />
        <span data-testid="layered-network-turn">{seen}</span>
      </label>
      <ul style={{ fontSize: 12, color: colors.textSec, lineHeight: 1.6, margin: "0 0 8px", paddingLeft: 18 }}>
        <li>Below, a disc is a trusted node and each small box on it a QKD module, one for each link. Light runs only between neighbours. {routeOnly ? "None moves here: this run makes no key and only chooses routes." : "It moves here on the links that make key in this run; which way means nothing."}
          {preset.links.some((l) => l.kind !== "qkd") && " A line in the middle layer without light below it stands for keys taken from a store, with no QKD link."}</li>
        <li>In the middle, a pyramid is a node&apos;s key manager{hasStores ? ", and a tube on a link its key store" : ""}. {routeOnly ? "No key is relayed in this run: the green line is the route chosen."
          : "The key for the two ends is relayed here, from manager to manager along the green route. It turns amber at each manager between them, which has it in the clear."}</li>
        <li>On top are the two ends that use the key. What is down is red in every layer. The three layers are those of the Tokyo network&apos;s paper (arXiv:1103.3566, Fig. 2), whose third is a communication layer; the places are those of the map above.</li>
      </ul>
      <ExportToolbar name={`${preset.meta.id}-layers`} pngTargetSelector="#layered-network-view" hasRunControl />
    </>
  );
}
