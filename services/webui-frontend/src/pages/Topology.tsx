import { useEffect, useState } from "react";
import { Link } from "react-router";
import { getTopology, type Topo } from "../api";
import ExportToolbar from "../components/ExportToolbar";
import ScrollRegion from "../components/ScrollRegion";
import SiteFigure, { PART_OF, missingFrom } from "../components/SiteFigure";
import ReplayControls from "../components/replay/ReplayControls";
import { useReplay } from "../components/replay/useReplay";
import { replayLog } from "../lib/replay/replay";
import { colors } from "../lib/commonStyles";
import { SITE_STEPS } from "../lib/figures/siteSteps";
import { FIGURE_MIN_PX } from "../lib/layout";

/** `/`, tab Topology: the running stack as `/api/topology` gives it, on the figure of the standard whose interface it uses (checklist row 4.1.6). */
export default function Topology() {
  const [topo, setTopo] = useState<Topo | null>(null);
  // Null while the request is in flight, a string once it has failed: a backend that is down must not look like a slow one.
  const [failed, setFailed] = useState<string | null>(null);
  const { state, dispatch, stepMs, setStepMs } = useReplay(SITE_STEPS);
  useEffect(() => {
    getTopology().then((t) => {
      const gone = missingFrom(t);
      if (gone.length) throw new Error(`the answer has no ${gone.join(", ")}`);
      setTopo(t);
    }).catch((e) => setFailed(String(e?.message ?? e)));
  }, []);

  if (failed) {
    return (
      <div>
        <h2 style={{ marginTop: 0 }}>Network Topology</h2>
        <p style={{ color: "#e0777d" }}>
          Topology not observed — <code>GET /api/topology</code> failed: {failed}
        </p>
        <p style={{ color: "#9aa9d8", fontSize: 13 }}>
          This page reports the running stack, so there is nothing to draw
          client-side. An invented four-node graph would look exactly like a
          measured one, which is the failure this page must not have. See
          <code> docs/deployment-economics.md</code> for which routes survive
          without a backend.
        </p>
      </div>
    );
  }
  if (!topo) return <div>Loading…</div>;
  const elsewhere = topo.nodes.filter((n) => !PART_OF[n.id]);

  return (
    <div>
      <h2 style={{ marginTop: 0 }}>Network Topology</h2>
      <p style={{ color: "#9aa9d8" }}>
        The WireGuard lane, on Fig. 2 of <a href="https://www.etsi.org/deliver/etsi_gs/QKD/001_099/014/01.01.01_60/gs_qkd014v010101p.pdf" target="_blank" rel="noreferrer" style={{ color: colors.accent }}>ETSI
        GS QKD 014</a>, redrawn: at each site an application (SAE) above its key management entity (KME). The second line in each box and the words on the lines between the sites are what <code>/api/topology</code> answers: a fixed list, without the relay of the multi-hop profile. The three
        steps are the standard&apos;s, replayed here, not observed; <Link to="/?tab=rotation" style={{ color: colors.accent }}>Key rotation</Link> has them as the stack took them.
      </p>
      <ReplayControls steps={SITE_STEPS} state={state} dispatch={dispatch} stepMs={stepMs} setStepMs={setStepMs} what="the key delivery" />
      <ScrollRegion aria-label="The topology, drawn">
        <div style={{ maxWidth: 1000, minWidth: FIGURE_MIN_PX, margin: "0 auto 10px" }}>
          <SiteFigure id="topology-svg" topo={topo} lights={state.cursor < 0 ? [] : SITE_STEPS[state.cursor].lights} playing={state.playing} />
        </div>
      </ScrollRegion>
      {elsewhere.length > 0 && <p style={{ color: colors.warn, fontSize: 13 }}>Not in the figure: {elsewhere.map((n) => n.label).join(", ")}.</p>}
      <ExportToolbar name="topology" logProvider={() => replayLog("the key delivery", SITE_STEPS, state)} pngTargetSelector="#topology-svg" jsonProvider={() => ({ topology: topo })} />
      <p style={{ color: "#9aa9d8", fontSize: 13 }}>
        Two tunnels join Alice and Bob: wg0, and inside it wg1. The standard draws one network between the applications and leaves what runs over it to them. The key that ML-KEM adds
        to the QKD key is not in the standard&apos;s figure; <Link to="/e2e" style={{ color: colors.accent }}>/e2e</Link> has it.
      </p>
    </div>
  );
}
