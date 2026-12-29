import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router";
import ExportToolbar from "../components/ExportToolbar";
import IkeMessagesPanel from "../components/IkeMessagesPanel";
import KPI from "../components/KPI";
import PageHeader from "../components/PageHeader";
import Panel from "../components/Panel";
import RotationSvg from "../components/RotationSvg";
import ScrollRegion from "../components/ScrollRegion";
import ReplayControls from "../components/replay/ReplayControls";
import { useReplay } from "../components/replay/useReplay";
import { cell, colors } from "../lib/commonStyles";
import { narrowColumns, useNarrowLayout, usePrefersReducedMotion, FIGURE_MIN_PX } from "../lib/layout";
import { ACTORS, atTime, IKE_PUBLISHED, LANES, MEASURED, oneRotationCsv, replaySteps, rotation, rotationCsv, withDelay, type RotationLane, type RotationStep } from "../lib/rotation/rotation";
import DELAYED from "../lib/rotation/rotationWithDelay.json";
import { useLatestRotation, withLatest } from "../lib/rotation/useLatestRotation";

const text = { fontSize: 13, color: colors.textSec, lineHeight: 1.6, maxWidth: 860 };
const name = (id?: string) => ACTORS.find((a) => a.id === id)?.name;
/** The least width the figure is drawn at: its 12 px text is then 9.5 px. */
/** One way between the sites, in milliseconds; light takes about 4.9 microseconds for a kilometre of fibre. */
const DELAYS: readonly [number, string][] = [[0, "none, as measured"], [0.5, "0.5 ms, about 100 km of fibre"], [5, "5 ms, about 1,000 km"], [10, "10 ms"], [20, "20 ms"]];

/** When the last step was over on a stack with a real delay on its link, and when it should have been. */
const slowed = (lane: RotationLane, end: RotationStep) => {
  const ms = DELAYED.runs.map((r) => (r[lane].ms as Record<string, number>)[end.id]);
  return { base: ms[0], measured: ms.slice(1), calculated: DELAYED.runs.slice(1).map((r) => ms[0] + end.oneWays * r.oneWayMs), delays: DELAYED.runs.slice(1).map((r) => r.oneWayMs) };
};
const list = (v: number[], digits = 0) => `${v.slice(0, -1).map((x) => x.toFixed(digits)).join(", ")} and ${v.at(-1)!.toFixed(digits)}`;
const Paper = ({ id }: { id: string }) => <a href={`https://arxiv.org/abs/${id}`} target="_blank" rel="noreferrer" style={{ color: colors.accent }}>arXiv:{id}</a>;
const ipsecStep = (id: string) => rotation("ipsec").steps.find((s) => s.id === id)!;

/** `/?tab=rotation`: one key rotation of each lane, as the running stack does it, from times read in its logs. */
export default function KeyRotation() {
  const [lane, setLane] = useState<RotationLane>("ipsec");
  const narrow = useNarrowLayout();
  const [delay, setDelay] = useState(0);
  const [live, setLive] = useState(false);
  const { got, failed } = useLatestRotation(lane, live);
  const latest = useMemo(() => (live && got ? withLatest(rotation(lane).steps, got) : null), [live, got, lane]);
  /** The rotation shown is the running stack's latest one, and not the recorded medians. */
  const at_ms = Array.isArray(latest) ? got!.at_ms : null;
  const { rotations, steps } = useMemo(() => {
    const r = rotation(lane);
    return { ...r, steps: Array.isArray(latest) ? latest : withDelay(r.steps, delay) };
  }, [lane, delay, latest]);
  const replayed = useMemo(() => replaySteps(steps), [steps]);
  const { state, dispatch, stepMs, setStepMs } = useReplay(replayed);
  const still = usePrefersReducedMotion();
  // Each new rotation plays once, as it is seen.
  useEffect(() => { if (at_ms !== null && !still) dispatch({ type: "play" }); }, [at_ms, still, dispatch]);
  const clock = at_ms === null ? "" : new Date(at_ms).toLocaleTimeString("en-GB");
  const at = (id: string) => steps.find((s) => s.id === id)!;
  const end = lane === "ipsec" ? at("up") : at("set-a");
  const real = slowed(lane, end);
  const bytes = steps.reduce((n, s) => n + (s.bytes ?? 0), 0);
  const title = LANES.find((l) => l.id === lane)!.title;
  const log = () => [
    at_ms === null ? `# One key rotation, ${title}: medians of ${rotations} rotations, read from the running stack's logs on ${MEASURED.on}`
      : `# One key rotation, ${title}: the running stack's rotation of ${new Date(at_ms).toISOString()}, read from its logs`,
    `# ${at_ms === null ? `arnika ${MEASURED.arnika}, strongSwan ${MEASURED.strongswan}; ` : ""}zero is the moment Alice sends the key_ID; both nodes on one host`,
    ...(delay && at_ms === null ? [`# calculated: ${delay} ms added for each message between Alice and Bob`] : []),
    ...steps.map((s, i) => `${String(i + 1).padStart(2)}  ${atTime(s.ms).padStart(9)}  ${at_ms === null ? `(${s.p05} to ${s.p95} ms)  ` : ""}${s.title}${s.bytes ? ` [${s.bytes} bytes]` : ""}`), "",
  ].join("\n");

  return (
    <div>
      <PageHeader title="Key rotation" subtitle={<>
        Every 30 seconds each lane gets a new key. This is one such rotation, step by step, with the times the running stack
        took: {at_ms === null ? <>medians of {rotations} rotations, read from its logs on {MEASURED.on}. It is a recording, not a live view.</>
          : <>its latest one, of {clock} on your clock, read from its logs. The next one is played when it is there.</>}</>} />
      <div style={{ marginBottom: 12 }}>
        <ExportToolbar name={`key-rotation-${lane}${at_ms !== null ? "-latest" : delay ? `-with-${delay}-ms` : ""}`} pngTargetSelector="#rotation-svg" logProvider={log}
                       jsonProvider={() => (at_ms === null ? { lane, ...MEASURED, rotations, addedOneWayMs: delay, steps } : { lane, rotationAt: new Date(at_ms).toISOString(), steps: steps.map(({ p05: _p05, p95: _p95, ...s }) => s) })}
                       csvProvider={() => (at_ms === null ? rotationCsv(lane, steps, delay) : oneRotationCsv(lane, steps, new Date(at_ms).toISOString()))} />
      </div>
      <fieldset style={{ border: "none", padding: 0, margin: "0 0 12px", display: "flex", gap: 14, flexWrap: "wrap", fontSize: 13, color: colors.textPri }}>
        <legend style={{ float: "left", padding: 0, marginRight: 14, color: colors.textSec }}>Lane</legend>
        {LANES.map((l) => (
          <label key={l.id}><input type="radio" name="rotation-lane" checked={lane === l.id} onChange={() => setLane(l.id)} /> {l.title}</label>
        ))}
        <label><input type="checkbox" checked={live} onChange={(e) => setLive(e.target.checked)} /> the running stack&apos;s latest rotation</label>
        <label style={{ opacity: live ? 0.6 : 1 }}>Delay between the sites, one way{" "}
          <select value={delay} disabled={live} onChange={(e) => setDelay(Number(e.target.value))}>{DELAYS.map(([ms, label]) => <option key={ms} value={ms}>{label}</option>)}</select>
        </label>
      </fieldset>
      {live && at_ms === null && (
        <p role="status" style={{ ...text, color: failed || latest ? colors.warn : colors.textSec, margin: "0 0 12px" }}>
          {failed ? `Not observed: GET /api/vpn/last-rotation failed (${failed}).` : typeof latest === "string" ? `Not observed: ${latest}.` : "Asking for the latest rotation."}
          {" "}Below are the recorded medians.
        </p>
      )}
      <div style={{ display: "grid", gridTemplateColumns: narrowColumns(narrow, "repeat(3, 1fr)"), gap: 12, marginBottom: 12 }}>
        <KPI label={lane === "ipsec" ? "From the key_ID to a tunnel on the new key" : "From the key_ID to the new preshared key on both ends"}
             value={`${end.ms.toFixed(1)} ms`} note={at_ms !== null ? `in the rotation of ${clock}` : delay ? `calculated: the measured ${(end.ms - end.oneWays * delay).toFixed(1)} ms and ${end.oneWays} messages at ${delay} ms`
               : `5th to 95th percentile: ${end.p05.toFixed(1)} to ${end.p95.toFixed(1)} ms`} />
        <KPI label="Alice's request to her KME" value={`${(at("got").ms - at("ask").ms).toFixed(1)} ms`}
             note={`${at_ms === null ? "difference of the medians; " : ""}the KME hands out a key it already holds`} />
        <KPI label="IKE packets" value={bytes ? `${bytes.toLocaleString("en")} bytes` : "none"}
             note={bytes ? "six messages, ML-KEM-768 in two of them" : "WireGuard is not told to do a handshake; its next one takes the new key"} />
      </div>
      <Panel title={`One rotation: ${title}${at_ms !== null ? `, ${clock}` : delay ? `, with ${delay} ms between the sites` : ""}`}>
        <ReplayControls steps={replayed} state={state} dispatch={dispatch} stepMs={stepMs} setStepMs={setStepMs} what="the rotation" />
        <ScrollRegion aria-label="Key rotation figure">
          <div style={{ minWidth: FIGURE_MIN_PX }}>
            <RotationSvg id="rotation-svg" title={`One key rotation of the ${title} lane in ${steps.length} steps; the table below has the same steps`}
                         steps={steps} cursor={state.cursor}
                         note={at_ms !== null ? { text: `the running stack, ${new Date(at_ms).toLocaleString("en-GB")}`, colour: colors.success }
                           : delay ? { text: `median, and ${delay} ms for each message between Alice and Bob (calculated)`, colour: colors.warn }
                             : { text: `medians of ${rotations} rotations, ${MEASURED.on}`, colour: colors.textSec }} />
          </div>
        </ScrollRegion>
        <p style={{ ...text, fontSize: 12 }}>
          The thick bar on a node&apos;s line is the key its end holds: grey, above, the last one; green, below, the new one. Between Alice&apos;s request
          and the key_ID, arnika waits for the next full second.{" "}
          {lane === "ipsec"
            ? "The old tunnel is deleted only when the new one is up, so there is always one that carries traffic."
            : "A tunnel that is up keeps its session keys until WireGuard's next handshake, about two minutes after the last one; the new preshared key goes into that one."}
        </p>
      </Panel>
      <Panel title="The steps and their times" style={{ marginTop: 12 }}>
        <ScrollRegion aria-label="Steps of the rotation">
          <table style={{ borderCollapse: "collapse", width: "100%", minWidth: 620, fontSize: 12 }}>
            <thead><tr>{["#", "Step", "Who", at_ms !== null ? "Time" : delay ? "Median and delay" : "Median", ...(at_ms === null ? ["5th to 95th percentile"] : []), "Bytes"].map((h) => (
              <th key={h} scope="col" style={{ ...cell, textAlign: "left", color: colors.textPri }}>{h}</th>))}</tr></thead>
            <tbody>
              {steps.map((s, i) => (
                <tr key={s.id} style={{ background: i === state.cursor ? colors.active : undefined }}>
                  <td style={cell}>{i + 1}</td>
                  <td style={cell}>{s.title}</td>
                  <td style={cell}>{s.from ? `${name(s.from)} to ${name(s.to)}` : name(s.at)}</td>
                  <td style={{ ...cell, whiteSpace: "nowrap" }}>{atTime(s.ms)}</td>
                  {at_ms === null && <td style={{ ...cell, whiteSpace: "nowrap" }}>{atTime(s.p05)} to {atTime(s.p95)}</td>}
                  <td style={cell}>{s.bytes?.toLocaleString("en") ?? ""}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </ScrollRegion>
      </Panel>
      {lane === "ipsec" && <IkeMessagesPanel narrow={narrow} />}
      <Panel title="Beside other groups' measurements" style={{ marginTop: 12 }}>
        <ScrollRegion aria-label="Other groups' measurements">
          <table style={{ borderCollapse: "collapse", width: "100%", minWidth: 620, fontSize: 12 }}>
            <thead><tr>{["What", "Here", "Published"].map((h) => (
              <th key={h} scope="col" style={{ ...cell, textAlign: "left", color: colors.textPri }}>{h}</th>))}</tr></thead>
            <tbody>
              <tr>
                <td style={cell}>A key request to a KME</td>
                <td style={cell}>{(ipsecStep("got").ms - ipsecStep("ask").ms).toFixed(1)} ms, for a simulated key it already holds</td>
                <td style={cell}>With real QKD devices: medians of 103 to 141 ms at six nodes in Spain, and 497 and 704 ms at the ends of a 120 km
                  link (<Paper id="2604.20376v2" />, Table IV); 20 or 250 ms, by vendor, in another network (<Paper id="2607.12765v1" />, section 6)</td>
              </tr>
              <tr>
                <td style={cell}>An IKEv2 handshake with ECP-256 and ML-KEM-768</td>
                <td style={cell}>{(ipsecStep("up").ms - ipsecStep("init-1").ms).toFixed(1)} ms, authenticated with a preshared key and a PPK</td>
                <td style={cell}>{IKE_PUBLISHED.ms[0]} ms, authenticated with ML-DSA-44 certificates (<Paper id={IKE_PUBLISHED.arxiv} />, {IKE_PUBLISHED.where})</td>
              </tr>
              <tr>
                <td style={cell}>What 1 ms of delay in one direction adds to it</td>
                <td style={cell}>3 ms: one message of each of its three round trips</td>
                <td style={cell}>{IKE_PUBLISHED.delayMs.slice(1).map((d, i) => ((IKE_PUBLISHED.ms[i + 1] - IKE_PUBLISHED.ms[0]) / d).toFixed(1)).join(", ")} ms,
                  at delays of {IKE_PUBLISHED.delayMs.slice(1).join(", ")} ms (the same table)</td>
              </tr>
            </tbody>
          </table>
        </ScrollRegion>
        <p style={{ ...text, fontSize: 12, marginBottom: 0 }}>Other machines, networks and software: the first two rows show the size of things, not which is better.</p>
      </Panel>
      <Panel title="How it was measured, and what it does not say" style={{ marginTop: 12 }}>
        <div style={text}>
          <p style={{ marginTop: 0 }}>
            <code>tools/rotation_timeline.py</code> finds these steps in the logs of the two nodes of each lane. The times are the ones at
            which Docker received the lines. Zero is the moment Alice sends the key_ID. In CI the same program reads a stack that was just
            started and fails if a step is missing or comes in another order. For the latest rotation the stack runs it on
            its own logs, and only the names of the steps, their times and the packet sizes leave the service that reads them.
          </p>
          <p>
            Both nodes and both KMEs run on one host, so the network adds almost nothing here. The delay you can choose above is
            calculated: each message that has to cross between the sites adds it once, {at("set-a").oneWays} of them until both ends have the
            new {lane === "ipsec" ? <>PPK and {end.oneWays} until the tunnel is up</> : "preshared key"}; each KME stays beside its node. Checked on
            another machine, with a real delay of {list(real.delays)} ms each way: {list(real.measured, 1)} ms, where the calculation from
            its {real.base.toFixed(1)} ms without delay gives {list(real.calculated, 1)}.
          </p>
          <p>
            The quantum layer is a simulation; how long it takes to make a key is on{" "}
            <Link to="/?tab=rounds">KME rounds</Link>. The PQC-HPKE key that is mixed in comes from a separate exchange between the two
            arnikas every 30 seconds, which is not drawn. The WireGuard lane&apos;s inner tunnel, wg1, is keyed by Rosenpass and has no part in this.
          </p>
          <p style={{ marginBottom: 0 }}>
            The same steps as a simulation you can stop and break: <Link to="/e2e">Quantum-Secure E2E</Link>. The state of the lanes now:{" "}
            <Link to="/vpn">VPN Protocols</Link>.
          </p>
        </div>
      </Panel>
    </div>
  );
}
