import { useEffect, useMemo, useRef, useState } from "react";
import { Link } from "react-router";
import Plot from "react-plotly.js";
import { colors } from "../lib/commonStyles";
import { narrowColumns, useNarrowLayout, usePrefersReducedMotion } from "../lib/layout";
import { PLOT_CONFIG } from "../lib/plotConfig";
import { bb84CsvRows, EMPTY_BB84_RUN, eveOfRound, framesShown, takeRound, type Bb84RunState, type EveSetting } from "../lib/sim/bb84Run";
import { channelOf } from "../lib/sim/bb84RunView";
import { Bb84Engine, type TierTrial, type Bb84Frame } from "../lib/sim/bb84Sim";
import { engineChoiceSummary } from "../lib/sim/engineChoice";
import { BUNDLED_PARAMS, channelFromParams } from "../lib/sim/keyrate";
import { drawSeed, seedFromLocation } from "../lib/sim/runSeed";
import Bb84ClickReplay from "../components/Bb84ClickReplay";
import PolarisationDrift from "../components/PolarisationDrift";
import PolarisationSea from "../components/PolarisationSea";
import PolarisationSphere from "../components/PolarisationSphere";
import PolarisationLook from "../components/PolarisationLook";
import PolarisationSway from "../components/PolarisationSway";
import PolarisationTracking from "../components/PolarisationTracking";
import Bb84RunPanel from "../components/Bb84RunPanel";
import Button from "../components/Button";
import E2eStepLink from "../components/E2eStepLink";
import ExportToolbar from "../components/ExportToolbar";
import PageHeader from "../components/PageHeader";
import { useBb84Block } from "../components/useBb84Block";

/**
 * BB84 Live — the photon-level Monte-Carlo runs CLIENT-SIDE in a Web
 * Worker (or WebGPU compute shader when available), so a public demo puts NO
 * load on the backend. Channel params (η_total, μ, e_d, Y0) come from the
 * editable config defaults; Eve controls reconfigure the engine live.
 *
 * Since 2026-12-13 the page is in the frame of /cv-qkd's run, its
 * continuous-variable counterpart: the same header and banner, Run, Pause, Step
 * and Reset in the same order, and a figure of the run's stages that lights
 * what the latest round computed (components/Bb84RunPanel.tsx). The run starts
 * when Run or Step is pressed, where it used to start with the page. No number
 * an engine computes changed: the engines' rounds are what they were, and a
 * stepped round is the loop's round asked for once (lib/sim/bb84Sim.ts).
 */

/**
 * Offline defaults, which MUST equal `config/qkd_params.yaml`.
 *
 * That file calls itself the single source of truth for every numeric value,
 * and these had drifted from it: 25 km against a configured 10 km, and 1e7
 * against a configured 1e9 pulses per second -- a factor of 100. Since the
 * project recommends static hosting, where /api/sim/params is absent by
 * design, the offline path is a normal way to view this page, and it was
 * simulating a different physical link from every other component.
 *
 * tests/test_frontend_defaults_match_config.py compares these against the YAML
 * and fails on any divergence, because keeping two copies in step by hand is
 * what produced the drift.
 */
const DEFAULT_PARAMS = BUNDLED_PARAMS;

/**
 * Where the intercept slider starts when Eve is switched on. A UI choice, not
 * a configured value: config's `eve.intercept_prob` is 0.0 because the backend
 * simulator runs with Eve off, and starting the slider there would make the
 * Eve toggle visibly do nothing.
 */
const EVE_SLIDER_START = 1.0;

/** Rounds kept for the charts and the exports; `roundsTotal` counts them all. */
const HISTORY_ROUNDS = 60;

/** What the engine badge and the exports name before any round: no engine has run one. */
const NO_ENGINE_YET = "not started";

/** Where the channel's parameters came from, as the files say it. */
const CHANNEL_FROM = { stack: "from the running stack", bundle: "from the page's bundled copy" } as const;

/**
 * The Shor-Preskill BB84 bound, about 11 %. The chart names it only when the
 * configured ceiling IS it: the label said "Shor-Preskill" whatever
 * protocol.qber_threshold_abort was set to. Half a per-mille of tolerance
 * covers the rounding of a hand-entered 0.11.
 */
const SHOR_PRESKILL_QBER = 0.11;
const SHOR_PRESKILL_TOLERANCE = 0.0005;

export default function BB84() {
  // Read once; the URL does not change under the page. Without ?seed= a seed is drawn for the visit and shown, as on
  // /cv-qkd: every engine draws its rounds from it (lib/sim/bb84Sim.ts), so adding it to the address replays them.
  const [pinnedSeed] = useState(() => seedFromLocation());
  const [seed] = useState(() => pinnedSeed ?? drawSeed());
  // null entries are rounds that sifted nothing: no QBER was measured.
  const [qberHistory, setQberHistory] = useState<(number | null)[]>([]);
  /** Rounds since the page loaded; the histories hold the last HISTORY_ROUNDS. */
  const [roundsTotal, setRoundsTotal] = useState(0);
  const [poolHistory, setPoolHistory] = useState<number[]>([]);
  /** The seed each round of the histories was drawn from: roundSeed(seed, round). */
  const [seedHistory, setSeedHistory] = useState<number[]>([]);
  /** The intercept probability each of those rounds was run with, 0 with Eve off. */
  const [eveHistory, setEveHistory] = useState<number[]>([]);
  const [frames, setFrames] = useState<Bb84Frame[]>([]);
  const [eveOn, setEveOn] = useState(false);
  const [eveProb, setEveProb] = useState(EVE_SLIDER_START);
  const [engineName, setEngineName] = useState(NO_ENGINE_YET);
  // null until the engine reports: a 0 here printed "0.0M pulses/s" and
  // `last_qber: 0` before the first round, which read as measurements.
  const [pps, setPps] = useState<number | null>(null);
  const [lastQber, setLastQber] = useState<number | null>(null);
  const [pool, setPool] = useState(0);
  const [tierTrials, setTierTrials] = useState<TierTrial[]>([]);
  const [workerPps, setWorkerPps] = useState<number | null>(null);
  const [qberThreshold, setQberThreshold] = useState(DEFAULT_PARAMS.qberThresholdAbort);
  /** The parameters the engine is configured with: the stack's when its backend answers, else the bundled ones. */
  const [params, setParams] = useState<typeof DEFAULT_PARAMS>(DEFAULT_PARAMS);
  const [channelFrom, setChannelFrom] = useState<keyof typeof CHANNEL_FROM>("bundle");
  /** Whether Run was pressed and Pause, Step or Reset has not been since. */
  const [running, setRunning] = useState(false);
  /** What the run's figure, line and cards are drawn from: the rounds as the engine reported them. */
  const [run, setRun] = useState<Bb84RunState>(EMPTY_BB84_RUN);
  const engineRef = useRef<Bb84Engine | null>(null);
  // What a round is sorted by when it arrives: the ceiling the engine holds and the Eve setting of the moment.
  const abortRef = useRef(DEFAULT_PARAMS.qberThresholdAbort);
  const eveRef = useRef<EveSetting>({ on: false, prob: EVE_SLIDER_START });
  const narrow = useNarrowLayout();
  const reduced = usePrefersReducedMotion();
  const channel = useMemo(() => channelOf(params), [params]);
  const reproducible = pinnedSeed !== null && run.withEve === 0;
  /** One block distilled at the latest round's QBER, from the seed that round was drawn from. */
  const block = useBb84Block(run.last, seedHistory[seedHistory.length - 1]);

  useEffect(() => {
    const eng = new Bb84Engine((u) => {
      setQberHistory((h) => [...h.slice(-(HISTORY_ROUNDS - 1)), u.qber]);
      setPoolHistory((h) => [...h.slice(-(HISTORY_ROUNDS - 1)), u.pool_size]);
      setSeedHistory((h) => [...h.slice(-(HISTORY_ROUNDS - 1)), u.roundSeed]);
      const eve = eveOfRound(eveRef.current);
      setEveHistory((h) => [...h.slice(-(HISTORY_ROUNDS - 1)), eve]);
      setRoundsTotal((n) => n + 1);
      setFrames(u.frames);
      setEngineName(u.engine);
      setPps(u.pulsesPerSec);
      setLastQber(u.qber);
      setPool(u.pool_size);
      setTierTrials(u.tierTrials);
      setWorkerPps(u.workerPulsesPerSec);
      setRun((r) => takeRound(r, u, abortRef.current, eveRef.current));
    }, { seed });
    engineRef.current = eng;
    // Load editable config defaults (falls back to bundled defaults offline).
    (async () => {
      let p = DEFAULT_PARAMS;
      try {
        const r = await fetch("/api/sim/params");
        if (r.ok) {
          const j = await r.json();
          setChannelFrom("stack");
          // Spread first: BB84 only needs the eight channel fields, but
          // BUNDLED_PARAMS now carries all fifteen editable ones for
          // /physics. Rebuilding the object from scratch would drop the
          // others and change its type.
          p = {
            ...p,
            detectorEfficiency: j.physical?.detector_efficiency ?? p.detectorEfficiency,
            fiberAttenuationDbPerKm: j.physical?.fiber_attenuation_db_per_km ?? p.fiberAttenuationDbPerKm,
            linkLengthKm: j.physical?.link_length_km ?? p.linkLengthKm,
            darkCountRateHz: j.physical?.dark_count_rate_hz ?? p.darkCountRateHz,
            pulseRateHz: j.source?.pulse_rate_hz ?? p.pulseRateHz,
            intensitySignalMu: j.source?.intensity_signal_mu ?? p.intensitySignalMu,
            misalignmentErrorEd: j.physical?.misalignment_error_ed ?? p.misalignmentErrorEd,
            qberThresholdAbort: j.protocol?.qber_threshold_abort ?? p.qberThresholdAbort,
          };
        }
      } catch { /* offline → bundled defaults */ }
      setQberThreshold(p.qberThresholdAbort);
      abortRef.current = p.qberThresholdAbort;
      setParams(p);
      const { etaTotal, Y0 } = channelFromParams(p);
      // Eve's setting is the controls', which the reader may have moved while the parameters were on their way.
      eng.setConfig({ etaTotal, Y0, mu: p.intensitySignalMu, eD: p.misalignmentErrorEd,
                      eveOn: eveRef.current.on, eveProb: eveRef.current.prob, qberAbort: p.qberThresholdAbort });
      // No round until Run or Step is pressed, as on /cv-qkd.
    })();
    // Leaving the page ends the engine: its worker, its timers and any tier it adopted.
    return () => eng.dispose();
  }, []);

  function updateEve(on: boolean, prob: number) {
    setEveOn(on); setEveProb(prob);
    eveRef.current = { on, prob };
    engineRef.current?.setConfig({ eveOn: on, eveProb: prob });
  }

  function runIt() { engineRef.current?.start(); setRunning(true); }
  function pauseIt() { engineRef.current?.pause(); setRunning(false); }
  function stepIt() { engineRef.current?.step(); setRunning(false); }
  /** Back to before the first round. The engine in use and the record of the accelerators tried are kept. */
  function resetIt() {
    engineRef.current?.reset();
    setRunning(false);
    setQberHistory([]); setPoolHistory([]); setSeedHistory([]); setEveHistory([]); setRoundsTotal(0); setFrames([]);
    setPps(null); setLastQber(null); setPool(0);
    setRun(EMPTY_BB84_RUN);
  }

  /**
   * Client-side run log. `logProvider`, never `logService`: this page's
   * Monte-Carlo runs entirely in the browser, so the server log says nothing
   * about the run and offering it under "Logs" would hand the user a
   * successful download of an unrelated file.
   */
  function runLog(): string {
    const lines = [
      "# BB84 live simulation run log",
      `# generated:   ${new Date().toISOString()}`,
      `# engine:      ${engineName}`,
      `# seed:        ${seed} (${pinnedSeed !== null ? "pinned by ?seed= in the address" : `drawn for this visit; /bb84?seed=${seed} runs the same rounds`})`,
      `# throughput:  ${pps === null ? "(not reported yet)" : pps.toLocaleString()} pulses/s`,
      `# eve, next:   ${eveOn ? `on, P(intercept)=${eveProb}` : "off"} (each round's own is in the table)`,
      `# channel:     ${JSON.stringify(channel)}, ${CHANNEL_FROM[channelFrom]}`,
      `# abort thr.:  ${qberThreshold}`,
      // The window, and the whole run: the table below is the last rounds
      // only, numbered by their round in the run, not from 0 in the window.
      `# rounds:      last ${qberHistory.length} of ${roundsTotal}`,
      "#",
      "# round\tqber\tpool_size\tround_seed\teve_intercept_probability",
    ];
    const first = roundsTotal - qberHistory.length + 1;
    qberHistory.forEach((q, i) => {
      lines.push(`${first + i}\t${q === null ? "n/a (nothing sifted)" : q.toFixed(6)}\t${poolHistory[i] ?? ""}\t${seedHistory[i] ?? ""}\t${eveHistory[i] ?? ""}`);
    });
    lines.push("#", "# last photon frames (i, a_bit, a_basis, b_basis, b_bit, match)");
    frames.forEach((f) => {
      lines.push(
        `${f.i}\t${f.alice_bit}\t${f.alice_basis}\t${f.bob_basis}\t${f.bob_bit}\t${f.basis_match}`,
      );
    });
    return lines.join("\n") + "\n";
  }

  return (
    <div>
      <PageHeader
        title="BB84 Live (a Monte-Carlo run of BB84, from pulses to a count of key bits)"
        subtitle={<>BB84 with weak coherent pulses and no decoys, pulse by pulse: a run that draws rounds of about a
          million pulses, sifts the clicks, takes each round&apos;s QBER and counts the bits a round would add to a key
          pool, with an intercept-resend eavesdropper to switch on. Its continuous-variable counterpart is the run
          on <Link to="/cv-qkd">/cv-qkd</Link>; one idealised round at a time is
          on <Link to="/qkd-protocols">/qkd-protocols</Link>, and the decoy-state key rate of the same channel
          on <Link to="/physics">/physics</Link>.{" "}
          <E2eStepLink route="/bb84" /></>}
      />

      <div role="note" style={{ border: `1px solid ${colors.warn}`, background: colors.panelDark,
                                 color: colors.textPri, borderRadius: 8, padding: "10px 12px",
                                 fontSize: 13, marginBottom: 12, lineHeight: 1.5 }}>
        <b>Simulation, not measurement.</b> Everything here is a simulation in your browser of the channel model
        described below. Five sections are the exception, from “The same sphere, measured in laid fibre” to “On undersea lines the same setting lasts from an hour to a day”:
        they show three published sets of measurements and calculate with them; the swinging span among them is a model. The run draws each round&apos;s pulses from a pseudo-random generator, sifts the clicks and
        computes the QBER of every sifted bit: no light is sent, no sample is set aside for parameter estimation,
        error correction and privacy amplification are run on one block made at the round&apos;s QBER and not on the
        round&apos;s own bits, and the key store is a count of bits that an illustrative yield fills and a fixed draw
        empties. Nothing physical is measured: the pulses per second, and the rates of the accelerators tried, are the
        speed of this simulation in your browser. None of it is a key rate, a security proof, a prediction for any
        product or network, or a statement of conformance to any standard. The channel&apos;s parameters are the
        running stack&apos;s configured ones when its backend answers and the bundled copies of them when it does not;
        nothing else is read from the stack, and no key from this page reaches it.
      </div>

      {/* This page produced QBER, key-pool and photon-frame data with no way to
          export any of it, while five other routes had a toolbar. */}
      <div style={{ marginBottom: 12 }}>
        <ExportToolbar
          name="bb84"
          hasRunControl
          logProvider={runLog}
          jsonProvider={() => ({
            simulation: "a Monte-Carlo of BB84 in the browser: nothing is measured but the speed of the simulation, and the pool is a count of bits",
            channel,
            channel_from: channelFrom,
            engine: engineName,
            pulses_per_sec: pps,
            // Which accelerators were benchmarked and what they scored. The
            // export is the citable artefact, so "the CPU won" has to be
            // recoverable from it and not only from the screen.
            accelerator_trials: tierTrials,
            worker_pulses_per_sec: workerPps,
            // The controls' setting, which the next round takes. Until 2026-12-30 it stood alone here as `eve`, so rounds
            // run without her were saved as rounds with her once the box was ticked.
            eve_for_the_next_round: { enabled: eveOn, intercept_probability: eveProb },
            eve_history: eveHistory,
            qber_threshold_abort: qberThreshold,
            last_qber: lastQber,
            pool_size: pool,
            rounds_total: roundsTotal,
            qber_history: qberHistory,
            pool_history: poolHistory,
            frames,
            // The run's seed, whether the address pinned it, and the seed of each round of the histories. Every
            // engine draws round i from roundSeed(seed, i) alone, so `reproducible` -- this address gives these
            // rounds again on the same engine -- is true when the address pinned the seed and no round was run with Eve.
            seed,
            seed_pinned: pinnedSeed !== null,
            reproducible,
            round_seeds: seedHistory,
            // The block distilled for the latest round, with the round it was made for; null when there is none.
            distilled_block: block?.ok ? { round: block.round, ...block.block } : null,
          })}
          csvProvider={() => bb84CsvRows({ qber: qberHistory, pool: poolHistory, seeds: seedHistory, eve: eveHistory }, roundsTotal)}
        />
      </div>

      {/* The channel this page samples, stated. Until 2026-12-12 the four
          engines clicked with eta + Y0, leaving mu out, and gave a dark count
          Alice's bit; they now sample docs/keyrate.md's gain and error rate. */}
      <p style={{ color: "#9aa9d8", fontSize: 12, maxWidth: 760, margin: "0 0 12px" }}>
        This Monte-Carlo samples the <b>weak-coherent channel</b> of{" "}
        <code>docs/keyrate.md</code> that <code>/physics</code> computes: a pulse of mean
        photon number &mu; clicks with probability Q<sub>&mu;</sub> = Y<sub>0</sub> + 1
        &minus; e<sup>&minus;&eta;&mu;</sup>. A signal click carries Alice&apos;s bit with
        misalignment error e<sub>d</sub>; a background click (Y<sub>0</sub>) gives Bob a
        random bit, so dark counts are wrong half the time and the QBER rises with
        distance. Every pulse is the signal intensity: no decoy pulses are sent, the
        photon number of a pulse is not drawn, and Eve&apos;s intercept-resend acts on
        signal clicks alone.
      </p>

      <Bb84RunPanel
        channel={channel} eve={{ on: eveOn, prob: eveProb }} run={run} block={block} running={running} seed={seed} pinned={pinnedSeed !== null}
        narrow={narrow} reducedMotion={reduced}
        controls={<>
          <Button onClick={runIt} disabled={running}>▶ Run</Button>
          <Button variant="secondary" onClick={pauseIt} disabled={!running}>⏸ Pause</Button>
          <Button variant="secondary" onClick={stepIt} disabled={running} title="Run one round and stop">⏭ Step</Button>
          <Button variant="ghost" onClick={resetIt} disabled={roundsTotal === 0 && !running}
                  title="Back to before the first round: the charts, the round count and the pool's count start again">⏹ Reset</Button>
        </>}
        settings={<>
      {/* Controls */}
      <div style={{ display: "flex", gap: 12, alignItems: "center", marginBottom: 16, flexWrap: "wrap" }}>
        <label style={{ fontSize: 13 }}>
          <input type="checkbox" checked={eveOn}
                 onChange={(e) => updateEve(e.target.checked, eveProb)} />
          {" "}Enable Eve (intercept-resend)
        </label>
        <label style={{ fontSize: 13 }}>
          P(intercept) {eveProb.toFixed(2)}{" "}
          <input type="range" min={0} max={1} step={0.05} value={eveProb}
                 onChange={(e) => updateEve(eveOn, parseFloat(e.target.value))} />
        </label>
        <span style={{ fontSize: 11, color: "#3ddc84", border: "1px solid #1d4030",
                        borderRadius: 10, padding: "2px 10px" }}
              title={engineChoiceSummary(tierTrials, workerPps)}>
          ⚡ {engineName} · {pps === null ? "—" : `${(pps / 1e6).toFixed(1)}M`} pulses/s
        </span>
      </div>

      {/*
        Which accelerators were tried, and what they scored.

        This was measured and then discarded to `console.info`, so the badge
        above read `Worker (CPU)` and a reader concluded the WebGPU compute
        shader did not exist. It does; on the demo host it benchmarked
        33-50 M/s against the CPU worker's 42-61 M/s and correctly lost. That
        is a result worth showing -- "we tried the GPU and the CPU was faster"
        is a different statement from "there is no GPU path", and only one of
        them is true here.
      */}
      {tierTrials.length > 0 && (
        <div style={{ fontSize: 11, color: "#6b7796", marginBottom: 12 }}>
          Accelerator selection (measured in your browser
          {workerPps !== null && `, CPU worker ${(workerPps / 1e6).toFixed(1)}M/s`}):{" "}
          {tierTrials.map((t, i) => (
            <span key={`${t.tier}-${i}`}>
              {i > 0 && " · "}
              <b style={{ color: t.adopted ? "#3ddc84" : "#8d9ac4" }}>{t.tier}</b>{" "}
              {t.pulsesPerSec !== null
                ? `${(t.pulsesPerSec / 1e6).toFixed(1)}M/s ${t.adopted ? "— adopted" : "— slower, not adopted"}`
                : `— ${t.error ?? "no result"}`}
            </span>
          ))}
        </div>
      )}
        </>}
      />

      {/* Plots. Side by side from 768px up; one column below it (lib/layout.ts).
          At 375px each chart card got half of a 343px column, about 164px, and
          the QBER chart's title took four lines above a plot that narrow. */}
      <div style={{ display: "grid", gridTemplateColumns: narrowColumns(narrow, "1fr 1fr"), gap: 16 }}>
        <ChartCard title={`QBER (last ${HISTORY_ROUNDS} rounds; gaps are rounds that sifted nothing)`}>
          <Plot
            data={[{ y: qberHistory, type: "scatter", mode: "lines+markers", line: { color: "#ff5e7e" } }]}
            layout={{
              ...plotLayout, height: 240,
              yaxis: { range: [0, 0.5], color: "#9aa9d8" },
              shapes: [{
                type: "line", x0: 0, x1: 1, xref: "paper",
                y0: qberThreshold, y1: qberThreshold,
                line: { dash: "dash", color: "#888" },
              }],
              annotations: [{
                xref: "paper", x: 1, xanchor: "right",
                y: qberThreshold, yanchor: "bottom", showarrow: false,
                // "hard abort ceiling", not "abort threshold". Crossing this line
                // aborts, but staying under it does NOT mean a round is accepted:
                // the backend also requires a positive modelled key rate, which
                // vanishes at QBER 1.505 % (Lim finite-key, N = 1e9) -- far below.
                // config/qkd_params.yaml states this; the chart did not, so a
                // reader watching Eve push QBER to 0.257 with nothing happening
                // had no way to know which of the two conditions this line is.
                //
                // Two lines below 768px. On one line the label is 283px of 10px
                // text, anchored at the right edge; a 262px chart at 320px has a
                // 212px plot area, so its start ("hard ab...") was cut off at
                // the chart's left edge. On two lines it is 170px wide.
                text: `hard abort ceiling ${(qberThreshold * 100).toFixed(1)} %`
                  + (narrow ? "<br>" : " ") + "("
                  + (Math.abs(qberThreshold - SHOR_PRESKILL_QBER) < SHOR_PRESKILL_TOLERANCE ? "Shor-Preskill; " : "")
                  + "not the accept criterion)",
                font: { color: "#9aa9d8", size: 10 },
              }],
            }}
            config={PLOT_CONFIG}
            useResizeHandler
            style={{ width: "100%" }}
          />
        </ChartCard>
        <ChartCard title="Key pool (bits)">
          <Plot
            data={[{ y: poolHistory, type: "scatter", mode: "lines", line: { color: "#3ddc84" }, fill: "tozeroy" }]}
            layout={{ ...plotLayout, height: 240, yaxis: { color: "#9aa9d8" } }}
            config={PLOT_CONFIG}
            useResizeHandler
            style={{ width: "100%" }}
          />
        </ChartCard>
      </div>

      <Bb84ClickReplay frames={frames} rounds={roundsTotal} running={running} narrow={narrow} />
      <PolarisationSphere channelError={params.misalignmentErrorEd} />
      <PolarisationDrift channelError={params.misalignmentErrorEd} />
      <PolarisationTracking params={params} />
      <PolarisationSway />
      <PolarisationLook />
      <PolarisationSea />

      {/* Frames + stats. One column below 768px (lib/layout.ts). This row is
          what scrolled the page sideways at 375px, by 82px: a bare `1fr` track
          is minmax(auto, 1fr), so the stats card's <pre> widened its column to
          the longest JSON line and pushed the whole page past the screen. */}
      <div style={{ display: "grid", gridTemplateColumns: narrowColumns(narrow, "1fr 1fr"), gap: 16, marginTop: 16 }}>
        <ChartCard title="Sample photon frames">
          {/* Scrolls inside its card if six columns ever outgrow it, rather
              than widening the page. At 1280px it fits and does not scroll. */}
          <div style={{ overflowX: "auto", maxWidth: "100%" }}>
            <table style={{ width: "100%", fontSize: 12, color: "#d8e1ff" }}>
              <thead>
                <tr style={{ color: "#6b7796" }}>
                  <th>#</th><th>A bit</th><th>A basis</th><th>B basis</th><th>B bit</th><th>Match</th>
                </tr>
              </thead>
              <tbody>
                {framesShown(frames).map((f) => (
                  <tr key={f.i} style={{ background: f.basis_match ? "transparent" : "#1a1124" }}>
                    <td>{f.i}</td>
                    <td>{f.alice_bit}</td>
                    <td>{f.alice_basis === 0 ? "+" : "x"}</td>
                    <td>{f.bob_basis === 0 ? "+" : "x"}</td>
                    <td style={{ color: f.alice_bit !== f.bob_bit && f.basis_match ? "#ff5e7e" : "#d8e1ff" }}>{f.bob_bit}</td>
                    <td>{f.basis_match ? "✓" : "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </ChartCard>
        <ChartCard title="Live engine stats (client-side)">
          {/* overflowX: a JSON line longer than the card (a pinned seed, a long
              engine name) scrolls inside the <pre>; nothing is wrapped, so each
              line still reads as one key and its value. */}
          <pre style={{ margin: 0, fontSize: 12, lineHeight: 1.5, color: "#cbd6f5",
                        overflowX: "auto", maxWidth: "100%" }}>
{JSON.stringify({
  engine: engineName,
  // The seed every engine draws the rounds from, pinned or drawn for the visit. `reproducible` says whether this
  // address gives these rounds again: true only when ?seed= pinned the seed and none was run with Eve. Until 2026-12-14
  // it was printed for a pinned run on every engine while only the WASM kernel drew from the seed.
  seed,
  seed_pinned: pinnedSeed !== null,
  reproducible,
  pulses_per_sec: pps,
  last_qber: lastQber === null ? null : Number(lastQber.toFixed(4)),
  key_pool_bits: pool,
  rounds: roundsTotal,
  eve: eveOn ? `on (p=${eveProb.toFixed(2)})` : "off",
}, null, 2)}
          </pre>
        </ChartCard>
      </div>
    </div>
  );
}

function ChartCard({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    // minWidth: 0, at every width. A bare `1fr` track is minmax(auto, 1fr), so
    // a chart still drawn at the previous column's width held its card, and
    // the column, open; Plotly then re-measured a container its own <svg> was
    // propping and kept that width. Measured on 2026-09-26 with `autosize` on
    // and without this line, loading at 1280px, going to 375px and back: the
    // charts settled at 590px in 616px cards and the page scrolled 220px
    // sideways. With it they return to 464px. On a load at 768px or 1280px
    // every card's content is narrower than its column, so this changes nothing.
    <div style={{ background: "#0d1320", border: "1px solid #1d2741", borderRadius: 8, padding: 12,
                  minWidth: 0 }}>
      <h3 style={{ margin: "0 0 8px 0", fontSize: 14, color: "#9aa9d8" }}>{title}</h3>
      {children}
    </div>
  );
}

/**
 * `autosize`, with `useResizeHandler` on each <Plot>. Without them Plotly reads
 * its container's width on the first draw and keeps it. The charts are one
 * column below 768px and two above it (lib/layout.ts), so a phone turned to
 * landscape, or a window resized across the breakpoint, left each chart at
 * the old column's width. With `autosize` every redraw (one per round here)
 * re-reads the container, and the resize handler covers a resize while no
 * round arrives. The first draw is unchanged: it already took the
 * container's width, 464px at 1280px and 317px at 375px.
 */
const plotLayout: any = {
  autosize: true,
  paper_bgcolor: "transparent", plot_bgcolor: "transparent",
  margin: { l: 40, r: 10, t: 10, b: 30 },
  font: { color: "#9aa9d8" },
};
