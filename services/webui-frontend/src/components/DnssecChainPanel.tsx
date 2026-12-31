import { useMemo, useRef, useState } from "react";
import Button from "./Button";
import DnssecChainFigure, { DNSSEC_CHAIN_SVG_ID } from "./DnssecChainFigure";
import ExportToolbar from "./ExportToolbar";
import Panel from "./Panel";
import ScrollRegion from "./ScrollRegion";
import ReplayControls from "./replay/ReplayControls";
import { useReplay } from "./replay/useReplay";
import { replayLog } from "../lib/replay/replay";
import { colors } from "../lib/commonStyles";
import { ALGORITHM_NUMBERS, atOnce, type AlgorithmNumber } from "../lib/dnssec/algorithms";
import { algorithmName, CHAIN_BREAKS, CHAIN_ZONES, chainSteps, makeChain, type ChainBreakId } from "../lib/dnssec/chain";

const random = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const text = { fontSize: 12, color: colors.textSec, lineHeight: 1.6, margin: "0 0 8px" } as const;
const field = { fontSize: 12, color: colors.textSec, display: "flex", gap: 6, alignItems: "center", flexWrap: "wrap", minWidth: 0 } as const;
const now = () => Math.floor(Date.now() / 1000);
const FIRST: AlgorithmNumber[] = [13, 13, 18];

/** /dnssec's "The chain of trust": three zones signed in the tab and followed from a trust anchor to an answer (checklist row 4.4j.16). */
export default function DnssecChainPanel() {
  const [algorithms, setAlgorithms] = useState(FIRST);
  const [broken, setBroken] = useState<ChainBreakId | undefined>();
  // The chain on show with what it was made from: the selects are ahead of it while RSA keys are being made.
  const [{ chain, from }, setMade] = useState(() => ({ chain: atOnce(makeChain(FIRST, random, now())), from: { algorithms: FIRST, broken: undefined as ChainBreakId | undefined } }));
  const [said, setSaid] = useState("");
  const job = useRef(0);
  const steps = useMemo(() => chainSteps(chain), [chain]);
  const { state, dispatch, stepMs, setStepMs } = useReplay(steps);
  /** Makes the three zones again; RSA keys come later, from WebCrypto, and a later request supersedes one still waiting. */
  async function make(alg: AlgorithmNumber[], b: ChainBreakId | undefined) {
    const n = ++job.current;
    setAlgorithms(alg);
    setBroken(b);
    setSaid(alg.includes(8) ? "WebCrypto is making RSA keys." : "");
    try {
      const made = await makeChain(alg, random, now(), b);
      if (n === job.current) { setMade({ chain: made, from: { algorithms: alg, broken: b } }); setSaid(""); }
    } catch (e) {
      if (n === job.current) setSaid(`Not made: ${(e as Error).message}. The chain below is the last one.`);
    }
  }
  const step = steps[state.cursor], reached = steps.slice(0, state.cursor + 1).filter((s) => s.check?.ok).flatMap((s) => s.lights);
  const name = (z: string) => (z === "." ? "the root" : z);
  const classical = CHAIN_ZONES.filter((_, i) => from.algorithms[i] !== 18), above = classical.filter((z) => z !== CHAIN_ZONES[2]);
  return (
    <Panel title="The chain of trust, from the root to www.lab.example." style={{ marginBottom: 12 }}>
      <p style={text}>
        A resolver knows one key beforehand, the root&apos;s. From there DS and DNSKEY records lead from zone to zone, each vouching for the
        next: RFC 4033 calls that an authentication chain. Three model zones, signed here; no query is sent.
      </p>
      <div style={{ display: "flex", gap: 12, flexWrap: "wrap", marginBottom: 8 }}>
        {CHAIN_ZONES.map((zone, i) => (
          <label key={zone} style={field}>{i ? zone : ". (the root)"}
            <select aria-label={`Algorithm of ${i ? zone : "the root"}`} value={algorithms[i]} style={{ minWidth: 0, maxWidth: "100%" }}
                    onChange={(e) => void make(algorithms.map((a, k) => (k === i ? Number(e.target.value) as AlgorithmNumber : a)), broken)}>
              {ALGORITHM_NUMBERS.map((a) => <option key={a} value={a}>{algorithmName(a)}</option>)}
            </select>
          </label>
        ))}
        <label style={field}>Break
          <select aria-label="Break the chain" value={broken ?? ""} style={{ minWidth: 0, maxWidth: "100%" }}
                  onChange={(e) => void make(algorithms, (e.target.value || undefined) as ChainBreakId | undefined)}>
            <option value="">nothing</option>
            {CHAIN_BREAKS.map((b) => <option key={b.id} value={b.id}>{b.label}</option>)}
          </select>
        </label>
        <Button size="sm" variant="secondary" onClick={() => void make(algorithms, broken)}>Make new keys</Button>
      </div>
      {said && <p role="status" style={text}>{said}</p>}
      <ReplayControls steps={steps} state={state} dispatch={dispatch} stepMs={stepMs} setStepMs={setStepMs} what="the chain" />
      <ScrollRegion aria-label="The chain of trust, drawn">
        <div style={{ minWidth: 740 }}>
          <DnssecChainFigure chain={chain} reached={reached} at={step?.lights ?? []} failed={step?.check?.ok === false} moving={state.playing} />
        </div>
      </ScrollRegion>
      <p style={{ ...text, margin: "8px 0" }}>
        {above.length
          ? `A zone is only as safe as every zone above it: who can forge a signature of ${above.map(name).join(" or of ")} can make up what is below, whatever ${CHAIN_ZONES[2]} signs with. A large quantum computer could forge signatures of RSA and of elliptic curves.`
          : classical.length ? `The root and ${CHAIN_ZONES[1]} sign with ML-DSA-44; ${CHAIN_ZONES[2]}'s own signatures are the ones a large quantum computer could forge.`
          : "All three zones sign with ML-DSA-44, so no signature on the way relies on RSA or an elliptic curve. The public root signs with RSA (algorithm 8)."}
      </p>
      <ExportToolbar name="dnssec-chain" logProvider={() => replayLog("the chain", steps, state)} pngTargetSelector={`#${DNSSEC_CHAIN_SVG_ID}`} csvProvider={() => steps.map((s, i) => ({ step: i + 1, name: s.label, ok: s.check?.ok, text: s.text }))}
                     jsonProvider={() => ({ model: true, zones: CHAIN_ZONES.map((z, i) => ({ zone: z, algorithm: from.algorithms[i] })), broken: from.broken ?? null,
                       steps: steps.map((s) => ({ step: s.label, ok: s.check?.ok, text: s.text })) })} />
    </Panel>
  );
}
