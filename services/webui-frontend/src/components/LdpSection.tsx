import { useEffect, useState } from "react";
import Button from "./Button";
import Panel from "./Panel";
import ScrollRegion from "./ScrollRegion";
import { cell, colors } from "../lib/commonStyles";
import { hex } from "../lib/pki/der";
import { LDP_DRAFT, LDP_DRAFT_DATE } from "../lib/pki/drafts";
import { type CosignerSetName } from "../lib/pki/mtcCert";
import { decodeCheckpoint, LDP_EXTENSION_OID } from "../lib/pki/mtcLdp";
import {
  CHAINS, LDP_BASE, LDP_FAULTS, MAX_AGES, newLdpWorld, run,
  type ChainShape, type LdpFaultId, type LdpWorld, type MaxAgeId, type Run,
} from "../lib/pki/mtcLdpScenario";
import { POLICIES, type PolicyId } from "../lib/pki/mtcScenario";
import type { RelyingParty } from "../lib/pki/mtcVerify";

/**
 * /ca's Landmark Distribution Point section, under Merkle Tree Certificates: a relying party that trusts the Merkle Tree
 * CA but no landmark subtree verifies the site's landmark-relative certificate by asking the LDP the certificate names
 * for a cosigned checkpoint and consistency proofs (LDP_DRAFT in lib/pki/drafts.ts, section 6), and caches the subtree
 * (section 7). The reader picks the cosigner policy, the proof chain and the oldest checkpoint taken, and breaks the
 * exchange one way at a time. The LDP is a function of this page (lib/pki/mtcLdpScenario.ts): nothing is fetched. The
 * model's code and checks are lib/pki/mtcLdp.ts and mtcLdpScenario.ts, held by checklist rows 4.4h.71 and 4.4h.72.
 */

const random = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const text = { fontSize: 12, color: colors.textSec };
const head = { ...cell, textAlign: "left" as const, color: colors.textPri };
const minute = (s: bigint) => new Date(Number(s) * 1000).toISOString().slice(0, 16).replace("T", " ");
const NARROW_TABLE_MIN_PX = 520;

/** The outcome of one verification, as the page shows it (exported for its test). */
export function LdpRunView({ r, narrow }: { r: Run; narrow: boolean }) {
  const v = r.verification;
  const fault = LDP_FAULTS.find((f) => f.id === r.fault);
  const last = v.steps[v.steps.length - 1];
  const checkpoint = v.response ? (() => { try { return decodeCheckpoint(v.response.checkpoint); } catch { return null; } })() : null;
  return (
    <div>
      <p aria-live="polite" style={{ ...text, color: v.ok ? colors.success : colors.danger, fontWeight: 600 }}>
        {v.ok
          ? v.withoutLdp ? "Accepted from the cache: the subtree is trusted, and no LDP was asked." : "Accepted: the LDP's answer checks out, and the subtree is now cached."
          : `Refused at step ${last.step.split(" ")[0].replace(".", "")}: ${last.detail}`}
        {fault && (fault.step === null
          ? " The draft leaves this open: see what -00 leaves open, below."
          : ` (expected: step ${fault.step.replace(".", "")})`)}
      </p>
      {v.requested.length > 0 && (
        <p style={{ ...text, overflowWrap: "anywhere" }}>Requested: {v.requested.map((u) => <code key={u} style={{ marginRight: 8 }}>GET {u}</code>)}</p>
      )}
      <ScrollRegion aria-label="Section 6's steps for this verification">
        <table style={{ borderCollapse: "collapse", fontSize: 12, minWidth: narrow ? NARROW_TABLE_MIN_PX : undefined, width: "100%" }}>
          <thead><tr><th style={head}>Step</th><th style={head}>Result</th><th style={head}>Detail</th></tr></thead>
          <tbody>
            {v.steps.map((s) => (
              <tr key={s.step}>
                <td style={cell}>{s.step}</td>
                <td style={{ ...cell, color: s.ok ? colors.success : colors.danger }}>{s.ok ? "passes" : "refused"}</td>
                <td style={{ ...cell, color: colors.textSec }}>{s.detail}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </ScrollRegion>
      {v.response && (
        <div style={{ display: "grid", gridTemplateColumns: narrow ? "minmax(0, 1fr)" : "1fr 1fr", gap: 12, marginTop: 8 }}>
          <div>
            <p style={{ ...text, margin: "0 0 4px" }}>The landmark list as sent (MTC -08&apos;s format; no signature covers it):</p>
            <pre style={{ fontSize: 11, margin: 0, padding: 8, background: colors.panelDark, color: colors.textPri, overflowX: "auto" }}>{v.response.landmarks}</pre>
          </div>
          <div style={text}>
            {checkpoint && (
              <p style={{ margin: "0 0 4px" }}>
                Checkpoint: tree size {checkpoint.treeSize.toString()}, root {hex(checkpoint.rootHash).slice(0, 16)}…, one timestamp
                ({minute(checkpoint.timestamp)} UTC) for {checkpoint.signatures.length} cosignatures, {v.response.checkpoint.length} bytes.
              </p>
            )}
            <p style={{ margin: 0 }}>
              Proofs: {v.response.proofs.map((p) => `[${p.sourceStart}, ${p.sourceEnd}) to a tree of ${p.targetTreeSize}, ${p.consistencyProof.length / 32} hashes`).join("; then ")}.
            </p>
          </div>
        </div>
      )}
    </div>
  );
}

export default function LdpSection({ narrow, cosigners }: { narrow: boolean; cosigners: CosignerSetName }) {
  const [scene, setScene] = useState<{ key: string; world: LdpWorld } | null>(null);
  const [policy, setPolicy] = useState<PolicyId>("caAndOne");
  const [chain, setChain] = useState<ChainShape>("viaLandmark");
  const [maxAge, setMaxAge] = useState<MaxAgeId>("day");
  const [cached, setCached] = useState<RelyingParty | null>(null);
  const [last, setLast] = useState<Run | null>(null);

  // A verification is of the choices it was made with: another of them, and it goes.
  useEffect(() => { setLast(null); }, [cosigners, policy, chain, maxAge]);

  // A scene for the cosigners' set and the policy chosen; a new one (and an empty cache) when either changes.
  const sceneNow = (): LdpWorld => {
    const key = `${cosigners}/${policy}`;
    if (scene && scene.key === key) return scene.world;
    const world = newLdpWorld(random, cosigners, policy);
    setScene({ key, world });
    setCached(null);
    return world;
  };
  const verify = (fault: LdpFaultId | null) => {
    const world = sceneNow();
    const fresh = !scene || scene.key !== `${cosigners}/${policy}`;
    const r = run(world, { chain, maxAge, fault, rp: fault || fresh ? undefined : cached ?? undefined });
    setLast(r);
    if (!fault && r.verification.ok && !r.verification.withoutLdp) setCached(r.verification.rp);
  };

  // A select is as wide as its longest option ("two proofs, ..." is about 380px), and a flex item no narrower than its
  // content: at 320px the label kept the select whole and widened the page to 408px. The label wraps and may shrink, and
  // the select shrinks to it, as /ca's tier selects do.
  const field = { ...text, display: "flex", flexWrap: "wrap" as const, alignItems: "center", gap: 4, minWidth: 0, maxWidth: "100%" };
  const select = { fontSize: 12, background: colors.panelDark, color: colors.textPri, border: `1px solid ${colors.border}`, padding: "2px 4px", minWidth: 0, maxWidth: "100%" };
  return (
    <>
      <Panel title="Landmark Distribution Points, a model" style={{ marginBottom: 12 }}>
        <p style={{ ...text, marginTop: 0 }}>
          A relying party outside any browser&apos;s landmark updates trusts the CA above, its two witnesses and a cosigner
          policy, but no landmark subtree. The site&apos;s landmark-relative certificate names an LDP in an ldpBaseURIs
          extension; the relying party asks it for the active landmarks, a cosigned checkpoint and consistency proofs from the
          certificate&apos;s subtree to that checkpoint, and checks them in section 6&apos;s nine steps of {LDP_DRAFT} (an
          Internet-Draft of {LDP_DRAFT_DATE}, Informational, work in progress). Accepted, the subtree is cached, and the next
          verification asks nothing (section 7). The LDP, {LDP_BASE}, is a function of this page answering from the
          CA&apos;s log: no request leaves the browser, and the keys are made here and kept nowhere.
        </p>
        <div style={{ display: "flex", flexWrap: "wrap", gap: "8px 16px", alignItems: "center", marginBottom: 8 }}>
          <label style={field}>Cosigner policy
            <select aria-label="Cosigner policy of the LDP's relying party" value={policy} onChange={(e) => setPolicy(e.target.value as PolicyId)} style={select}>
              {(Object.keys(POLICIES) as PolicyId[]).map((p) => <option key={p} value={p}>{POLICIES[p].label}</option>)}
            </select>
          </label>
          <label style={field}>The LDP answers with
            <select aria-label="The LDP answers with" value={chain} onChange={(e) => setChain(e.target.value as ChainShape)} style={select}>
              {(Object.keys(CHAINS) as ChainShape[]).map((c) => <option key={c} value={c}>{CHAINS[c]}</option>)}
            </select>
          </label>
          <label style={field}>Oldest checkpoint taken
            <select aria-label="Oldest checkpoint taken" value={maxAge} onChange={(e) => setMaxAge(e.target.value as MaxAgeId)} style={select}>
              {(Object.keys(MAX_AGES) as MaxAgeId[]).map((a) => <option key={a} value={a}>{MAX_AGES[a].label}</option>)}
            </select>
          </label>
        </div>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          <Button variant="primary" onClick={() => verify(null)}>Verify the site&apos;s certificate</Button>
          <Button variant="ghost" onClick={() => { setCached(null); setLast(null); }} disabled={!cached}>Forget the cached subtree</Button>
        </div>
        {last && <div style={{ marginTop: 8 }}><LdpRunView r={last} narrow={narrow} /></div>}
      </Panel>

      <Panel title="Break the exchange with the LDP" style={{ marginBottom: 12 }}>
        <p style={{ ...text, marginTop: 0 }}>
          Each button runs one verification, with a relying party that has cached nothing, the exchange broken one way. The
          relying party must stop at the step named, except where the draft leaves the question open.
        </p>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          {LDP_FAULTS.map((f) => (
            <Button key={f.id} variant={last?.fault === f.id ? "primary" : "secondary"} pressed={last?.fault === f.id} onClick={() => verify(f.id)}>{f.label}</Button>
          ))}
        </div>
        <p style={{ ...text, marginBottom: 0 }}>
          What -00 leaves open, from its issue tracker (github.com/ietf-plants-wg/mtc-ldp, issues 4 to 7, 29 and 30 November
          2026): the landmark list is not covered by the checkpoint&apos;s cosignatures, so an LDP that rewrites it decides
          step 5, as the two buttons marked issue 4 show (the entry is in the log either way, which steps 6 to 8 prove); a
          checkpoint has one timestamp for all its cosignatures, so witnesses that signed even a second apart cannot all count
          (issue 5); the URI is read from a certificate before anything authenticates it, as AIA&apos;s is, which a local list
          of locations avoids (issue 6); and step 1 can only check the MTC fields until the proofs arrive (issue 7), so a
          rewritten URI is followed, and only step 7 refuses it. The extension&apos;s OID is &quot;TBD&quot; in -00: the model
          uses {LDP_EXTENSION_OID}, under the arc RFC 5612 reserves for documentation. -00 cites MTC -08; this section, like the
          one above, follows the MTC revision drafts.ts names, with -08&apos;s landmark list format, which -00 relies on.
        </p>
      </Panel>
    </>
  );
}
