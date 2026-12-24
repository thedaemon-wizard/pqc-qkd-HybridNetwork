import { useState, useSyncExternalStore } from "react";
import Button from "./Button";
import Panel from "./Panel";
import ScrollRegion from "./ScrollRegion";
import { colors } from "../lib/commonStyles";
import { useNarrowLayout } from "../lib/layout";
import { consumeKey, liveKeys, type PoolKey } from "../lib/sim/keyLab";
import { getKeyLabState, subscribeKeyLab, updateKeyLab } from "../lib/sim/keyLabStore";
import {
  DELIVERY_POLICIES, DELIVERY_SCENARIOS, type DeliveryPolicy, type DeliveryResult, type DeliveryScenario, deliverKey,
} from "../lib/sim/keyDelivery";

export const KEY_DELIVERY_TITLE = "Key-ID delivery between two security endpoints (simulation)";
export const KEY_DELIVERY_NOTE = "a simulated key-ID exchange: the keys come from the Key Lab's pool, no key is sent and no live KME is read";
export const DELIVERY_KEY_LABEL = "The 256-bit key to deliver";
export const DELIVERY_SCENARIO_LABEL = "What the two simulated KMEs do";
export const DELIVERY_POLICY_LABEL = "If a KME cannot deliver";
export const DELIVER_LABEL = "Deliver one key";

const OUTCOME_TEXT: Record<DeliveryResult["outcome"], string> = {
  qkd: "completed: the QKD key is this round's secret",
  degraded: "completed degraded: only X25519 + ML-KEM-768 backs the SA, and the QKD leg retries next exchange",
  stopped: "stopped: this exchange does not complete (this page's alternative)",
};

const fieldStyle = { fontSize: 12, color: colors.textSec, display: "flex", flexDirection: "column" as const, gap: 2, minWidth: 0 };
const grid = { display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(190px, 1fr))", gap: 8, marginBottom: 8 };
const cell = { padding: "3px 8px", borderBottom: `1px solid ${colors.border}`, verticalAlign: "top" as const };
const head = { ...cell, textAlign: "left" as const, color: colors.textPri };

/**
 * Tab A's key-ID delivery (docs/keyrate.md section 10.11): the Key Lab's simulated 256-bit keys go through the
 * ETSI GS QKD 014 key-ID flow to two security endpoints, with the two ways a failed fetch can be handled. Nothing
 * here reaches a KME, a strongSwan process or a live stack.
 */
export default function KeyDeliverySection({ block }: { block: number }) {
  const narrow = useNarrowLayout();
  const state = useSyncExternalStore(subscribeKeyLab, getKeyLabState, getKeyLabState);
  const eligible = liveKeys(state, block).filter((k) => k.bits === 256);
  const [chosen, setChosen] = useState("");
  const [scenario, setScenario] = useState<DeliveryScenario>("both");
  const [policy, setPolicy] = useState<DeliveryPolicy>("sentinel");
  const [result, setResult] = useState<DeliveryResult | null>(null);

  const keyId = eligible.some((k) => k.keyId === chosen) ? chosen : eligible[0]?.keyId ?? "";
  const deliver = () => {
    const before = getKeyLabState();
    const pool = liveKeys(before, block).filter((k) => k.bits === 256);
    const id = pool.some((k) => k.keyId === chosen) ? chosen : pool[0]?.keyId;
    if (!id) return;
    const r = deliverKey(pool, id, scenario, policy);
    if (r.initiatorGotKey) updateKeyLab((s) => consumeKey(s, block, id).state);
    setResult(r);
  };

  return (
    <Panel title={KEY_DELIVERY_TITLE} style={{ marginBottom: 12 }}>
      <div style={{ display: "flex", gap: 12, flexWrap: "wrap", alignItems: "center", marginBottom: 8, fontSize: 12, color: colors.textSec }}
           data-key-delivery-note>
        <span>{KEY_DELIVERY_NOTE}</span>
        <span>{eligible.length} live 256-bit key(s) at block {block}</span>
      </div>

      <div style={grid}>
        <label style={fieldStyle}>
          {DELIVERY_KEY_LABEL}
          <select aria-label={DELIVERY_KEY_LABEL} value={keyId} disabled={eligible.length === 0}
                  onChange={(e) => setChosen(e.target.value)}
                  style={{ maxWidth: "100%", minWidth: 0,
                           ...(eligible.length === 0 ? { opacity: 0.5, cursor: "not-allowed" } : {}) }}>
            {eligible.length === 0
              ? <option value="">no 256-bit key in the pool</option>
              : eligible.map((k: PoolKey) => <option key={k.keyId} value={k.keyId}>{k.keyId}</option>)}
          </select>
        </label>
        <label style={fieldStyle}>
          {DELIVERY_SCENARIO_LABEL}
          <select aria-label={DELIVERY_SCENARIO_LABEL} value={scenario} onChange={(e) => setScenario(e.target.value as DeliveryScenario)}>
            {DELIVERY_SCENARIOS.map((s) => <option key={s.id} value={s.id}>{s.label}</option>)}
          </select>
        </label>
        <label style={fieldStyle}>
          {DELIVERY_POLICY_LABEL}
          <select aria-label={DELIVERY_POLICY_LABEL} value={policy} onChange={(e) => setPolicy(e.target.value as DeliveryPolicy)}>
            {DELIVERY_POLICIES.map((p) => <option key={p.id} value={p.id}>{p.label}</option>)}
          </select>
        </label>
      </div>

      <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center", marginBottom: 8 }}>
        <Button size="sm" onClick={deliver} disabled={eligible.length === 0}>{DELIVER_LABEL}</Button>
        {result && <span style={{ fontSize: 12, color: colors.textSec }} data-key-delivery-outcome={result.outcome}>
          {OUTCOME_TEXT[result.outcome]}
        </span>}
        {eligible.length === 0 && <span style={{ fontSize: 12, color: colors.textMute }}>
          the pool has no live 256-bit key: run a block with the ETSI GS QKD 014 template
        </span>}
      </div>

      {result && (
        <>
          <ScrollRegion aria-label="The key-ID delivery's four steps">
            <table style={{ borderCollapse: "collapse" as const, fontSize: 12, color: colors.textSec, width: "100%",
                            minWidth: narrow ? 420 : undefined }} data-key-delivery-steps>
              <thead><tr>{["Step", "What this simulation does"].map((h) => <th key={h} style={head}>{h}</th>)}</tr></thead>
              <tbody>
                {result.steps.map((s) => (
                  <tr key={s.step}><td style={{ ...cell, color: colors.textPri }}>{s.step}</td><td style={cell}>{s.detail}</td></tr>
                ))}
              </tbody>
            </table>
          </ScrollRegion>
          <div style={{ fontSize: 12, color: colors.textSec, marginTop: 8 }}>
            The log line: <code data-key-delivery-log>{result.log}</code>. Secret from the QKD leg: {result.qkdSecret}.
            {" "}{result.nextExchange}.
          </div>
        </>
      )}

      <div style={{ fontSize: 12, color: colors.textSec, marginTop: 8, lineHeight: 1.6 }}>
        <b>What this models.</b> A strongSwan <code>key_exchange</code> plugin that adds QKD as one round of an IKEv2
        RFC 9370 additional key exchange (<a href="https://github.com/jhhdez/qkdPlugin" target="_blank" rel="noreferrer"
        style={{ color: colors.accent }}>jhhdez/qkdPlugin</a>; its README, read 2026-12-22; the paper of J. C.
        Hernandez-Hernandez et al., <a href="https://arxiv.org/abs/2609.01121" target="_blank" rel="noreferrer"
        style={{ color: colors.accent }}>arXiv:2609.01121</a>). The initiator fetches a key with its Key ID from its own
        ETSI GS QKD 014 KME (GET_KEY) and sends the Key ID in-band in the exchange; the responder fetches the
        key by that ID from its own KME (GET_KEY_WITH_IDS) and must receive exactly that Key ID and a 256-bit key. If a KME
        cannot deliver, the plugin sends a 16-zero-byte sentinel instead of a Key ID, the peer contributes a zero
        secret, and the IKE_SA still completes on the proposal's other key exchanges, for example X25519 +
        ML-KEM-768, with a <code>[SECURITY DEGRADED]</code> log line. Every IKE_SA setup, rekey and CHILD_SA rekey is a
        new exchange, so the QKD leg resumes at the next one once the KME is back. The plugin calls its sentinel an
        out-of-spec extension of its own wire format. "Stop this exchange" is this page's alternative to the
        degradation, not the plugin's. The keys are simulated from the Key Lab's pool: no REST call is made, no live
        KME is read, nothing is sent, and no conformance is claimed. The repository has no license file, so its code is
        not copied here, only its README's described flow is modelled.
      </div>
    </Panel>
  );
}
