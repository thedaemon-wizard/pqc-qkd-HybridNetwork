/**
 * Key-ID delivery to two security endpoints, as a simulation: the shape a strongSwan key_exchange plugin uses when it
 * adds QKD as one round of an IKEv2 RFC 9370 additional key exchange (the README of jhhdez/qkdPlugin and the paper of
 * J. C. Hernandez-Hernandez et al., arXiv:2609.01121v1). No key is sent anywhere and no live KME is read; the keys are
 * the Key Lab's simulated ones.
 *
 * The initiator fetches a key with its Key ID from its own ETSI GS QKD 014 KME (GET_KEY) and sends the Key ID
 * in-band; the responder fetches the key by that ID from its own KME (GET_KEY_WITH_IDS) and must receive exactly that Key ID
 * and a 256-bit key. If a KME cannot deliver, the plugin sends a 16-zero-byte sentinel instead of a key ID and the
 * peer contributes a zero secret, so the IKE_SA still completes on the proposal's other key exchanges (e.g. X25519 +
 * ML-KEM-768) and logs [SECURITY DEGRADED]; the QKD round resumes at the next IKE_SA setup, rekey or CHILD_SA rekey.
 * "Stop this exchange" is this page's alternative, not the plugin's behaviour.
 */
import { deriveKeyBytes, type PoolKey } from "./keyLab";

export type DeliveryScenario = "both" | "initiator-missing" | "responder-missing" | "responder-different";
export type DeliveryPolicy = "sentinel" | "stop";

export const DELIVERY_SCENARIOS: readonly { id: DeliveryScenario; label: string }[] = Object.freeze([
  { id: "both", label: "Both KMEs hold the key" },
  { id: "initiator-missing", label: "The initiator's KME cannot deliver" },
  { id: "responder-missing", label: "The responder's KME does not hold the Key ID" },
  { id: "responder-different", label: "The responder's KME returns a different key for the same Key ID" },
]);

export const DELIVERY_POLICIES: readonly { id: DeliveryPolicy; label: string }[] = Object.freeze([
  { id: "sentinel", label: "Sentinel degradation: 16 zero bytes, and the SA completes on X25519 + ML-KEM-768" },
  { id: "stop", label: "Stop this exchange (this page's alternative, not the plugin's)" },
]);

export const SENTINEL_BYTES = 16;
export const SENTINEL_TEXT = "sentinel: 16 zero bytes";

export interface DeliveryStep {
  step: string;
  detail: string;
}

export interface DeliveryResult {
  keyId: string;
  scenario: DeliveryScenario;
  policy: DeliveryPolicy;
  initiatorGotKey: boolean;
  /** What the initiator puts in the exchange: the real Key ID, or the sentinel when it cannot fetch the key. */
  initiatorSends: string;
  /** What the responder returns: the real Key ID, or the sentinel when it cannot fetch the key. */
  responderReturns: string;
  responderProblem: string | null;
  bytesMatch: boolean | null;
  /** "qkd": the QKD key is the round's secret; "degraded": the plugin completes; "stopped": this page's alternative. */
  outcome: "qkd" | "degraded" | "stopped";
  qkdSecret: string;
  log: string;
  nextExchange: string;
  steps: DeliveryStep[];
}

const sameBytes = (a: Uint8Array, b: Uint8Array) => a.length === b.length && a.every((x, i) => x === b[i]);

/** The responder's different key: another domain label over the same seed, block and index (a simulation, not a KME). */
function otherKey(k: PoolKey): Uint8Array {
  return deriveKeyBytes(k.seed, k.block, k.index, {
    templateId: `${k.templateId}|other-kme`, kdf: k.kdf, keyBits: k.bits,
  });
}

/**
 * One delivery: whether the initiator and the responder each fetched the key, whether the bytes match, and what the
 * policy does when they do not. A key not in the pool is treated as the initiator's KME failing to deliver.
 */
export function deliverKey(pool: readonly PoolKey[], keyId: string, scenario: DeliveryScenario, policy: DeliveryPolicy): DeliveryResult {
  const key = pool.find((k) => k.keyId === keyId);
  const rightSize = key !== undefined && key.bits === 256;
  const initiatorGotKey = rightSize && scenario !== "initiator-missing";
  const bytes = initiatorGotKey ? deriveKeyBytes(key!.seed, key!.block, key!.index,
    { templateId: key!.templateId, kdf: key!.kdf, keyBits: key!.bits }) : null;

  let responderProblem: string | null = null;
  let responderGotKey = false;
  let responderBytes: Uint8Array | null = null;
  if (!initiatorGotKey) responderProblem = policy === "sentinel" ? "no Key ID arrived (a sentinel did)" : "no Key ID arrived";
  else if (scenario === "responder-missing") responderProblem = "unknown Key ID (404)";
  else if (scenario === "responder-different") {
    responderGotKey = true;
    responderBytes = otherKey(key!);
    responderProblem = "the KME returned a different key for that Key ID";
  } else {
    responderGotKey = true;
    responderBytes = bytes;
  }
  if (key !== undefined && !rightSize) responderProblem = `the key is ${key.bits} bits, not the 256 bits the QKD round requires`;

  const bytesMatch = responderBytes && bytes ? sameBytes(bytes, responderBytes) : null;
  const qkd = initiatorGotKey && responderGotKey && bytesMatch === true;
  const degraded = !qkd && policy === "sentinel";

  const initiatorSends = initiatorGotKey ? keyId : policy === "sentinel" ? SENTINEL_TEXT : "no Key ID (the exchange stops)";
  const responderReturns = qkd ? keyId : responderGotKey ? keyId
    : policy === "sentinel" ? SENTINEL_TEXT : "no sentinel (the exchange stops)";

  const steps: DeliveryStep[] = [
    { step: "Initiator asks its KME (GET_KEY)", detail: initiatorGotKey
      ? `the simulated KME returns a Key Container with ${keyId}, ${key!.bits} bits`
      : "no key: nothing in the pool, or the simulated KME fails to deliver" },
    { step: "Initiator sends the Key ID in-band (the RFC 9370 QKD round)", detail: initiatorSends },
    { step: "Responder asks its KME (GET_KEY_WITH_IDS) by the ID", detail: responderProblem ?? `it returns ${keyId} and the same 256-bit key` },
    { step: "Both endpoints compare the Key ID and the key's bytes", detail: bytesMatch === null ? "not compared"
      : bytesMatch ? "same ID and same 256 bits" : "the ID matches but the key does not" },
  ];

  let log: string;
  let qkdSecret: string;
  let nextExchange: string;
  if (qkd) {
    log = `QKD: shared secret from key_ID ${keyId}`;
    qkdSecret = "the key's 256 bits";
    nextExchange = "this round's secret is the QKD key";
  } else if (degraded) {
    log = `[SECURITY DEGRADED] ${responderProblem ?? "the initiator's KME did not deliver a key"}`;
    qkdSecret = "zero secret (the sentinel side and its peer contribute zero)";
    nextExchange = "the QKD leg is retried at the next IKE_SA setup, rekey or CHILD_SA rekey";
  } else {
    log = `this exchange stops: ${responderProblem ?? "the initiator's KME did not deliver a key"}`;
    qkdSecret = "none";
    nextExchange = "this exchange does not complete (this page's alternative)";
  }

  return {
    keyId, scenario, policy, initiatorGotKey, initiatorSends, responderReturns, responderProblem, bytesMatch,
    outcome: qkd ? "qkd" : degraded ? "degraded" : "stopped", qkdSecret, log, nextExchange, steps,
  };
}
