/**
 * The key-ID delivery's pure part (src/lib/sim/keyDelivery.ts): the Key Lab's simulated 256-bit keys go through the
 * ETSI GS QKD 014 key-ID flow of a strongSwan RFC 9370 QKD round, with the sentinel degradation and the page's own
 * stop alternative. Nothing is sent and no KME is read.
 */
import { describe, expect, it } from "vitest";

import { EMPTY_KEYLAB, KEY_TEMPLATES, addBlockKeys, settingsOfTemplate } from "./keyLab";
import { SENTINEL_BYTES, SENTINEL_TEXT, deliverKey } from "./keyDelivery";

const seeded = (template = KEY_TEMPLATES[0]) => addBlockKeys({ ...EMPTY_KEYLAB, settings: settingsOfTemplate(template) },
  20261222, 1, 512);
const pool = seeded().keys;
const id = pool[0].keyId;

describe("the key-ID delivery", () => {
  it("delivers the same 256-bit key when both simulated KMEs hold it", () => {
    const r = deliverKey(pool, id, "both", "sentinel");
    expect(r.initiatorGotKey).toBe(true);
    expect(r.responderProblem).toBeNull();
    expect(r.bytesMatch).toBe(true);
    expect(r.initiatorSends).toBe(id);
    expect(r.responderReturns).toBe(id);
    expect(r.outcome).toBe("qkd");
    expect(r.qkdSecret).toContain("256 bits");
    expect(r.log).toBe(`QKD: shared secret from key_ID ${id}`);
    // The initiator is ETSI GS QKD 014's master SAE, the responder its slave SAE (jhhdez/qkdPlugin's README).
    expect(r.steps.map((x) => x.step).filter((x) => x.includes("KME"))).toEqual(["Initiator asks its KME (GET_KEY)", "Responder asks its KME (GET_KEY_WITH_IDS) by the ID"]);
  });

  it("degrades with a 16-zero-byte sentinel when the responder's KME does not hold the Key ID", () => {
    const r = deliverKey(pool, id, "responder-missing", "sentinel");
    expect(r.initiatorGotKey).toBe(true);
    expect(r.responderProblem).toBe("unknown Key ID (404)");
    expect(r.responderReturns).toBe(SENTINEL_TEXT);
    expect(SENTINEL_BYTES).toBe(16);
    expect(r.bytesMatch).toBeNull();
    expect(r.outcome).toBe("degraded");
    expect(r.log).toContain("[SECURITY DEGRADED]");
    expect(r.qkdSecret).toContain("zero secret");
    expect(r.nextExchange).toContain("next IKE_SA setup, rekey or CHILD_SA rekey");
  });

  it("degrades when the responder's KME returns a different key for the same ID, and says the bytes differ", () => {
    const r = deliverKey(pool, id, "responder-different", "sentinel");
    expect(r.bytesMatch).toBe(false);
    expect(r.responderReturns).toBe(id);
    expect(r.responderProblem).toContain("different key");
    expect(r.outcome).toBe("degraded");
    expect(r.log).toContain("[SECURITY DEGRADED]");
  });

  it("degrades when the initiator's KME cannot deliver: it sends the sentinel, not a real Key ID", () => {
    const r = deliverKey(pool, id, "initiator-missing", "sentinel");
    expect(r.initiatorGotKey).toBe(false);
    expect(r.initiatorSends).toBe(SENTINEL_TEXT);
    expect(r.responderProblem).toContain("sentinel");
    expect(r.outcome).toBe("degraded");
    expect(r.qkdSecret).toContain("zero secret");
  });

  it("the page's stop alternative does not complete the exchange, and sends no sentinel", () => {
    const r = deliverKey(pool, id, "responder-missing", "stop");
    expect(r.outcome).toBe("stopped");
    expect(r.responderReturns).toBe("no sentinel (the exchange stops)");
    expect(r.log).toContain("stops");
  });

  it("a key that is not 256 bits does not become the QKD round's secret", () => {
    const small = seeded(KEY_TEMPLATES.find((t) => t.id === "raw-128")!).keys;
    const r = deliverKey(small, small[0].keyId, "both", "sentinel");
    expect(r.outcome).toBe("degraded");
    expect(r.responderProblem).toContain("128 bits");
    expect(r.bytesMatch).toBeNull();
  });
});
