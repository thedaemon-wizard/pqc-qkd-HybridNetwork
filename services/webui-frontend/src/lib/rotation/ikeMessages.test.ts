/**
 * The IKE messages on /?tab=rotation: the running stack's payloads hold those of the RFCs' figures in their order, each key and message is
 * protected by what the RFCs say, and the select says what a listener can read with each secret.
 */
import { describe, expect, it } from "vitest";
import RECORD from "./ikeMessages.json";
import STEPS from "./rotationSteps.json";
import { IKE_ROWS, ikeSteps, LATER, readable, readableLine, type MessageRow } from "./ikeMessages";

/** RFC 8784 section 3 (IKE_SA_INIT and IKE_AUTH with a PPK) and RFC 9370 section 2.2.2 (IKE_INTERMEDIATE), without the optional payloads. */
const FIGURES: Record<string, string[]> = {
  "init-1": ["SAi1", "KEi", "Ni", "N(USE_PPK)"], "init-2": ["SAr1", "KEr", "Nr", "N(USE_PPK)"],
  "kem-1": ["KEi(1)"], "kem-2": ["KEr(1)"],
  "auth-1": ["IDi", "AUTH", "SAi2", "TSi", "TSr", "N(PPK_IDENTITY, PPK_ID)"], "auth-2": ["IDr", "AUTH", "SAr2", "TSi", "TSr", "N(PPK_IDENTITY)"],
};
/** The log's name of a payload of the figures. */
const logged = (p: string) => p.replace(/^SA[ir][12]$/, "SA").replace(/^KE[ir](\(1\))?$/, "KE").replace(/^N[ir]$/, "No").replace(/^N\(PPK_IDENTITY.*\)$/, "N(PPK_ID)");
const messages = IKE_ROWS.filter((r): r is MessageRow => r.kind === "message");

describe("the messages", () => {
  it.each(Object.entries(FIGURES))("%s holds the payloads of the RFC's figure, in its order", (id, figure) => {
    const all = RECORD.messages.find((m) => m.id === id)!.payloads;
    const at = figure.map((p) => all.indexOf(logged(p)));
    expect(at.every((i) => i >= 0), `${figure.join(" ")} in ${all.join(" ")}`).toBe(true);
    expect([...at].sort((a, b) => a - b)).toEqual(at);
  });

  it("are the rotation's six, from the same ends, and every payload logged is drawn or listed", () => {
    const steps = STEPS.ipsec.filter((s) => s.wire.startsWith("IKE_"));
    expect(messages.map((m) => [m.id, m.exchange, m.from])).toEqual(steps.map((s) => [s.id, s.wire, s.from]));
    for (const m of messages) expect([...m.payloads, ...m.notes].sort()).toEqual([...RECORD.messages.find((x) => x.id === m.id)!.payloads].sort());
    // Both ends offer further exchanges (RFC 9242 section 3.1), or there would be no IKE_INTERMEDIATE.
    for (const m of messages.slice(0, 2)) expect(m.payloads).toContain("N(IKE_INT_SUP)");
  });
});

describe("what protects what", () => {
  it("each message is under the keys derived last before it", () => {
    let last: readonly string[] = [];
    for (const r of IKE_ROWS) {
      if (r.kind === "message") expect(r.under, r.id).toEqual(last);
      // The PPK does not reach the keys that encrypt IKE (RFC 8784 section 3): the responder must read PPK_ID first.
      if (r.kind === "keys" && !r.from.includes("ppk")) last = r.from;
    }
    expect(IKE_ROWS.at(-1)).toMatchObject({ kind: "traffic", under: ["ecdh", "kem", "ppk"] });
  });

  it("a listener reads what no other secret protects", () => {
    expect(LATER.map((l) => readableLine(l.known))).toEqual([
      "Readable: IKE_SA_INIT. Not readable: IKE_INTERMEDIATE, IKE_AUTH and the tunnel's traffic.",
      "Readable: IKE_SA_INIT and IKE_INTERMEDIATE. Not readable: IKE_AUTH and the tunnel's traffic.",
      "Readable: IKE_SA_INIT, IKE_INTERMEDIATE and IKE_AUTH. Not readable: the tunnel's traffic.",
      "Readable: IKE_SA_INIT, IKE_INTERMEDIATE, IKE_AUTH and the tunnel's traffic.",
    ]);
    expect(readable(["ecdh", "kem"], ["ppk"])).toBe(false);
  });

  it("the replay has a step for every row", () => {
    expect(ikeSteps().map((s) => s.lights)).toEqual(IKE_ROWS.map((r) => [r.id]));
  });
});
