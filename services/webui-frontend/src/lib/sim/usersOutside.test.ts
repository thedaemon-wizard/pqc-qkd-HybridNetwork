/**
 * lib/sim/usersOutside.ts against an attacker written out in symbols: what is on each wire, what each node holds, and
 * everything that follows from it. The two share no code but the names of the ways and the events.
 */
import { describe, expect, it } from "vitest";
import { REACHES, readable, type Events, type Reach } from "./usersOutside";

/** A term: a name, or [keys, content], which opens when every one of the keys is known. */
type Term = string | [string[], Term];

function follows(known: Term[]): Set<string> {
  const names = new Set<string>();
  const open = (t: Term) => { if (typeof t === "string") names.add(t); else if (t[0].every((k) => names.has(k))) open(t[1]); };
  for (let size = -1; size !== names.size;) { size = names.size; known.forEach(open); }
  return names;
}

/** The three wires, and what a relay and a gateway hold. k.. are ML-KEM shared secrets, q the key the QKD network delivers. */
function world(reach: Reach, inner: boolean): { wires: Term[][]; relay: Term[]; gateway: Term[]; mlkem: string[] } {
  const data: Term = inner ? [["kUsers"], "data"] : "data";
  const mlkem = ["kUsers", "kA", "kMiddle", "kB"];
  if (reach === "ends") return { wires: [[[["q"], data]], [[["q"], data]], [[["q"], data]]], relay: ["q"], gateway: [], mlkem };
  if (reach === "forwarded") {
    const traffic: Term = [["q"], data];
    return { wires: [[[["kA"], "q"], traffic], [traffic], [[["kB"], "q"], traffic]], relay: ["q"], gateway: ["q"], mlkem };
  }
  return { wires: [[[["kA"], data]], [[["q", "kMiddle"], data]], [[["kB"], data]]], relay: ["q"], gateway: ["q", "kA", "kB", "kMiddle", data], mlkem };
}

const TRUTH = [false, true];
const cases = (Object.keys(REACHES) as Reach[]).flatMap((reach) => TRUTH.flatMap((inner) => TRUTH.flatMap((mlkem) =>
  TRUTH.flatMap((relay) => TRUTH.map((gateway) => [reach, inner, { mlkem, relay, gateway }] as [Reach, boolean, Events])))));

describe("who can read the data of two users with a QKD network between them", () => {
  it("is what follows from the wires and the nodes, in all 48 cases", () => {
    expect(cases).toHaveLength(48);
    for (const [reach, inner, e] of cases) {
      const w = world(reach, inner);
      const held = [...(e.mlkem ? w.mlkem : []), ...(e.relay ? w.relay : []), ...(e.gateway ? w.gateway : [])];
      // One key for the whole way in the third way: whoever learns it on one wire reads every wire.
      const everywhere = reach === "forwarded" ? w.wires.flat() : [];
      const got = w.wires.map((wire) => follows([...held, ...wire, ...everywhere]).has("data"));
      expect(readable(reach, inner, e), `${reach} ${inner} ${JSON.stringify(e)}`).toEqual(got);
    }
  });

  it("has the four results the page states", () => {
    const none = { mlkem: false, relay: false, gateway: false };
    const read = (reach: Reach, inner: boolean, e: Partial<Events>) => readable(reach, inner, { ...none, ...e }).some(Boolean);
    // A later break of ML-KEM: only users inside the QKD network are not affected.
    expect((["ends", "middle", "forwarded"] as const).map((r) => read(r, true, { mlkem: true }))).toEqual([false, true, true]);
    // The QKD key holds on its own portion.
    expect(readable("middle", false, { ...none, mlkem: true })).toEqual([true, false, true]);
    // Without the users' own key a gateway or, where the QKD key is the only one, a relay is enough.
    expect([read("middle", false, { gateway: true }), read("ends", false, { relay: true }), read("forwarded", false, { relay: true })]).toEqual([true, true, true]);
    // With it, neither is.
    for (const r of ["ends", "middle", "forwarded"] as const) expect(read(r, true, { relay: true, gateway: true })).toBe(false);
  });
});
