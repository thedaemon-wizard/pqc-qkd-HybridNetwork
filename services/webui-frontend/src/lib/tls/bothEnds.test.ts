import { describe, expect, it } from "vitest";
import { connect, flightsOf, flightSteps, MEASURED, MSS, writes, type Flights } from "./bothEnds";
import paper from "./vectors/grid-link.json";

const packets = (parts: number[], mss = MSS) => parts.reduce((n, b) => n + Math.ceil(b / mss), 0), sum = (v: number[]) => v.reduce((a, b) => a + b, 0);

describe("a flight as OpenSSL hands it to TCP (checklist row 4.4g.60)", () => {
  it("fills its buffer, writes it, and writes the rest of a long record at once", () => {
    expect(writes([1000, 2000])).toEqual([3000]);
    expect(writes([4096])).toEqual([4096]);
    expect(writes([1000, 5000, 100])).toEqual([4096, 2004]);
    expect(writes([1000, 9000, 100])).toEqual([4096, 5904, 100]);
    expect(writes([5000, 100])).toEqual([5000, 100]); // nothing kept: a long record goes past the buffer
  });
});

describe("TLS with certificates at both ends, on the lines measured here (row 4.4g.60)", () => {
  const all = MEASURED.lines.flatMap((l) => l.cases.map((c) => ({ l, c, run: connect(flightsOf(c), { rttMs: l.rtt_ms, kbit: l.rate_kbit, window: l.window, pieces: c.pieces }) })));
  it("has sixteen cases on each of seven lines", () => expect(MEASURED.lines.map((l) => l.cases.length)).toEqual(Array(7).fill(16)));
  it("sends the bytes that were counted", () => {
    for (const { c } of all) {
      const f = flightsOf(c), few = c.signed.startsWith("ECDSA") ? 12 : 0;
      expect(Math.abs(sum(f.hello) + sum(f.client) + f.command - c.client.bytes)).toBeLessThanOrEqual(few);
      expect(Math.abs(sum(f.server) + f.answer - c.server.bytes)).toBeLessThanOrEqual(few);
    }
  });
  it("takes the time that was measured and the ends' own work, nothing fitted", () => {
    const off = (rate: boolean, again: boolean) => all.filter(({ l, c }) => !!l.rate_kbit === rate && !!(c.client.again || c.server.again) === again)
      .flatMap(({ c, run }) => [[run.setupMs, c.setup_ms], [run.commandMs, c.command_ms]]), ms = (v: number[][]) => v.map(([here, there]) => there - here), percent = (v: number[][]) => v.map(([here, there]) => (100 * (there - here)) / there);
    expect([off(false, false), off(false, true), off(true, false), off(true, true)].map((v) => v.length)).toEqual([160, 0, 52, 12]);
    expect(Math.min(...ms(all.flatMap(({ c, run }) => [[run.setupMs, c.setup_ms], [run.commandMs, c.command_ms]])))).toBeGreaterThan(0);
    expect(Math.max(...ms(off(false, false)))).toBeLessThan(20); // the same round trips in every case
    expect(Math.max(...percent(off(true, false)))).toBeLessThan(5);
    expect(Math.max(...percent(off(true, true)))).toBeLessThan(10); // with a packet sent twice
  });
  it("sends the packets that the kernel counted", () => {
    for (const { l, c, run } of all) for (const e of ["client", "server"] as const) expect([l.window, l.rate_kbit, c.signed, c.root, c.pieces, e, run.packets.filter((p) => p.from === e && p.kind !== "tcp").length]).toEqual([l.window, l.rate_kbit, c.signed, c.root, c.pieces, e, c[e].packets]);
  });
  it("tells the replay every packet once", () => {
    for (const { l, c, run } of all) {
      const steps = flightSteps(flightsOf(c), { rttMs: l.rtt_ms, kbit: l.rate_kbit, window: l.window, pieces: c.pieces }, run);
      expect(steps.flatMap((s) => s.packets)).toHaveLength(run.packets.length);
      expect(steps.filter((s) => s.text.includes("is connected after"))).toHaveLength(1);
      expect(steps.at(-1)!.text).toContain("answer to the command is there after");
    }
  });
});

/** The records of a row of the article: its totals, and the lengths that the algorithms fix. It does not say how long the RSA key is; 2,048 bits are assumed. */
const KEM: Record<string, [number, number]> = { x25519: [32, 32], X25519MLKEM768: [1216, 1120], SecP256r1MLKEM768: [1249, 1153], MLKEM512: [800, 768], MLKEM768: [1184, 1088], MLKEM1024: [1568, 1568] };
const SIGNATURE: Record<string, number> = { "ECDSA P-256": 72, RSA: 256, "ML-DSA-44": 2420, "ML-DSA-65": 3309, "ML-DSA-87": 4627 };
type Row = (typeof paper.profiles)[number];
function flights(r: Row): Flights {
  const [theirs, ours] = KEM[r.group], hello = 178 + theirs, finished = 74, verify = 30 + SIGNATURE[r.signed], answer = 93 + ours;
  return { hello: [hello], command: 28, answer: 28, server: [answer, 6, 28, 80, r.server.bytes - answer - 114 - verify - finished, verify, finished], client: [6, r.client.bytes - hello - 6 - verify - finished, verify, finished] };
}

describe("the same on a control link of the power grid that another group measured (row 4.4g.61)", () => {
  const row = (name: string) => flights(paper.profiles.find((p) => p.name === name)!);
  it("cuts each flight of the server into the packets that they counted, as on a line without a delay, where nothing waits", () => {
    for (const r of paper.profiles) expect([r.name, packets(writes(flights(r).server))]).toEqual([r.name, r.server.packets]);
  });
  it("takes the times that they measured, within 5 %", () => {
    const off = paper.profiles.flatMap((r) => {
      const t = (rttMs: number, kbit: number | null) => connect(flights(r), { rttMs, kbit, window: 10, pieces: true });
      return [[t(100, null).setupMs, r.ms100[0]], [t(100, null).commandMs, r.ms100[1]], [t(300, null).commandMs, r.command300], [t(100, 1000).commandMs, r.command1000kbit], [t(100, 64).commandMs, r.command64kbit]].map(([a, b]) => (100 * (a - b)) / b);
    });
    expect([off.length, Math.min(...off).toFixed(1), Math.max(...off).toFixed(1)]).toEqual([60, "-4.1", "2.2"]);
  });
  it("sends the packets that their figures show", () => {
    const sent = (name: string, from: string) => connect(row(name), { rttMs: 100, kbit: null, window: 10, pieces: true }).packets.filter((p) => p.from === from && p.bytes);
    // Fig. 3b: the last 387 bytes of the server's flight leave at 255.5 ms, the ends' work in it.
    expect(sent("pqc_l5_noroot", "server").filter((p) => p.kind === "server").at(-1)).toMatchObject({ left: 250, bytes: 387 });
    // Fig. 2: the ClientHello, a frame of 1,428 bytes with its headers; how the server's first write is cut, and the client's last frame, 583 bytes with its headers; here the command fills it up.
    expect(sent("pqc_l3", "client")[0].bytes).toBe(1428 - 66);
    expect(sent("pqc_l3", "server").slice(0, 3).map((p) => p.bytes)).toEqual([1448, 1448, 1200]);
    expect(sent("pqc_l3", "client").at(-1)).toMatchObject({ bytes: 583 - 66 + 28, command: true });
  });
  it("needs their round trips with another window", () => {
    // Their client keeps its window over the pause in which the server's flight arrives; here Linux takes it back (the measurement above).
    for (const w of paper.windows) for (const [n, ms] of Object.entries(w.command)) expect([w.name, n, connect(row(w.name), { rttMs: 100, kbit: null, window: Number(n), pieces: true, restart: false }).commandMs]).toEqual([w.name, n, 100 * Math.round(ms / 100)]);
  });
  it("and with smaller packets, in pieces and in one piece", () => {
    for (const s of paper.segments) for (const mss of s.mss) {
      const run = connect(row(s.name), { rttMs: 100, kbit: null, window: 10, mss, pieces: s.pieces });
      expect([s.name, mss, run.setupMs, run.commandMs]).toEqual([s.name, mss, 100 * Math.round(s.setup[0] / 100), 100 * Math.round(s.command[0] / 100)]);
    }
  });
});
