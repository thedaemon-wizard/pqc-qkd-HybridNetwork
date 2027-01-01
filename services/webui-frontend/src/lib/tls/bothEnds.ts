import raw from "./measuredBothEnds.json";
import type { ReplayStep } from "../replay/replay";

/**
 * TLS 1.3 over TCP with a certificate from both ends, on a slow line: when the client is connected, and when it has the answer to its first command. Calculated from
 * the sizes of the messages alone, by three rules: how OpenSSL hands a flight to TCP, how many packets TCP lets go before it hears back, and how long the line
 * takes to carry them. tools/tls-both-ends/measure.py measures the same with OpenSSL (checklist row 4.4g.60). No time is fitted, and the ends' own work is not counted, but for one comparison (WORK).
 */
type Counted = { packets: number; bytes: number; /** packets sent a second time, in no other count */ again: number; flights?: number[][] };
export interface Case { signed: string; group: string; root: boolean; pieces: boolean; setup_ms: number; command_ms: number; client: Counted; server: Counted }
export interface MeasuredLine { rtt_ms: number; rate_kbit: number | null; window: number; cases: Case[] }
export const MEASURED = raw as { openssl: string; system: string; kernel: string; measured: string; runs: number; lines: MeasuredLine[] };

/** What TCP, IP and Ethernet put around a segment that carries TCP's timestamps, and the whole of a SYN, in bytes. */
const AROUND = 66, SYN = 74;
/** The most that a segment carries where the line takes packets of 1,500 bytes. */
export const MSS = 1448;
/** OpenSSL collects the records of a handshake in a buffer of this size (crypto/bio/bf_buff.c). */
export const BUFFER = 4096;

/** What OpenSSL hands to TCP in one write after the other. A record that does not fit fills the buffer, which is written; what is left of it is written at once if it is as long as the buffer, and kept if not. */
export function writes(records: readonly number[]): number[] {
  const out: number[] = [];
  let kept = 0;
  for (let n of records) {
    if (n <= BUFFER - kept) { kept += n; continue; }
    if (kept) { n -= BUFFER - kept; out.push(BUFFER); kept = 0; }
    if (n >= BUFFER) out.push(n); else kept = n;
  }
  return kept ? [...out, kept] : out;
}

export interface Flights { /** the records of the ClientHello, of the server's answer and of the client's */ hello: number[]; server: number[]; client: number[]; /** the first command and its answer, a record each */ command: number; answer: number }
export interface Line { rttMs: number; /** null: nothing slows a packet */ kbit: number | null; /** the packets that TCP sends before it hears back */ window: number; mss?: number; /** as OpenSSL writes, or a flight at a time */ pieces: boolean; /** false: net.ipv4.tcp_slow_start_after_idle is switched off */ restart?: boolean }
export type Kind = "tcp" | "hello" | "server" | "client" | "command" | "answer";
export interface Packet { from: "client" | "server"; kind: Kind; left: number; arrived: number; bytes: number; /** 1 for what leaves at once, 2 for what the first acknowledgements let go, and so on */ round: number; /** it carries the command too */ command?: boolean }
export interface Connection { packets: Packet[]; setupMs: number; commandMs: number }

type Waiting = { bytes: number; kind: Kind; command?: boolean };
interface End { window: number; free: number; out: number; most: number; last: number; queue: Waiting[] }
/** The least that Linux adds to the round trip before it sends again what has no answer (TCP_RTO_MIN), in ms. */
const RTO = 200;
/** An end needs some milliseconds of its own before it answers; one is counted where a pause is compared with the wait above, as the two can be equal to the millisecond. */
const WORK = 1;

export function connect(f: Flights, { rttMs, kbit, window, mss = MSS, pieces, restart = true }: Line): Connection {
  const sum = (v: readonly number[]) => v.reduce((a, b) => a + b, 0), flight = (r: number[]) => (pieces ? writes(r) : [sum(r)]);
  const ends: Record<"client" | "server", End> = { client: { window, free: 0, out: 0, most: 0, last: 0, queue: [] }, server: { window, free: 0, out: 0, most: 0, last: 0, queue: [] } };
  const other = { client: "server", server: "client" } as const, packets: Packet[] = [], got = { client: 0, server: 0 }, hello = sum(f.hello), whole = { server: sum(f.server), client: sum(f.client) };
  const due: { t: number; n: number; run: (t: number) => void }[] = [], done: { hello?: true; command?: true } & Partial<Record<"setup" | "answer", number>> = {};
  let order = 0;
  const at = (t: number, run: (t: number) => void) => { due.push({ t, n: order++, run }); };
  /** The line takes one packet after the other from an end: when the last bit of this one is at the other. */
  const carry = (t: number, from: "client" | "server", bytes: number) => { const e = ends[from]; e.free = Math.max(t, e.free) + (kbit ? (8 * bytes) / kbit : 0); return e.free + rttMs / 2; };
  const go = (t: number, from: "client" | "server", round: number) => {
    const e = ends[from];
    while (e.queue.length && e.out < e.window) {
      const p = e.queue.shift()!, arrived = carry(t, from, p.bytes + AROUND);
      e.out += 1; e.most = Math.max(e.most, e.out); e.last = t;
      packets.push({ from, ...p, left: t, arrived, round });
      at(arrived, (now) => {
        got[from] += p.bytes;
        at(carry(now, other[from], AROUND), (heard) => {
          // Linux widens the window while it starts slowly, if at least half of it was in use.
          if (e.window < 2 * e.most) e.window += 1;
          e.out -= 1; go(heard, from, round + 1);
        });
        next(now, from);
      });
    }
  };
  const write = (t: number, from: "client" | "server", kind: Kind, parts: number[]) => {
    const e = ends[from], { queue } = e;
    // After a pause longer than that wait Linux halves the window for every one that has passed, down to the first window.
    if (restart && !e.out && !queue.length && e.last) for (let pause = t - e.last + WORK; pause > rttMs + RTO && e.window > window; pause -= rttMs + RTO) e.window = Math.max(window, e.window >> 1);
    for (let n of parts) {
      // What still waits for the window is filled up first.
      const last = queue[queue.length - 1];
      if (last && last.bytes < mss) { const more = Math.min(n, mss - last.bytes); last.bytes += more; n -= more; if (more && kind === "command") last.command = true; }
      for (; n > 0; n -= mss) queue.push({ bytes: Math.min(n, mss), kind });
      go(t, from, 1);
    }
  };
  const next = (t: number, from: "client" | "server") => {
    if (from === "client" && !done.hello && got.client >= hello) { done.hello = true; write(t, "server", "server", flight(f.server)); }
    if (from === "server" && done.setup === undefined && got.server >= whole.server) { done.setup = t; write(t, "client", "client", flight(f.client)); write(t, "client", "command", [f.command]); }
    if (from === "client" && !done.command && got.client >= hello + whole.client + f.command) { done.command = true; write(t, "server", "answer", [f.answer]); }
    if (from === "server" && done.answer === undefined && got.server >= whole.server + f.answer) done.answer = t;
  };
  const syn = carry(0, "client", SYN), back = carry(syn, "server", SYN);
  packets.push({ from: "client", kind: "tcp", left: 0, arrived: syn, bytes: 0, round: 1 }, { from: "server", kind: "tcp", left: syn, arrived: back, bytes: 0, round: 1 });
  carry(back, "client", AROUND);
  write(back, "client", "hello", flight(f.hello));
  while (done.answer === undefined) {
    let i = 0;
    due.forEach((d, k) => { if (d.t < due[i].t || (d.t === due[i].t && d.n < due[i].n)) i = k; });
    const [d] = due.splice(i, 1);
    d.run(d.t);
  }
  return { packets, setupMs: done.setup!, commandMs: done.answer };
}

/** The flights that the OpenSSL of the record sent, each message in a record of its own. */
export function flightsOf(c: Pick<Case, "signed" | "root">): Flights {
  const { client, server } = MEASURED.lines[0].cases.find((r) => r.signed === c.signed && r.root === c.root && !r.pieces)!;
  return { hello: client.flights![0], client: client.flights![1], command: client.flights![2][0], server: server.flights![0], answer: server.flights![1][0] };
}

export interface FlightStep extends ReplayStep { /** the packets that this step adds to the figure */ packets: Packet[] }
const thousands = (n: number) => n.toLocaleString("en-US"), many = (n: number, what: string) => `${thousands(n)} ${what}${n === 1 ? "" : "s"}`;
/** A time as the page says it. */
export const time = (ms: number) => (ms < 1000 ? `${Math.round(ms)} ms` : `${(ms / 1000).toFixed(2)} s`);

/** The connection burst by burst: what leaves together is one step. */
export function flightSteps(f: Flights, line: Line, run: Connection): FlightStep[] {
  const bursts: Packet[][] = [];
  for (const p of run.packets) {
    const last = bursts.find((b) => b[0].from === p.from && b[0].round === p.round && (b[0].kind === p.kind || (b[0].kind === "client" && p.kind === "command")));
    if (last) last.push(p); else bursts.push([p]);
  }
  const total = { server: f.server.reduce((a, b) => a + b, 0), client: f.client.reduce((a, b) => a + b, 0) };
  return bursts.map((packets) => {
    const [{ from, kind, round, left }] = packets, n = many(packets.length, "packet"), last = Math.max(...packets.map((p) => p.arrived)), takes = packets.some((p) => p.command || p.kind === "command");
    const waits = (whole: number) => {
      const sent = run.packets.filter((p) => p.from === from && p.kind === kind && p.round < round).length;
      return round === 1 ? `Of its ${thousands(whole)} bytes TCP lets ${n} go${run.packets.some((p) => p.from === from && p.round === 2 && p.kind === kind) ? ", and then it has to hear back" : `, which is all of it${run.packets.some((p) => p.from === from && p.round === 2 && p.kind === "command") ? "; the command has to wait" : ""}`}.` : `The first of the ${sent} packets before are acknowledged, and ${n} more leave${packets.length === 1 ? "s" : ""}.`;
    };
    const text = kind === "tcp" ? (from === "client" ? "The control centre asks the substation for a TCP connection." : "The substation agrees.")
      : kind === "hello" ? `The control centre sends its ClientHello, ${thousands(f.hello.reduce((a, b) => a + b, 0))} bytes in ${n}.`
      : kind === "server" ? `${round === 1 ? "The substation answers with its certificate and its signature. " : ""}${waits(total.server)}`
      : kind === "client" ? `${round === 1 ? `The control centre is connected after ${time(run.setupMs)}. It sends its own certificate and signature, and the first command after them. ` : ""}${waits(total.client)}${takes ? " The command is among them." : ""}`
      : kind === "command" ? `The command leaves, in ${n}${round > 1 ? ", now that the first packets are acknowledged" : ""}.` : `The substation's answer to the command is there after ${time(run.commandMs)}.`;
    return { label: { tcp: from === "client" ? "SYN" : "SYN, ACK", hello: "ClientHello", server: "The substation's flight", client: "The control centre's flight", command: "First command", answer: "Its answer" }[kind], text, lights: [`${from}:${kind}${round > 1 ? ` ${round}` : ""}`, `${Math.round(left)} to ${Math.round(last)} ms`], packets };
  });
}
