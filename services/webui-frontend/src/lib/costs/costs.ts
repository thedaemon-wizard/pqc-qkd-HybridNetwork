/**
 * `/?tab=costs`: what the hybrid costs. `measured.json` is written by benchmarks/hybrid_costs.py, whose head says what each
 * number is; the numbers of others are here, with where they are printed.
 */
import { BUNDLED_PARAMS, skrBpsForLink } from "../sim/keyrate";
import MEASURED from "./measured.json";

export { MEASURED };

export type ExchangeId = "classical" | "hybrid" | "hybrid-ppk" | "hybrid-1024";
export const EXCHANGES: readonly { id: ExchangeId; name: string }[] = [
  { id: "classical", name: "ECP-256 alone" },
  { id: "hybrid", name: "ECP-256 and ML-KEM-768" },
  { id: "hybrid-ppk", name: "the same and a QKD key (PPK)" },
  { id: "hybrid-1024", name: "ECP-384 and ML-KEM-1024" },
];
/** The lane's own exchange. */
export const LANE: ExchangeId = "hybrid-ppk";

export const LOSSES = ["0", "0.5", "2", "5", "10"] as const;
/** The packets of each exchange of a setup: those of the request and those of the answer. */
export type Shape = readonly (readonly [number, number])[];
/** strongSwan's, counted in charon's log: IKE_SA_INIT, IKE_INTERMEDIATE with ML-KEM in fragments, IKE_AUTH. */
export const SHAPES: Record<ExchangeId, Shape> = {
  classical: [[1, 1], [1, 1]], hybrid: [[1, 1], [2, 1], [1, 1]], "hybrid-ppk": [[1, 1], [2, 1], [1, 1]], "hybrid-1024": [[1, 1], [2, 2], [1, 1]],
};
/** openiked cuts IPv4 messages at 576 bytes (IKEV2_MAXLEN_IPV4_FRAG in its iked/ikev2.h), which makes four pieces of 1,568 bytes. */
export const OPENIKED_SHAPE: Shape = [[1, 1], [4, 4], [1, 1]];

/** The setups measured on the line that loses packets, with the wait before a message is sent again: each wait is `factor` times the last. */
export type LossyId = "classical" | "hybrid" | "hybrid-1024" | "hybrid-1024-2s";
export const LOSSY: readonly { id: LossyId; exchange: ExchangeId; firstS: number; factor: number }[] = [
  { id: "classical", exchange: "classical", firstS: 4, factor: 1.8 }, { id: "hybrid", exchange: "hybrid", firstS: 4, factor: 1.8 },
  { id: "hybrid-1024", exchange: "hybrid-1024", firstS: 4, factor: 1.8 }, { id: "hybrid-1024-2s", exchange: "hybrid-1024", firstS: 2, factor: 2 },
];
/** One way between the ends in those measurements. */
export const LOSSY_ONE_WAY_S = 0.05;

const choose = (n: number, k: number): number => (k === 0 ? 1 : (choose(n, k - 1) * (n - k + 1)) / k);
/** The chance that k of n packets are lost. */
const lost = (n: number, k: number, p: number) => choose(n, k) * p ** k * (1 - p) ** (n - k);

/** Both programs send a message again this often and then give up: charon.retransmit_tries, and IKED_RETRANSMIT_TRIES in iked.h. */
export const RETRIES = 5;
/** Seconds after which a responder drops a setup that is not finished: charon.half_open_timeout, and IKED_IKE_SA_EXCHANGE_TIMEOUT in iked.h. */
export const DROPS_AFTER_S = { strongswan: 30, openiked: 300 } as const;

/** One exchange: the chance that the request is complete at the responder after `arrived` retransmissions and the answer at the initiator after `done`. */
function outcomes([request, answer]: readonly [number, number], loss: number): { arrived: number; done: number; chance: number }[] {
  const out: { arrived: number; done: number; chance: number }[] = [];
  /** The chance that so many pieces of the request are still missing before this attempt. */
  let missing: number[] = Array.from({ length: request + 1 }, (_, a) => (a === request ? 1 : 0));
  for (let arrived = 0; arrived <= RETRIES; arrived++) {
    const next = missing.map(() => 0);
    missing.forEach((chance, a) => { for (let k = 0; k <= a; k++) next[k] += chance * lost(a, k, loss); });
    // The answer goes out when the request is complete, and again whenever the first piece of a repeated request arrives.
    let left = Array.from({ length: answer + 1 }, (_, b) => next[0] * lost(answer, b, loss));
    for (let done = arrived; done <= RETRIES; done++) {
      out.push({ arrived, done, chance: left[0] });
      const again = left.map(() => 0);
      left.forEach((chance, b) => {
        if (b === 0) return;
        again[b] += chance * loss;
        for (let k = 0; k <= b; k++) again[k] += chance * (1 - loss) * lost(b, k, loss);
      });
      left = again;
    }
    missing = next.map((chance, a) => (a === 0 ? 0 : chance));
  }
  return out;
}

/**
 * A setup in which every packet is lost with probability `loss`, on its own: the mean time in seconds of those that come up, a
 * round trip for each exchange and the waits, and the share that does not. Each end keeps the pieces it has, and when the wait
 * is over the whole request is sent again (RFC 7383 section 2.6.1). The responder counts from the first request it gets to the last
 * one; a first request that comes again after it has dropped the setup begins a new one.
 */
export function setup(shape: Shape, loss: number, firstS: number, factor: number, dropsAfterS: number, oneWayS = LOSSY_ONE_WAY_S): { meanS: number; sdS: number; unfinished: number } {
  const waited = Array.from({ length: RETRIES + 1 }, (_, k) => Array.from({ length: k }, (_, i) => firstS * factor ** i).reduce((a, b) => a + b, 0));
  let ways = [{ total: 0, counted: 0, chance: 1 }];
  shape.forEach((exchange, n) => {
    const each = outcomes(exchange, loss);
    ways = ways.flatMap((w) => each.filter((o) => o.chance > 0).map((o) => {
      const here = n === 0 ? waited[o.done] - waited[o.arrived] : waited[n === shape.length - 1 ? o.arrived : o.done] + 2 * oneWayS;
      return { total: w.total + waited[o.done] + 2 * oneWayS, counted: n === 0 && here > dropsAfterS ? 0 : w.counted + here, chance: w.chance * o.chance };
    })).filter((w) => w.counted <= dropsAfterS);
  });
  const up = ways.reduce((sum, w) => sum + w.chance, 0), meanS = ways.reduce((sum, w) => sum + w.chance * w.total, 0) / up;
  return { meanS, sdS: Math.sqrt(ways.reduce((sum, w) => sum + w.chance * (w.total - meanS) ** 2, 0) / up), unfinished: 1 - up };
}
/** The mean in seconds for strongSwan with these waits. */
export const strongswanSeconds = (exchange: ExchangeId, loss: number, firstS: number, factor: number) => setup(SHAPES[exchange], loss, firstS, factor, DROPS_AFTER_S.strongswan).meanS;
export const openikedSeconds = (loss: number) => setup(OPENIKED_SHAPE, loss, 2, 2, DROPS_AFTER_S.openiked).meanS;
export const nameOf = (id: ExchangeId) => EXCHANGES.find((e) => e.id === id)!.name;
/** A mean handshake in seconds, 50 ms each way, with that share of the packets lost. */
type Cell = { runs: number; unfinished: number; ms: { mean: number; sem: number } };
export const lossyCell = (id: LossyId, loss: (typeof LOSSES)[number]) => (MEASURED.lossy as Record<string, Record<string, Cell>>)[id][loss];
export const lossyMean = (id: LossyId, loss: (typeof LOSSES)[number]) => lossyCell(id, loss).ms.mean / 1000;
/** The handshakes on the lossy lines that did not come up, which are in no mean. */
export const unfinished = LOSSY.flatMap(({ id }) => LOSSES.map((l) => lossyCell(id, l).unfinished)).reduce((a, b) => a + b);

/** Each round trip crosses the 10 ms twice, so the added time counts them. */
export const roundTrips = (id: ExchangeId) => (MEASURED.handshake["10"][id].ms.median - MEASURED.handshake["0"][id].ms.median) / 20;

/**
 * Herzinger et al., arXiv:2610.32356v1, Figure 15: openiked with ML-KEM-1024 in IKE_INTERMEDIATE ("ADDKE"), 50 ms each way, on
 * two machines. Mean seconds for LOSSES, read from the vector drawing in the paper's arXiv source, where a second is 21.5 units.
 */
export const OPENIKED = { arxiv: "2610.32356v1", at10Mbit: [0.323, 0.520, 1.097, 1.843, 4.588], at100Mbit: [0.322, 0.396, 0.819, 1.628, 4.574] } as const;

/** Alia et al., arXiv:2405.04415v1: a QKD link and IPsec tunnels with AES-256-GCM between two data centres in Singapore. */
export const FIELD = { arxiv: "2405.04415v1", km: 46, lossDb: 11.15, keyBps: 7400, refreshS: 120, tunnelGbps: 80, tunnels: 12, totalGbps: 99.62 } as const;

export const KEY_BITS = 256;
/** ARNIKA_INTERVAL as shipped, in seconds. */
export const ROTATION_S = 30;
/** What one tunnel asks of a link, in bit/s, when it takes one key each time. */
export const demandBps = (everyS: number) => KEY_BITS / everyS;

export const RELAY_EVERY_KM = 50;
/** One link of this length, by the repository's finite-key model with its shipped parameters. */
export const linkBps = (km: number) => skrBpsForLink(BUNDLED_PARAMS, { km });
/** The same length cut into equal links of at most RELAY_EVERY_KM by trusted nodes, each link with devices of its own. */
export const chainBps = (km: number) => linkBps(km / Math.max(1, Math.ceil(km / RELAY_EVERY_KM)));

/** Gigabytes that ESP carries here between two keys. */
export const gigabytesPerKey = () => (MEASURED.traffic.gbps.esp.median * ROTATION_S) / 8;

/** What the page draws, and with `ownWaitS` the reader's own line. */
export function costsCsv(ownWaitS?: number): Record<string, unknown>[] {
  const m = MEASURED;
  const row = (part: string, what: string, value: number, unit: string, source = `measured here, ${m.runs_of[part.split(";")[0] as "handshake" | "traffic"].measured}`) => ({ part, what, value, unit, source });
  const lossyHere = `measured here, ${m.runs_of.lossy.measured}`;
  return [
    ...EXCHANGES.flatMap(({ id, name }) => [
      row("handshake", name, m.handshake["0"][id].bytes, "bytes"), row("handshake", name, m.handshake["0"][id].packets, "packets"),
      row("handshake; no added delay", name, m.handshake["0"][id].ms.median, "ms (median)"), row("handshake; 10 ms each way", name, m.handshake["10"][id].ms.median, "ms (median)"),
    ]),
    ...LOSSY.flatMap(({ id, exchange, firstS, factor }) => LOSSES.flatMap((l) => [
      row(`handshake; 50 ms each way; ${l} % lost; first wait ${firstS} s`, nameOf(exchange), lossyMean(id, l), "s (mean)", lossyHere),
      row(`handshake; 50 ms each way; ${l} % lost; first wait ${firstS} s`, nameOf(exchange), lossyCell(id, l).ms.sem / 1000, "s (standard error of the mean)", lossyHere),
      row(`handshake; 50 ms each way; ${l} % lost; first wait ${firstS} s`, nameOf(exchange), Number(strongswanSeconds(exchange, Number(l) / 100, firstS, factor).toFixed(3)), "s (mean)", "calculated"),
    ])),
    ...LOSSES.flatMap((l, i) => [[OPENIKED.at10Mbit, 10], [OPENIKED.at100Mbit, 100]].map(([v, mbit]) =>
      row(`handshake; 50 ms each way; ${l} % lost`, `openiked; ML-KEM-1024; ${mbit as number} Mbit/s`, (v as readonly number[])[i], "s (mean)", `arXiv:${OPENIKED.arxiv}`))),
    ...(ownWaitS === undefined ? [] : LOSSES.map((l) =>
      row(`handshake; 50 ms each way; ${l} % lost; first wait ${ownWaitS} s`, nameOf(LANE), Number(strongswanSeconds(LANE, Number(l) / 100, ownWaitS, 1.8).toFixed(3)), "s (mean)", "calculated"))),
    ...Object.entries(m.traffic.gbps).map(([k, v]) => row("traffic; one TCP stream", k, v.median, "Gbit/s (median)")),
    ...Array.from({ length: 21 }, (_, i) => i * 10).flatMap((km) => [
      row(`key rate at ${km} km`, "one link", linkBps(km), "bit/s", "model of this repository"), row(`key rate at ${km} km`, `a trusted node at least every ${RELAY_EVERY_KM} km`, chainBps(km), "bit/s", "model of this repository"),
    ]),
    row(`key rate at ${FIELD.km} km`, "field trial", FIELD.keyBps, "bit/s", `arXiv:${FIELD.arxiv}`), row("traffic; one tunnel", "field trial", FIELD.tunnelGbps, "Gbit/s", `arXiv:${FIELD.arxiv}`),
  ];
}
