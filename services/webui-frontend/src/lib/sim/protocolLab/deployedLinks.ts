/**
 * Deployed links with both the loss and the secret-key rate that their sources report: those of this page's networks, read from
 * publishedNetworks.ts, and MORE below. Many were found with the QRO-Route data set (I. Cvitić, Zenodo 25732176, CC BY 4.0); every number was then
 * read in the source itself. A rate stands beside the loss of its own channel: Madrid's from the table of OPENQKD D8.7, which has the loss as the
 * devices measured it, for links between neighbours. Left out are its systems for which only the loss of the span, or of another band, is given.
 */
import { PRESETS, quantityValue, type PresetLink, type Protocol, type TopologyPreset } from "./publishedNetworks";

export type Kind = "weak pulses" | "single photons" | "entangled photons" | "continuous variables";
export const KINDS: readonly Kind[] = ["weak pulses", "single photons", "entangled photons", "continuous variables"];

export interface DeployedLink {
  network: string;
  link: string;
  /** Of the demonstration, or else of the report. */
  year: number;
  kind: Kind;
  lossDb: number;
  /** As the source prints them. */
  loss: string;
  /** What the loss includes, where the source says it plainly. */
  lossOf?: string;
  rate: string;
  kbps: number;
  /** How the rate was obtained, as far as the source says it. */
  how: string;
  source: string;
  url: string;
}

type Row = Omit<DeployedLink, "lossDb" | "loss" | "kbps" | "rate">;
/** A row with its loss and rate as printed: "28 dB" and "2.0 kbit/s". */
const row = (about: Row, db: string, rate: string): DeployedLink =>
  ({ ...about, loss: `${db} dB`, lossDb: Number(db), rate, kbps: Number(rate.split(" ")[0]) * ({ "bit/s": 1e-3, "kbit/s": 1, "Mbit/s": 1e3 } as Record<string, number>)[rate.split(" ")[1]] });

/** Toshiba's systems, as the source says. */
const UKQN = { network: "UK Quantum Network", year: 2024, kind: "weak pulses", source: "National Dark Fibre Facility, case study (2024), Table 1", url: "https://www.ndff.ac.uk/news/case-study-uk-quantum-network" } as const;
const TRIESTE = { network: "Trieste, Ljubljana and Rijeka", year: 2023, kind: "weak pulses", how: "a finite key", source: "Ribezzo et al., arXiv:2203.11359, Table I", url: "https://arxiv.org/abs/2203.11359" } as const;
const SLOVAKIA = { network: "Western Slovakia", year: 2026, kind: "entangled photons", source: "Borges et al., arXiv:2611.17265, Fig. 1 and section 3.2", url: "https://arxiv.org/abs/2611.17265" } as const;
const SWEDEN = { network: "Linköping to Stockholm", year: 2026, kind: "weak pulses", source: "Clason et al., arXiv:2606.06107", url: "https://arxiv.org/abs/2606.06107" } as const;
/** The links between neighbours of OPENQKD D8.7, section 3.18: from, to, km of npj Quantum Inf. 10, 80, Fig. 2, and for each channel its THz, dB and kbit/s. */
const MADRID: readonly [string, string, string, readonly (readonly [string, string, string])[]][] = [
  ["Concepción", "Distrito", "15.3", [["193.4", "19.8", "0.09"]]], ["Concepción", "Norte", "8.1", [["193.7", "11.1", "7.4"]]],
  ["Norte", "Distrito", "15", [["193.7", "10.2", "8.4"], ["193.8", "10.5", "8.1"]]], ["Norte", "Quevedo", "3.9", [["193.7", "5.1", "9.0"], ["193.8", "5.2", "3.2"]]],
  ["Quevedo", "Norte", "3.9", [["193.7", "3.8", "8.7"], ["193.8", "4.3", "12"]]], ["Quevedo", "Quijote", "7.8", [["193.7", "4.8", "11"], ["193.8", "5.9", "7.8"]]],
  ["Quijote", "Quevedo", "7.8", [["193.7", "6.6", "4.5"], ["193.8", "6.9", "10"]]], ["Quijote", "Quintín", "24.1", [["193.7", "11.4", "5.5"], ["193.8", "11.8", "6.2"]]],
  ["Quirón", "Quijote", "24.5", [["193.7", "12.1", "3.3"]]],
];

const MORE: readonly DeployedLink[] = [
  row({ ...UKQN, link: "Cambridge to Telehouse, 128 km", how: "over 345 days, beside 100 Gb/s of data" }, "28", "2.0 kbit/s"),
  row({ ...UKQN, link: "Telehouse to Reading, 112 km", how: "initial measurements" }, "24", "1.5 kbit/s"),
  row({ ...UKQN, link: "Reading to Froxfield, 51 km", how: "not said" }, "11", "10.6 kbit/s"),
  row({ ...UKQN, link: "Froxfield to Bradley Stoke, 95 km", how: "not said" }, "20", "6.3 kbit/s"),
  row({ network: "Padua", link: "ICT Center to Mathematics, 3.4 km", year: 2021, kind: "weak pulses", how: "a finite key, one hour", source: "Avesani et al., arXiv:2012.08457", url: "https://arxiv.org/abs/2012.08457" }, "9", "11.5 kbit/s"),
  row({ network: "Padua", link: "VSIX to ICT Center, 13 km", year: 2022, kind: "weak pulses", how: "a finite key, average of 24 hours, beside data light", source: "Avesani et al., arXiv:2109.13558", url: "https://arxiv.org/abs/2109.13558" }, "6.7", "1.7 kbit/s"),
  row({ network: "Florence", link: "a loop of about 40 km", lossOf: "the fibre", year: 2019, kind: "weak pulses", how: "a finite key with a repeated test pattern, average of four hours, beside a synchronization light", source: "Bacco et al., EPJ Quantum Technol. 6, 5 (2019)", url: "https://doi.org/10.1140/epjqt/s40507-019-0075-x" }, "21", "3.40 kbit/s"),
  row({ ...TRIESTE, link: "Trieste to Postojna" }, "14", "2.08 kbit/s"), row({ ...TRIESTE, link: "Ljubljana to Postojna" }, "14.3", "3.13 kbit/s"), row({ ...TRIESTE, link: "Trieste to Rijeka" }, "25", "610 bit/s"),
  row({ network: "Lower Saxony", link: "Hannover to Braunschweig, 79 km", lossOf: "the fibre", year: 2024, kind: "single photons", how: "worked out for a finite key from states that were set one at a time, average of 35 hours; 10.93 kbit/s without that limit", source: "Yang et al., Light Sci. Appl. 13, 150 (2024)", url: "https://doi.org/10.1038/s41377-024-01488-0" }, "25.49", "5.35 kbit/s"),
  row({ network: "Barcelona", link: "ICFO to CTTI, 25 km", year: 2023, kind: "continuous variables", how: "without the limit of a finite key; the key was worked out afterwards", source: "OPENQKD deliverable D8.7, section 3.17", url: "https://openqkd.eu/wp-content/uploads/2024/05/D8-7.pdf" }, "5.5", "112 kbit/s"),
  row({ ...SLOVAKIA, link: "Trnava to Trenčín, 109 km", how: "the key that came out; 1.2 times the authors' bound for a finite key, within one standard deviation" }, "24.703", "13.5 bit/s"),
  row({ ...SLOVAKIA, link: "Bratislava to Nitra through Trnava, 143 km", how: "the key that came out; the authors' bound for a finite key is zero here" }, "32.1", "4.3 bit/s"),
  row({ ...SWEDEN, link: "Linköping to Nyköping, 110 km, superconducting detectors", how: "a finite key" }, "23", "4.75 kbit/s"),
  row({ ...SWEDEN, link: "Linköping to Nyköping, 110 km, its own InGaAs detector", how: "a finite key" }, "23", "0.16 kbit/s"),
  row({ ...SWEDEN, link: "Nyköping to Stockholm, 160 km", how: "a finite key" }, "36", "24.6 bit/s"),
  ...MADRID.flatMap(([a, b, km, channels]) => channels.map(([thz, db, kbps]) => row({ network: "Madrid (MadQCI)", link: `${a} to ${b}, ${km} km, ${thz} THz`, lossOf: "as the devices measured it, above the span's", year: 2023, kind: "continuous variables", how: "as the devices reported it",
    source: "OPENQKD deliverable D8.7, section 3.18", url: "https://openqkd.eu/wp-content/uploads/2024/05/D8-7.pdf#page=55" }, db, `${kbps} kbit/s`))),
];

/** How the rates of this page's networks were obtained, in the words of their sources. */
const HOW: Record<string, string> = {
  "cambridge-2019": "average over 580 days", "secoqc-vienna-2008 SIE-BRT": "average over 24 hours", "secoqc-vienna-2008 ERD-GUD": "average over 57 hours", "secoqc-vienna-2008 ERD-BRT": "said only as almost equal to a criterion of 1 kbit/s",
  "tokyo-2010 K2-O2": "average over 24 hours", "tokyo-2010 K1-O1": "average, an estimate without the limit of a finite key", "tokyo-2010 K1-K2": "average of about four hours; secure against individual attacks", "tokyo-2010 O1-O2": "in a run of about three days",
  "thuringia-2026 SND-ERF": "average over 22 days", "thuringia-2026 ERF-IOF": "over two days", "nicosia N2-N1": "average over 73 days, while the network's switch chose this link", "nicosia N2-N4": "average over 73 days, while the network's switch chose this link", nicosia: "average over 73 days",
};

const kindOf = (p: Protocol): Kind => p === "cv-qkd" ? "continuous variables" : p === "bbm92" || p === "entanglement" ? "entangled photons" : "weak pulses";

function ofPage({ meta, links, switchedAway }: TopologyPreset): DeployedLink[] {
  const id = meta.id.replace(/^nicosia.*/, "nicosia"), all: PresetLink[] = [...links, ...(switchedAway ? [switchedAway] : [])];
  return all.flatMap((l) => l.kind === "qkd" && l.loss && l.rate && !l.lossIsNotTheQuantumChannels ? [{
    network: meta.title.replace(/ \(.*| quantum network.*| QKD Network.*| medical-data.*/, ""), link: `${l.id.replace("-", " to ")}${l.length ? `, ${l.length.printed} ${l.length.unit}` : ""}`,
    year: Number(/\((\d{4})\)/.exec(meta.title)?.[1]), kind: kindOf(l.protocol), lossDb: quantityValue(l.loss), loss: `${/^[~><]$/.test(l.loss.qualifier ?? "") ? l.loss.qualifier : ""}${l.loss.printed} dB`,
    lossOf: id === "cambridge-2019" ? "the fibre" : /\((the whole quantum channel; [^)]+)\)/.exec(l.loss.ref)?.[1],
    kbps: quantityValue(l.rate) / 1000, rate: `${l.rate.printed} ${l.rate.unit.replace("bps", "bit/s")}`, how: HOW[`${id} ${l.id}`] ?? HOW[id], source: meta.citation, url: meta.url,
  }] : []);
}

/** Every rate, the least loss first. Nicosia is two networks on this page, one for each position of its switch, and counts once. */
export const DEPLOYED: readonly DeployedLink[] = [...new Map([...PRESETS.flatMap(ofPage), ...MORE].map((l) => [`${l.network} ${l.link}`, l])).values()].sort((a, b) => a.lossDb - b.lossDb || b.kbps - a.kbps);

/** Documents, and not their sections. */
export const SOURCES = new Set(DEPLOYED.map((l) => l.url.split("#")[0])).size;

/** Of two links with the same kind of light that lose nearly the same, the pair whose rates lie the furthest apart. */
export function furthestApart(links: readonly DeployedLink[], withinDb: number): { fast: DeployedLink; slow: DeployedLink; times: number } {
  let best = { fast: links[0], slow: links[0], times: 1 };
  for (const fast of links) for (const slow of links) {
    if (fast.kind === slow.kind && Math.abs(fast.lossDb - slow.lossDb) < withinDb && fast.kbps / slow.kbps > best.times) best = { fast, slow, times: fast.kbps / slow.kbps };
  }
  return best;
}
