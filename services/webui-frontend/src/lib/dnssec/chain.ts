/**
 * An authentication chain (RFC 4033 section 2): from a trust anchor over the root and example. to the A record of www.lab.example.,
 * DNSKEY and DS RRsets in turn, each vouching for the next. Three zones made in the tab, each with a KSK and a ZSK of its own
 * algorithm, and a validator that follows any such chain, the public DNS's too (chain.test.ts). Left out: the denial of a DS, so a
 * chain without one is refused here and not found insecure.
 */
import type { ReplayStep } from "../replay/replay";
import { after, all, ALGORITHMS, type AlgorithmNumber, type MaybePromise, type Random } from "./algorithms";
import { checkRrsigs } from "./validate";
import { compareBytes, DIGEST_SHA256, dsDigest, dsOf, keyTag, rdataWire, ZONE_KEY_FLAG, type DnskeyRdata, type DsRdata, type Rr, type RrsigRdata } from "./wire";
import { dnskeyOf, makeKeys, ORIGIN, rrset, rrsigOver, TTL, zoneData, type ZoneKeys } from "./zone";

export const CHAIN_ZONES = [".", "example.", ORIGIN] as const;
/** What each zone's ZSK signs for the next step: the DS of the zone below, and at the end the answer. */
export const SIGNED_IN = ["DS of example.", `DS of ${ORIGIN}`, `www.${ORIGIN} A`] as const;

/** What a validator gets from one zone on its way down. */
export interface ChainLink {
  zone: string;
  dnskeys: Rr[];
  dnskeySigs: RrsigRdata[];
  /** The DS RRset of the zone below, or the answer at the end of the chain. */
  next: Rr[];
  nextSigs: RrsigRdata[];
}
export type ChainBreakId = "anchor" | "rolled" | "signature";
export const CHAIN_BREAKS: readonly { id: ChainBreakId; label: string }[] = [
  { id: "anchor", label: "the validator trusts another root key" },
  { id: "rolled", label: `${ORIGIN} has a new KSK, its parent still the old DS` },
  { id: "signature", label: "one bit of the signature over example.'s DS record is turned" },
];
export interface Chain { anchor: DsRdata; links: ChainLink[]; keys: { ksk: DnskeyRdata; zsk: DnskeyRdata }[]; now: number }

const DAY = 86_400;
const sigOf = (rr: Rr) => rr.rdata as RrsigRdata;

/** The three zones, signed, and the anchor a validator would be configured with; `broken` as CHAIN_BREAKS says. */
export function makeChain(algorithms: readonly AlgorithmNumber[], random: Random, now: number, broken?: ChainBreakId): MaybePromise<Chain> {
  const spare = broken === "anchor" ? algorithms[0] : algorithms[2];
  return after(all([...algorithms, spare].map((a) => makeKeys(a, random))), (made: ZoneKeys[]) => {
    const keys = made.slice(0, 3).map((k) => ({ pair: k, ksk: dnskeyOf(k.ksk, true), zsk: dnskeyOf(k.zsk, false) }));
    const other = dnskeyOf(made[3].ksk, true);
    // The DS the parent publishes, or for the root the anchor: of the key it has now, but where the break says of another.
    const ds = keys.map((k, i) => dsOf(CHAIN_ZONES[i], (broken === "anchor" && i === 0) || (broken === "rolled" && i === 2) ? other : k.ksk));
    const links = keys.map((k, i) => {
      const zone = CHAIN_ZONES[i], times = { origin: zone, inception: now - DAY, expiration: now + 13 * DAY };
      const dnskeys: Rr[] = [k.ksk, k.zsk].map((rdata) => ({ owner: zone, ttl: TTL, rdata }));
      const next: Rr[] = i < 2 ? [{ owner: CHAIN_ZONES[i + 1], ttl: TTL, rdata: ds[i + 1] }] : rrset(zoneData(ORIGIN, 1), `www.${ORIGIN}`, "A");
      return after(all([rrsigOver(dnskeys, k.pair.ksk, k.ksk, times), rrsigOver(next, k.pair.zsk, k.zsk, times)]), ([a, b]): ChainLink => {
        const nextSig = sigOf(b), turned = broken === "signature" && i === 0;
        return { zone, dnskeys, dnskeySigs: [sigOf(a)], next,
          nextSigs: [turned ? { ...nextSig, signature: Uint8Array.from(nextSig.signature, (v, j) => (j === 7 ? v ^ 1 : v)) } : nextSig] };
      });
    });
    return after(all(links), (ls) => ({ anchor: ds[0], links: ls, keys: keys.map(({ ksk, zsk }) => ({ ksk, zsk })), now }));
  });
}

export interface ChainStep { zone: string; what: "DS" | "DNSKEY" | "signed"; ok: boolean; note: string }

/** RFC 4035 section 5.2 at each zone and section 5.3 for each signature, from the anchor down to the first check that fails. */
export function walkChain(anchors: readonly DsRdata[], links: readonly ChainLink[], now: number): ChainStep[] {
  const steps: ChainStep[] = [];
  let trusted = anchors;
  for (const { zone, dnskeys, dnskeySigs, next, nextSigs } of links) {
    const keys = dnskeys.map((r) => r.rdata).filter((r): r is DnskeyRdata => r.type === "DNSKEY");
    const entry = keys.filter((k) => (k.flags & ZONE_KEY_FLAG) !== 0 && trusted.some((d) => d.digestType === DIGEST_SHA256 && d.algorithm === k.algorithm
      && d.keyTag === keyTag(rdataWire(k)) && compareBytes(d.digest, dsDigest(zone, rdataWire(k))) === 0));
    steps.push({ zone, what: "DS", ok: entry.length > 0, note: entry.length
      ? `the key with tag ${entry.map((k) => keyTag(rdataWire(k))).join(" and ")} has the algorithm and the SHA-256 digest of the DS`
      : `no key of the zone has the digest of the DS, whose key tag is ${trusted.map((d) => d.keyTag).join(" and ")}` });
    if (!entry.length) return steps;
    const set = checkRrsigs(dnskeys, dnskeySigs, entry, zone, now);
    steps.push({ zone, what: "DNSKEY", ...set });
    if (!set.ok) return steps;
    const signed = checkRrsigs(next, nextSigs, keys, zone, now);
    steps.push({ zone, what: "signed", ...signed });
    if (!signed.ok) return steps;
    trusted = next.map((r) => r.rdata).filter((r): r is DsRdata => r.type === "DS");
  }
  return steps;
}

/** The validator's way as a replay; `lights` name the links of components/DnssecChainFigure.tsx, by the zone's place in the chain. */
export function chainSteps(chain: Chain): ReplayStep[] {
  return walkChain([chain.anchor], chain.links, chain.now).map((s): ReplayStep => {
    const i = CHAIN_ZONES.indexOf(s.zone as (typeof CHAIN_ZONES)[number]), zone = s.zone === "." ? "the root" : s.zone;
    const [label, asks] = s.what === "DS" ? [i ? `DS leads to ${zone}` : "trust anchor", i ? `The DS from ${i === 1 ? "the root" : CHAIN_ZONES[i - 1]} leads to ${zone}'s KSK` : "The trust anchor leads to the root's KSK"]
      : s.what === "DNSKEY" ? [`${zone} DNSKEY RRset`, `That KSK signs the DNSKEY RRset of ${zone}, the ZSK with it`]
        : [SIGNED_IN[i], `The ZSK of ${zone} signs the ${i < 2 ? SIGNED_IN[i] : `answer, ${SIGNED_IN[i]}`}`];
    return { label, text: `${asks}: ${s.ok ? "" : "refused, "}${s.note}.`, check: { name: label, ok: s.ok },
      lights: (s.what === "DS" ? ["DS>KSK"] : s.what === "DNSKEY" ? ["KSK>DNSKEY RRset"] : ["DNSKEY RRset>ZSK", "ZSK>signed"]).map((l) => `${i} ${l}`) };
  });
}

/** The algorithm's short name for a box, "8 RSASHA256". */
export const algorithmName = (a: number) => `${a} ${ALGORITHMS[a as AlgorithmNumber]?.mnemonic ?? ""}`.trim();
