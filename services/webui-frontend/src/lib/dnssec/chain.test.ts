/**
 * The chain of trust of /dnssec: the validator follows the public DNS from IANA's trust anchors to com.'s keys, on records of one day;
 * the lab's chain holds with each algorithm in turn and with different ones in its zones; each way of breaking it stops the
 * walk where it should; and each step lights links the figure has.
 */
import { shake256 } from "@noble/hashes/sha3.js";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import DnssecChainFigure from "../../components/DnssecChainFigure";
import type { AlgorithmNumber } from "./algorithms";
import { CHAIN_BREAKS, chainSteps, makeChain, walkChain, type ChainLink } from "./chain";
import { IANA_ANCHORS, READ_AT, ROOT_TO_COM } from "./fixtures/rootToCom";
import type { DsRdata, RrsigRdata, TypeName } from "./wire";
import { TYPE } from "./wire";
import { readZoneFile } from "./zoneFile";
import { rrset } from "./zone";

let n = 0;
const random = (len: number) => shake256(new TextEncoder().encode(`chain/${n++}`), { dkLen: len });
const NOW = Date.UTC(2026, 11, 29, 12) / 1000;
const brief = (steps: ReturnType<typeof walkChain>) => steps.map((s) => `${s.zone} ${s.what}${s.ok ? "" : " refused"}`);
const ALL = [".", "example.", "lab.example."].flatMap((z) => [`${z} DS`, `${z} DNSKEY`, `${z} signed`]);

describe("the public DNS, read on 2026-12-29", () => {
  const records = readZoneFile(ROOT_TO_COM.trim());
  const sigs = (owner: string, type: TypeName) => records.map((r) => ({ owner: r.owner, rdata: r.rdata }))
    .filter((r): r is { owner: string; rdata: RrsigRdata } => r.owner === owner && r.rdata.type === "RRSIG" && r.rdata.typeCovered === TYPE[type]).map((r) => r.rdata);
  const set = (owner: string, type: TypeName) => [rrset(records, owner, type), sigs(owner, type)] as const;
  const [rootKeys, rootSigs] = set(".", "DNSKEY"), [ds, dsSigs] = set("com.", "DS"), [comKeys, comSigs] = set("com.", "DNSKEY");
  const anchors = readZoneFile(IANA_ANCHORS.join("\n")).map((r) => r.rdata as DsRdata);
  // com.'s own keys end the walk: what its ZSK signs stands here for its signed DNSKEY RRset again.
  const links: ChainLink[] = [{ zone: ".", dnskeys: rootKeys, dnskeySigs: rootSigs, next: ds, nextSigs: dsSigs },
    { zone: "com.", dnskeys: comKeys, dnskeySigs: comSigs, next: comKeys, nextSigs: comSigs }];

  it("leads from IANA's anchors over the root's RSA to com.'s P-256 keys", () => {
    expect([rootKeys.length, ds.length, comKeys.length]).toEqual([4, 1, 2]);
    const steps = walkChain(anchors, links, READ_AT);
    expect(brief(steps)).toEqual([". DS", ". DNSKEY", ". signed", "com. DS", "com. DNSKEY", "com. signed"]);
    expect(steps[1].note).toContain("key tag 38696, algorithm 8");
    expect(steps[4].note).toContain("key tag 19718, algorithm 13");
  });

  it("and not a month later, nor from the older anchor alone, whose key no longer signs", () => {
    expect(brief(walkChain(anchors, links, READ_AT + 30 * 86_400))).toEqual([". DS", ". DNSKEY refused"]);
    expect(brief(walkChain(anchors.slice(0, 1), links, READ_AT))).toEqual([". DS", ". DNSKEY refused"]);
  });
});

describe("the lab's chain", () => {
  const each: AlgorithmNumber[][] = [[13, 13, 18], [18, 18, 18], [15, 13, 15], [8, 13, 18], [18, 15, 8]];
  it.each(each.map((a) => [a.join(", "), a] as const))("algorithms %s: every link holds", async (_, algorithms) => {
    const c = await makeChain(algorithms, random, NOW);
    expect(brief(walkChain([c.anchor], c.links, NOW))).toEqual(ALL);
    expect(c.keys.map((k) => k.ksk.algorithm)).toEqual(algorithms);
  });

  it("each break stops the walk at its link", async () => {
    const stops = { anchor: [". DS refused"], signature: [". DS", ". DNSKEY", ". signed refused"], rolled: [...ALL.slice(0, 6), "lab.example. DS refused"] };
    for (const { id } of CHAIN_BREAKS) {
      const c = await makeChain([13, 15, 18], random, NOW, id);
      expect(brief(walkChain([c.anchor], c.links, NOW)), id).toEqual(stops[id]);
      const last = chainSteps(c).at(-1)!;
      expect([last.check!.ok, last.text.includes(": refused, ")]).toEqual([false, true]);
    }
  });

  it("each step lights links of the figure, all twelve in the end", async () => {
    const c = await makeChain([13, 13, 18], random, NOW), steps = chainSteps(c), lights = steps.flatMap((s) => s.lights);
    const svg = renderToStaticMarkup(createElement(DnssecChainFigure, { chain: c, reached: lights, at: [], failed: false, moving: false }));
    const drawn = [...svg.matchAll(/data-link="([^"]*)" data-state="followed"/g)].map((m) => m[1].replace("&gt;", ">"));
    expect(new Set(lights).size).toBe(12);
    expect(drawn.sort()).toEqual([...lights].sort());
  });
});
