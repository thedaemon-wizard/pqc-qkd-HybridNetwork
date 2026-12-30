/**
 * The certificates under a QKD network's control layer: the table of X.1716's reference points against what was typed
 * from the Recommendation, the hierarchy and its CRL, the refusal of the revoked relay and of nothing else, and the
 * re-route that avoids it or says that the network has none (checklist rows 4.4c.36 and 4.4c.37).
 */
import { describe, expect, it } from "vitest";

import { CRL_CHECK } from "../../pki/crl";
import { commonName } from "../../pki/x509";
import {
  accepted, checkElement, CONTROL_PKI_ALG, controlRoute, REFERENCE_POINTS, relaysOf, reroutable, rerouteSteps, runControlPki,
} from "./controlPki";
import { PRESETS, presetById } from "./publishedNetworks";

/**
 * ITU-T X.1716 (10/2024) Table 1, cell by cell (row, column, points), with the clause that describes the pair and how
 * that clause words the check: M mutual, O one-sided (the first named verifies), X outside its scope, N the pair the
 * page only names; C a cryptographic scheme, E one that can be explicit or implicit.
 */
const TABLE_1: [string, string, string, string, string][] = [
  ["application", "application", "Ax", "9.2.6", "X"],
  ["KSA", "application", "Ak", "9.2.5", "N"],
  ["KSA", "KSA", "Kx-2", "9.2.8", "MC"],
  ["KMA", "KSA", "KMi", "9.2.4", "ME"],
  ["KMA", "KMA", "Kx-1", "9.2.7", "MC"],
  ["KM", "QKD module", "Kq-1,Kq-2", "9.2.3", "OE"],
  ["QKD module", "QKD module", "Qqc,Qsync,Qdist", "9.2.2", "X"],
  ["QKDN controller", "KM", "Ck", "9.2.9", "ME"],
  ["QKDN controller", "QKD module", "Cq", "9.2.11", "OE"],
  ["QKDN controller", "QKDN controller", "Cx", "9.2.14", "MC"],
  ["QKDN manager", "KM", "Mk", "9.2.10", "ME"],
  ["QKDN manager", "QKD module", "Mq", "9.2.12", "OE"],
  ["QKDN manager", "QKDN controller", "Mc", "9.2.13", "ME"],
];

describe("the table of reference points", () => {
  it("has Table 1's pairs, points and clauses, and how each clause words the check", () => {
    const rows = REFERENCE_POINTS.map((r) => {
      const how = r.checks === null ? (r.points[0] === "Ak" ? "N" : "X")
        : (r.checks === "each verifies the other" ? "M" : "O") + (r.scheme === "cryptographic" ? "C" : "E");
      return [...r.joins, r.points.join(","), r.clause, how];
    });
    const sorted = (x: string[][]) => [...x].sort((a, b) => a[2].localeCompare(b[2]));
    expect(sorted(rows)).toEqual(sorted(TABLE_1));
  });
});

const TOKYO = presetById("tokyo-2010");
const at = new Date("2026-12-25T00:00:00Z");
const run = await runControlPki(TOKYO, "K2", at);

describe("the hierarchy", () => {
  it("certifies one KM per node and one QKD module per end of a live link, each with its own name", () => {
    const kms = run.elements.filter((e) => e.kind === "KM");
    expect(kms.map((e) => e.node)).toEqual(TOKYO.nodes.map((n) => n.id));
    expect(run.elements).toHaveLength(TOKYO.nodes.length + 2 * TOKYO.links.length);
    const names = run.elements.map((e) => commonName(e.cert.subject)!);
    expect(new Set(names).size).toBe(names.length);
    // X.520's upper bound on a commonName, for the longest names of any network.
    for (const p of PRESETS) for (const a of p.nodes) for (const b of p.nodes) expect(`${a.label} QKD module to ${b.label} (simulated)`.length).toBeLessThanOrEqual(64);
  });

  it("checks out before the revocation, and after it for every element but the revoked KM", () => {
    expect(accepted(run.before)).toBe(true);
    const refused = run.elements.filter((e) => !accepted(e.checks));
    expect(refused).toEqual([run.relay]);
    expect(run.relay).toMatchObject({ node: "K2", kind: "KM" });
  });

  it("refuses the revoked KM for its revocation and nothing else", () => {
    expect(run.relay.checks.flat().filter((c) => !c.ok).map((c) => c.name)).toEqual([CRL_CHECK.notRevoked]);
    expect(run.relay.checks.flat().find((c) => !c.ok)!.detail).toMatch(/revoked 2026-12-25T00:00:00.000Z, reason keyCompromise/);
    expect(run.crls.map((c) => [c.number, c.revoked.length])).toEqual([[1n, 0], [2n, 1]]);
  });

  it("control: with no CRL held the revoked KM passes, so the refusal is the CRL's", () => {
    expect(accepted(checkElement(run, run.relay.cert, at))).toBe(true);
  });

  it("control: a CRL from another run's controller does not count for this one's elements", async () => {
    const other = await runControlPki(TOKYO, "K2", at);
    const checks = checkElement(run, run.relay.cert, at, { list: other.crls[0] });
    expect(accepted(checks)).toBe(false);
    expect(checks.flat().filter((c) => !c.ok).map((c) => c.name)).toContain(CRL_CHECK.issuer);
  });

  it("signs everything with the algorithm the page names", () => {
    expect(CONTROL_PKI_ALG).toBe("ML-DSA-65");
    for (const c of [run.manager, run.controller, ...run.elements.map((e) => e.cert)]) expect(c.signature).toHaveLength(3309); // FIPS 204 Table 2
  });

  it("refuses to revoke a node the network does not have", async () => {
    await expect(runControlPki(TOKYO, "CAPE", at)).rejects.toThrow(/CAPE is not a node of/);
  });
});

describe("the re-route", () => {
  it("goes round the revoked relay on Tokyo, in the order of Y.3805 clause 11.3.2", () => {
    expect(controlRoute(TOKYO, "K1", "O2").chosen!.nodes).toEqual(["K1", "K2", "O2"]);
    expect(controlRoute(TOKYO, "K1", "O2", "K2").chosen!.nodes).toEqual(["K1", "O1", "O2"]);
    const steps = rerouteSteps(TOKYO, "K1", "O2", "K2");
    expect(steps.map((s) => s.step)).toEqual(["1-2", "2", "3", "4", "5-1", "6-1", "7", "8-1, 9-1"]);
    expect(steps[4].text).toBe("It computes a route without Koganei-2: Koganei-1 > Otemachi-1 > Otemachi-2.");
  });

  it("says when the network has no other route, and stops there", () => {
    const steps = rerouteSteps(presetById("secoqc-vienna-2008"), "FRM", "BRT", "ERD");
    expect(steps.map((s) => s.step)).toEqual(["1-2", "2", "3", "4", "5-1"]);
    expect(steps[4].text).toMatch(/there is none: this network has no other route between FRM and BRT\./);
  });

  it("never routes through the revoked relay, on any pair of any network", () => {
    for (const p of PRESETS) for (const a of p.nodes) for (const b of p.nodes) {
      for (const r of relaysOf(controlRoute(p, a.id, b.id))) {
        expect(controlRoute(p, a.id, b.id, r).chosen?.nodes ?? [], `${p.meta.id} ${a.id} ${b.id}`).not.toContain(r);
      }
    }
  });

  it("counts how rarely another route is left", () => {
    expect(Object.fromEntries(PRESETS.map((p) => [p.meta.id, reroutable(p)]))).toEqual({
      "cambridge-2019": { relays: 0, another: 0 },
      "secoqc-vienna-2008": { relays: 8, another: 0 },
      "tokyo-2010": { relays: 12, another: 4 },
      "madqci-2024": { relays: 53, another: 0 },
      "thuringia-2026": { relays: 1, another: 0 },
      "nicosia-2026-n1": { relays: 27, another: 5 }, // only the relays on the ring can be gone round
      "nicosia-2026-n4": { relays: 2, another: 2 },
    });
  });
});
