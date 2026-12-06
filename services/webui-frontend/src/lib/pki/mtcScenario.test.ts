/**
 * The model behind /ca's Merkle Tree Certificates section (checklist row 4.4h.26): a site's certificate through a week
 * and more, as the reader moves the clock and updates the relying party, and each way of breaking the standalone
 * certificate stopping at its step of section 7.2. Then the owner's choices of 2026-12-01: the cosigners' ML-DSA set
 * (row 4.4h.55), when the relying party's landmark state is too old (4.4h.56), the recovery of TAI -08 section 5.6
 * (4.4h.57), the overlap of a renewal, section 10.4 (4.4h.58), and the site's key being /ca's end entity's, of any of
 * the 21 algorithms (4.4h.59); and why a move of the clock must run once (4.4h.61).
 */
import { sha256 } from "@noble/hashes/sha2.js";
import { beforeAll, describe, expect, it } from "vitest";
import { ALGORITHMS, party, setByName } from "./build";
import { decode, hex, oid, seq } from "./der";
import { readMtcCaCertificate, readTbsCertificate, tbsLogEntryDer } from "./mtcCert";
import {
  advance, BATCH, DEFAULT_STALENESS, held, LIFETIME, MTC_TAMPERS, newWorld, POLICIES, renewSite, RENEW_AT, siteKeyOf, START,
  updateRelyingParty, view, withPolicy, type PolicyId, type SiteKey, type World,
} from "./mtcScenario";

/** Deterministic bytes, so that a failure here is the same on every run. */
function seeded(): (n: number) => Uint8Array {
  let k = 0;
  return (n) => Uint8Array.from({ length: n }, (_, i) => (k * 31 + i * 7 + 1) & 0xff).map((b, i) => (i === 0 ? (k++, b) : b));
}

describe("a site's certificate through the clock", () => {
  it("at the start: only a standalone certificate, the relying party sends the CA ID, and it verifies by cosignatures", () => {
    const v = view(newWorld("caAndOne", seeded()), "day");
    expect(v.candidates.map((c) => c.kind)).toEqual(["standalone"]);
    expect(v.requested.ids).toEqual(["32473.1"]);
    expect(v.choice.chosen?.kind).toBe("standalone");
    expect([v.verification?.ok, v.verification?.by, v.validNow]).toEqual([true, "cosignatures", true]);
  });

  it("an hour on: a landmark covers the site, but until the relying party updates, the standalone certificate is sent", () => {
    const w = advance(newWorld("caAndOne", seeded()), 1);
    const v = view(w, "day");
    expect(v.landmarks.map((l) => [l.number, l.treeSize, l.active])).toEqual([[1, 7n, true]]);
    expect(v.candidates.map((c) => c.kind)).toEqual(["standalone", "landmark-relative"]);
    expect(v.choice.chosen?.kind).toBe("standalone");
  });

  it("once it updates: it sends the landmark group, the server sends the landmark-relative certificate, step 11 accepts it, and it is smaller", () => {
    const { world, note } = updateRelyingParty(advance(newWorld("caAndOne", seeded()), 1));
    expect(note).toMatch(/now trusts 2 landmark subtrees, up to landmark 1/);
    const v = view(world, "day");
    expect(v.requested.ids).toEqual(["32473.1.2.1.1"]);
    expect(v.choice.chosen?.kind).toBe("landmark-relative");
    expect([v.verification?.ok, v.verification?.by]).toEqual([true, "trusted subtree"]);
    const [standalone, relative] = v.candidates.map((c) => v.certificates.get(c)!.length);
    // It leaves out the three ML-DSA-44 cosignatures, 2420 bytes each, at the cost of a longer inclusion proof: its
    // subtree is the landmark's [0, 4), where the standalone certificate's is the first batch's [0, 2).
    expect(relative).toBeLessThan(standalone / 4);
  });

  it("left two days without an update, against a one-day limit, it falls back to the CA ID and gets the standalone certificate", () => {
    const { world } = updateRelyingParty(advance(newWorld("caAndOne", seeded()), 1));
    const later = advance(world, 48);
    expect(view(later, "day").requested.ids).toEqual(["32473.1"]);
    expect(view(later, "day").choice.chosen?.kind).toBe("standalone");
    // Against a one-week limit it still sends its landmark group.
    expect(view(later, "week").choice.chosen?.kind).toBe("landmark-relative");
  });

  it("past the week, the site's certificate has expired and the landmark that covered it is no longer active", () => {
    const v = view(advance(advance(newWorld("caAndOne", seeded()), 1), 24 * 8), "week");
    expect(v.validNow).toBe(false);
    expect(v.landmarks.map((l) => [l.number, l.active])).toEqual([[1, false], [2, true]]);
  });
});

describe("the policy and the ways of breaking it", () => {
  it.each(Object.keys(POLICIES) as PolicyId[])("the standalone certificate verifies under the policy %s", (p) => {
    expect(view(withPolicy(newWorld("caAndOne", seeded()), p), "day").verification?.ok).toBe(true);
  });

  it.each(MTC_TAMPERS.map((t) => [t.label, t] as const))("%s: stops at its step", (_, t) => {
    const v = view(newWorld("caAndOne", seeded()), "day", t.id);
    expect(v.verification?.ok).toBe(false);
    expect(v.verification?.steps.at(-1)?.step.startsWith(t.step)).toBe(true);
  });
});

describe("the cosigners' algorithm (row 4.4h.55)", () => {
  const standaloneBytes = (w: World) => view(w, "day").rows[0].bytes;
  const base = standaloneBytes(newWorld("caAndOne", seeded()));

  it.each([["ML-DSA-44", 2420], ["ML-DSA-65", 3309], ["ML-DSA-87", 4627]] as const)("%s: the CA certificate names it, three %i-byte cosignatures verify, and landmarks still work", (set, sig) => {
    const w = newWorld("caAndOne", seeded(), set);
    expect(w.cosigners).toBe(set);
    expect(readMtcCaCertificate(w.caCertificate).cosignerAlgorithm).toBe(setByName(set).oid);
    const v = view(w, "day");
    expect(v.rows[0].cosignatures).toEqual({ count: 3, bytes: 3 * sig });
    expect([v.verification?.ok, v.verification?.by]).toEqual([true, "cosignatures"]);
    // The same entries and proofs from the same seeds: the standalone certificate differs by its three signatures alone.
    expect(standaloneBytes(w) - base).toBe(3 * (sig - 2420));
    const updated = view(updateRelyingParty(advance(w, 1)).world, "day");
    expect([updated.choice.chosen?.kind, updated.verification?.by]).toEqual(["landmark-relative", "trusted subtree"]);
    expect(updated.rows.find((r) => r.candidate.kind === "landmark-relative")!.cosignatures).toEqual({ count: 0, bytes: 0 });
  });
});

describe("when the relying party's landmark state is too old (row 4.4h.56)", () => {
  // Updated an hour in: landmark 1, allocated then, expires a week later, at 169 h.
  const updated = () => updateRelyingParty(advance(newWorld("caAndOne", seeded()), 1)).world;

  it("by default, while a landmark it trusts is active it sends its landmark group", () => {
    expect(DEFAULT_STALENESS).toBe("landmarkOrWeek");
    const v = view(advance(updated(), 167), DEFAULT_STALENESS);
    expect(v.requested.ids).toEqual(["32473.1.2.1.1"]);
    expect([v.choice.chosen?.kind, v.verification?.ok, v.validNow]).toEqual(["landmark-relative", true, true]);
  });

  it("in landmark 1's last second (169 h) it still sends its landmark group, under either rule: the site's certificate has expired, and the retry with the CA ID fails too", () => {
    // Active through its expiry: mtc-tlog v0.2.0 counts a landmark expired once its expiry is before now.
    for (const rule of [DEFAULT_STALENESS, "week"] as const) {
      const v = view(advance(updated(), 168), rule);
      expect(v.requested.ids).toEqual(["32473.1.2.1.1"]);
      expect([v.choice.chosen?.kind, v.validNow]).toEqual(["landmark-relative", false]);
      expect(v.attempts[0].outcome).toMatchObject({ kind: "rejected", why: "it is outside its validity" });
      // The landmark-relative certificate chained to landmark 1's group: the CA ID is the other ID it trusts.
      expect(v.recovery?.retryWith).toBe("32473.1");
      expect(v.attempts).toHaveLength(2);
      expect(v.attempts[1].outcome.kind).toBe("rejected");
    }
  });

  it("an hour later none it trusts is active: by default it sends the CA ID alone, and recovery does not pick the anchor it rejected", () => {
    const v = view(advance(updated(), 169), DEFAULT_STALENESS);
    expect(v.requested.ids).toEqual(["32473.1"]);
    expect(v.requested.why).toMatch(/expired 3600 s ago, so none it trusts is active/);
    expect([v.choice.chosen?.kind, v.verification?.ok, v.validNow]).toEqual(["standalone", true, false]);
    expect(v.attempts[0].outcome).toMatchObject({ kind: "rejected", why: "it is outside its validity" });
    expect(v.attempts[0].available).toEqual(["32473.1.1.1.1", "32473.1"]);
    expect(v.trusted).toEqual(["32473.1"]);
    expect(v.attempts).toHaveLength(1);
    expect(v.recovery).toEqual({ retryWith: null, why: expect.stringMatching(/the only ID there that it trusts, 32473\.1, is the trust anchor of the path it rejected/) });
    // The week alone reaches the same request at the same moment, a week and an hour after the update.
    expect(view(advance(updated(), 169), "week").requested.why).toMatch(/past 604800 s/);
  });
});

describe("recovery, TAI -08 section 5.6 (row 4.4h.57)", () => {
  it("a relying party that sends the newest landmark group before taking it is sent the landmark-relative certificate, fails it, and retries with the CA ID", () => {
    const v = view(advance(newWorld("caAndOne", seeded()), 1), DEFAULT_STALENESS, undefined, { request: "newest" });
    expect(v.requested.ids).toEqual(["32473.1.2.1.1"]);
    expect(v.attempts[0].choice.chosen?.kind).toBe("landmark-relative");
    expect(v.attempts[0].outcome).toEqual({ kind: "untrusted certificate", why: "it stops at step 12 of section 7.2" });
    expect(v.attempts[0].available).toEqual(["32473.1.1.1.1", "32473.1"]);
    expect(v.trusted).toEqual(["32473.1"]);
    expect(v.recovery?.retryWith).toBe("32473.1");
    expect(v.attempts[1].requested.ids).toEqual(["32473.1"]);
    expect(v.attempts[1].choice.chosen?.kind).toBe("standalone");
    expect([v.verification?.ok, v.verification?.by, v.attempts[1].outcome.kind]).toEqual([true, "cosignatures", "accepted"]);
  });

  it("an empty list matches nothing: with a fallback the standalone certificate is sent, and no recovery is needed", () => {
    const v = view(newWorld("caAndOne", seeded()), DEFAULT_STALENESS, undefined, { request: "empty" });
    expect(v.requested.ids).toEqual([]);
    expect(v.choice.reason).toMatch(/fallback/);
    expect(v.attempts[0].available).toEqual(["32473.1"]);
    expect([v.attempts.length, v.recovery, v.verification?.ok]).toEqual([1, null, true]);
  });

  it("an empty list to a server with no fallback is a connection error; the client retries with the first ID it trusts in the server's list", () => {
    const start = view(newWorld("caAndOne", seeded()), DEFAULT_STALENESS, undefined, { request: "empty", noMatch: "fail" });
    expect(start.attempts[0].outcome.kind).toBe("connection error");
    expect(start.attempts[0].sent).toBeNull();
    expect(start.recovery?.retryWith).toBe("32473.1");
    expect(start.verification?.ok).toBe(true);
    // Once it has taken landmark 1 it trusts that landmark's ID too, which the server lists first.
    const later = view(updateRelyingParty(advance(newWorld("caAndOne", seeded()), 1)).world, DEFAULT_STALENESS, undefined, { request: "empty", noMatch: "fail" });
    expect(later.attempts[0].available).toEqual(["32473.1.1.1.1", "32473.1"]);
    expect(later.trusted).toEqual(["32473.1", "32473.1.1.1.1"]);
    expect(later.recovery?.retryWith).toBe("32473.1.1.1.1");
    expect([later.attempts[1].choice.chosen?.kind, later.verification?.by]).toEqual(["landmark-relative", "trusted subtree"]);
  });

  it("a broken certificate is untrusted: the client retries once with the CA ID, gets the same certificate, and stops", () => {
    const v = view(newWorld("caAndOne", seeded()), DEFAULT_STALENESS, "inclusion");
    expect(v.recovery?.retryWith).toBe("32473.1");
    expect(v.attempts.map((a) => a.outcome.kind)).toEqual(["untrusted certificate", "untrusted certificate"]);
    expect(v.verification?.steps.at(-1)?.step.startsWith("10.")).toBe(true);
  });
});

describe("a renewal's overlap, section 10.4 (row 4.4h.58)", () => {
  // Updated an hour in, then on to 126 h, three quarters of the site's first certificate's week, and renewed there.
  const before = () => advance(updateRelyingParty(advance(newWorld("caAndOne", seeded()), 1)).world, 125);

  it("the site renews at 75 % of its certificate's lifetime; the server holds both, and the relying party keeps the old landmark-relative one", () => {
    expect(RENEW_AT).toBe(0.75);
    expect(view(before(), DEFAULT_STALENESS).site[0].lifetimeUsed).toBe(RENEW_AT);
    const w = renewSite(before());
    expect(w.site.map((c) => [c.number, c.index, c.notBefore - START, c.notAfter - c.notBefore])).toEqual([[1, 0n, 0n, LIFETIME], [2, 10n, 126n * 3600n, LIFETIME]]);
    expect(held(w).map((c) => c.number)).toEqual([1, 2]);
    const v = view(w, DEFAULT_STALENESS);
    // The new certificate has no landmark yet: no landmark-relative form.
    expect(v.rows.map((r) => [r.certificate, r.candidate.kind, r.candidate.fallback])).toEqual([
      [1, "standalone", false], [1, "landmark-relative", false], [2, "standalone", true]]);
    expect(v.requested.ids).toEqual(["32473.1.2.1.1"]);
    expect(v.choice.chosen).toBe(v.rows[1].candidate);
    expect([v.verification?.by, v.validNow]).toEqual(["trusted subtree", true]);
  });

  it("the next landmark covers the new certificate; the relying party moves to it once it takes that landmark", () => {
    const w = advance(renewSite(before()), 1);
    const stale = view(w, DEFAULT_STALENESS);
    expect(stale.rows.map((r) => [r.certificate, r.candidate.kind, r.candidate.landmark ?? null])).toEqual([
      [1, "standalone", null], [1, "landmark-relative", 1], [2, "standalone", null], [2, "landmark-relative", 3]]);
    expect(stale.choice.chosen).toBe(stale.rows[1].candidate);
    const v = view(updateRelyingParty(w).world, DEFAULT_STALENESS);
    expect(v.requested.ids).toEqual(["32473.1.2.1.3"]);
    expect(v.choice.chosen).toBe(v.rows[3].candidate);
    expect(v.choice.reason).toMatch(/the newest certificate's \(section 10\.4\)/);
    expect([v.verification?.by, v.validNow]).toEqual(["trusted subtree", true]);
  });

  it("the server drops the old certificate once it expires, and keeps the newest, expired or not", () => {
    const w = advance(updateRelyingParty(advance(renewSite(before()), 1)).world, 42);
    const v = view(w, DEFAULT_STALENESS);
    expect(v.site.map((c) => c.held)).toEqual([false, true]);
    expect(v.rows.map((r) => r.certificate)).toEqual([2, 2]);
    expect([v.choice.chosen?.kind, v.verification?.ok, v.validNow]).toEqual(["landmark-relative", true, true]);
    // Without a renewal, the expired certificate is still the one held.
    const alone = advance(updateRelyingParty(advance(newWorld("caAndOne", seeded()), 1)).world, 168);
    expect(held(alone).map((c) => c.number)).toEqual([1]);
  });
});

describe("the site's key is /ca's end entity's, of any of the 21 algorithms (row 4.4h.59)", () => {
  /** The SubjectPublicKeyInfo a certificate carries. */
  const spkiOf = (cert: Uint8Array) => readTbsCertificate(decode(cert).children[0].raw).fields.spki;
  const keys = new Map<string, SiteKey>();
  beforeAll(async () => {
    // An end entity of each algorithm /ca offers, made as the page makes one (its RSA keys by WebCrypto).
    for (const a of ALGORITHMS) keys.set(a.name, siteKeyOf(await party(a.name, "Lab end entity (simulated)", seeded())));
  }, 120_000);

  /** Each form's bytes for a key, and what a renewal and a landmark make of it. */
  const run = (key: SiteKey) => {
    const w = newWorld("caAndOne", seeded(), undefined, key.spki);
    const first = view(w, "day");
    const updated = view(updateRelyingParty(advance(w, 1)).world, "day");
    const renewed = renewSite(w);
    return { w, first, updated, renewed };
  };

  it("offers all 21: ML-DSA alone and RFC 10073's 18 composites", () => {
    expect([...keys.keys()]).toEqual(ALGORITHMS.map((a) => a.name));
    expect(keys.size).toBe(21);
  });

  it.each(ALGORITHMS.map((a) => [a.name, a.oid]))("%s: carried byte for byte in both forms and the renewal, logged as its algorithm and hash, and verified", (name, algOid) => {
    const key = keys.get(name)!;
    const { first, updated, renewed } = run(key);
    // The standalone certificate carries the key, and its cosignatures verify over an entry that hashes it (section 7.2).
    const standalone = first.certificates.get(first.candidates[0])!;
    expect(hex(spkiOf(standalone))).toBe(hex(key.spki));
    expect([first.verification?.ok, first.verification?.by, first.validNow]).toEqual([true, "cosignatures", true]);
    // Its log entry keeps the algorithm, without parameters, and SHA-256 of the SubjectPublicKeyInfo (section 5.2.1).
    const entry = decode(tbsLogEntryDer(readTbsCertificate(decode(standalone).children[0].raw).fields)).children;
    expect(hex(entry[4].raw)).toBe(hex(seq(oid(algOid))));
    expect(hex(entry[5].value)).toBe(hex(sha256(key.spki)));
    // Once a landmark covers it and the relying party takes it, the landmark-relative form carries it too, trusted at step 11.
    const relative = updated.certificates.get(updated.choice.chosen!)!;
    expect([updated.choice.chosen?.kind, updated.verification?.by]).toEqual(["landmark-relative", "trusted subtree"]);
    expect(hex(spkiOf(relative))).toBe(hex(key.spki));
    // A renewal is for the same key (section 10.4).
    expect(renewed.site.map((c) => hex(spkiOf(c.standalone)))).toEqual([hex(key.spki), hex(key.spki)]);
    expect(hex(renewed.siteSpki)).toBe(hex(key.spki));
  });

  it("the table of sizes: every size counts the key, and the landmark-relative form saves the same bytes whichever key it is", () => {
    const sizes = ALGORITHMS.map((a) => {
      const key = keys.get(a.name)!;
      const { first, updated } = run(key);
      const row = (v: typeof first, kind: string) => v.rows.find((r) => r.candidate.kind === kind)!;
      const standalone = row(updated, "standalone");
      // A row's size is its certificate's whole DER, the key in it.
      expect(standalone.bytes).toBe(updated.certificates.get(standalone.candidate)!.length);
      expect(row(first, "standalone").bytes).toBe(standalone.bytes);
      return { name: a.name, spki: key.spki.length, standalone: standalone.bytes, relative: row(updated, "landmark-relative").bytes };
    });
    // From ML-DSA-44's 1,334-byte SubjectPublicKeyInfo to the largest composite's, ML-DSA-87 with RSA-4096.
    const largest = sizes.reduce((a, b) => (b.spki > a.spki ? b : a));
    expect([sizes[0].name, sizes[0].spki, largest.name]).toEqual(["ML-DSA-44", 1334, "id-MLDSA87-RSA4096-PSS-SHA512"]);
    expect(largest.spki).toBeGreaterThan(3000);
    // Less the key, each form is the same size for all 21; so the saving, the three cosignatures and the shorter proof, is too.
    expect(new Set(sizes.map((x) => x.standalone - x.spki)).size).toBe(1);
    expect(new Set(sizes.map((x) => x.relative - x.spki)).size).toBe(1);
    expect(new Set(sizes.map((x) => x.standalone - x.relative)).size).toBe(1);
    // The three 2,420-byte cosignatures with their IDs and lengths (7,285 bytes), less the one hash by which the landmark's
    // inclusion proof, in [0, 4), is longer than the first batch's, in [0, 2), plus the two length octets of a long BIT STRING.
    expect(sizes[0].standalone - sizes[0].relative).toBe(7285 - 32 + 2);
  });

  it("without a key, the site gets a fresh ML-DSA-44 one, as CI's fixed worlds do", () => {
    const w = newWorld("caAndOne", seeded());
    expect(hex(decode(w.siteSpki).children[0].raw)).toBe(hex(seq(oid("2.16.840.1.101.3.4.3.17"))));
    expect(decode(w.siteSpki).children[1].value.length).toBe(1 + 1312);
  });
});

describe("a move of the clock adds one batch, so it must run once a move (row 4.4h.61)", () => {
  it("advance adds its batch to the log its world shares: applied twice to one world, as StrictMode may apply a state updater in development, it logs two", () => {
    const w = newWorld("caAndOne", seeded());
    expect(w.issuer.size).toBe(BigInt(1 + BATCH));
    const once = advance(w, 1);
    expect(once.issuer).toBe(w.issuer);
    expect(once.issuer.size).toBe(BigInt(1 + 2 * BATCH));
    // What MtcSection did before 2026-12-04, setWorld((w) => advance(w, hours)), when StrictMode replayed the update in its
    // second render: the same base world twice.
    const base = newWorld("caAndOne", seeded());
    advance(base, 1);
    const twice = advance(base, 1);
    expect(twice.issuer.size).toBe(BigInt(1 + 3 * BATCH));
    expect(twice.landmarks.latest.treeSize).toBe(BigInt(1 + 3 * BATCH));
    // withPolicy, which the section does give a state updater, changes nothing it was given.
    const p = newWorld("caAndOne", seeded());
    const policy = p.rp.policy;
    withPolicy(p, "ca");
    withPolicy(p, "ca");
    expect([p.issuer.size, p.rp.policy]).toEqual([BigInt(1 + BATCH), policy]);
  });
});
