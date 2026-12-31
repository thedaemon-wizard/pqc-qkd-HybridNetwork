/**
 * /ca's Landmark Distribution Point model (mtcLdp.ts, mtcLdpScenario.ts): the extension, the request, the response and
 * section 6's verifier as LDP_DRAFT (drafts.ts) defines them, and every way the page breaks the exchange refused at the
 * step the page names, or, for the draft's open points, accepted as the draft allows.
 */
import { describe, expect, it } from "vitest";
import { context, decode, seq } from "./der";
import { LDP_DRAFT, LDP_DRAFT_DATE, LDP_DRAFT_EXPIRE } from "./drafts";
import {
  decodeCheckpoint, decodeResponse, encodeCheckpoint, encodeResponse, LDP_CONTENT_TYPE, LDP_EXTENSION_OID, LDP_STEPS,
  ldpExtension, readLdpExtension, readRequest, requestUrl, uriProblem, verifyWithLdp, type LdpResponse,
} from "./mtcLdp";
import {
  CHAINS, CONFIGURED_BASE, LDP_BASE, LDP_FAULTS, newLdpWorld, REWRITTEN_BASE, run, serve, withRewrittenUri, type LdpWorld,
} from "./mtcLdpScenario";
import { readTbsCertificate } from "./mtcCert";

/** Deterministic bytes, so that a failure here is the same on every run. */
function seeded(): (n: number) => Uint8Array {
  let k = 0;
  return (n) => Uint8Array.from({ length: n }, (_, i) => (k * 31 + i * 7 + 1) & 0xff).map((b, i) => (i === 0 ? (k++, b) : b));
}

const world = (() => {
  let w: LdpWorld | null = null;
  return () => (w ??= newLdpWorld(seeded(), "ML-DSA-44", "caAndOne"));
})();

describe("the draft followed", () => {
  it("is -00 of 27 November 2026, expiring on 31 May 2027", () => {
    expect([LDP_DRAFT, LDP_DRAFT_DATE, LDP_DRAFT_EXPIRE]).toEqual(["draft-ietf-plants-mtc-ldp-00", "27 November 2026", "2027-05-31"]);
  });
});

describe("the ldpBaseURIs extension (section 4)", () => {
  it("lists the base URIs, non-critical, under an OID from the documentation arc", () => {
    const ext = ldpExtension(["https://a.example/ldp", "https://b.example/ldp"]);
    const read = readLdpExtension(context(3, seq(ext)));
    expect(read).toEqual({ uris: ["https://a.example/ldp", "https://b.example/ldp"], critical: false });
    expect(LDP_EXTENSION_OID.startsWith("1.3.6.1.4.1.32473.")).toBe(true);
    expect(readLdpExtension(context(3, seq(ldpExtension(["https://a.example/ldp"], { critical: true }))))?.critical).toBe(true);
    expect(() => ldpExtension([])).toThrow(/at least one/);
    expect(readLdpExtension(undefined)).toBeNull();
  });

  it("refuses URIs section 4 forbids, and ones longer than the relying party's limit", () => {
    expect(uriProblem("https://ldp.example/mtc")).toBeNull();
    expect(uriProblem("http://ldp.example/mtc")).toMatch(/not an absolute HTTPS URI/);
    expect(uriProblem("/mtc")).toMatch(/not an absolute HTTPS URI/);
    expect(uriProblem("https://ldp.example/mtc?x=1")).toMatch(/query/);
    expect(uriProblem("https://ldp.example/mtc#f")).toMatch(/fragment/);
    expect(uriProblem(`https://ldp.example/${"a".repeat(3000)}`)).toMatch(/limit/);
  });
});

describe("the request (section 5.1)", () => {
  it("appends st and ed as shortest decimals, and the server reads exactly those", () => {
    expect(requestUrl("https://ldp.example/mtc", 4096n, 4352n)).toBe("https://ldp.example/mtc?st=4096&ed=4352");
    expect(readRequest("https://ldp.example/mtc?st=4096&ed=4352")).toEqual({ ok: true, base: "https://ldp.example/mtc", start: 4096n, end: 4352n });
  });

  it("is refused when a parameter is missing, duplicated or malformed", () => {
    for (const [url, why] of [
      ["https://ldp.example/mtc", /missing/], ["https://ldp.example/mtc?st=0", /ed is missing/],
      ["https://ldp.example/mtc?st=0&st=0&ed=4", /2 times/], ["https://ldp.example/mtc?st=00&ed=4", /shortest/],
      ["https://ldp.example/mtc?st=-1&ed=4", /shortest/], ["https://ldp.example/mtc?st=0&ed=1e3", /shortest/],
    ] as const) {
      const r = readRequest(url);
      expect(r.ok, url).toBe(false);
      if (!r.ok) expect(r.reason, url).toMatch(why);
    }
  });
});

describe("the response (sections 5.2 to 5.4)", () => {
  const h = (b: number) => new Uint8Array(32).fill(b);
  const sample = (): LdpResponse => ({
    landmarks: "1\n7 9999999999\n0 0\n",
    checkpoint: encodeCheckpoint({ treeSize: 7n, rootHash: h(1), timestamp: 5n, signatures: [{ cosignerId: Uint8Array.of(1, 2), signature: Uint8Array.of(9) }] }),
    proofs: [{ sourceStart: 0n, sourceEnd: 4n, sourceRoot: h(2), targetTreeSize: 7n, targetRoot: h(1), consistencyProof: h(3) }],
  });

  it("round-trips, and reads the checkpoint inside it", () => {
    const bytes = encodeResponse(sample());
    expect(decodeResponse(bytes)).toEqual(sample());
    expect(decodeCheckpoint(sample().checkpoint)).toEqual({ treeSize: 7n, rootHash: h(1), timestamp: 5n,
      signatures: [{ cosignerId: Uint8Array.of(1, 2), signature: Uint8Array.of(9) }] });
  });

  it("is refused with trailing data, empty vectors, partial hashes, too many proofs or too many bytes", () => {
    const bytes = encodeResponse(sample());
    expect(() => decodeResponse(Uint8Array.from([...bytes, 0]))).toThrow(/left after/);
    expect(() => decodeResponse(encodeResponse({ ...sample(), landmarks: "" }))).toThrow(/landmark list is empty/);
    expect(() => encodeResponse({ ...sample(), proofs: [] })).toThrow(/at least one/);
    expect(() => decodeResponse(encodeResponse({ ...sample(), proofs: [{ ...sample().proofs[0], consistencyProof: new Uint8Array(31) }] }))).toThrow(/whole 32-byte/);
    expect(() => decodeResponse(bytes, { maxUriLength: 2048, maxResponseBytes: 1 << 20, maxProofs: 0 })).toThrow(/more than 0 proofs/);
    expect(() => decodeResponse(bytes, { maxUriLength: 2048, maxResponseBytes: 10, maxProofs: 64 })).toThrow(/above the limit/);
    expect(() => encodeCheckpoint({ treeSize: 7n, rootHash: h(1), timestamp: 5n, signatures: [] })).toThrow(/at least one/);
  });
});

describe("section 6 on the page's scene", () => {
  it("accepts the site's landmark-relative certificate in nine steps, then from its cache without a request", () => {
    const w = world();
    const first = run(w, { chain: "direct", maxAge: "day" });
    expect(first.verification.ok).toBe(true);
    expect(first.verification.steps.map((s) => [s.step, s.ok])).toEqual(Object.values(LDP_STEPS).map((s) => [s, true]));
    expect(first.verification.requested).toEqual([`${LDP_BASE}?st=${w.site.subtree[0]}&ed=${w.site.subtree[1]}`]);
    expect(first.verification.rp.trustedSubtrees).toHaveLength(1);
    const again = run(w, { chain: "direct", maxAge: "day", rp: first.verification.rp });
    expect([again.verification.ok, again.verification.withoutLdp, again.verification.requested]).toEqual([true, true, []]);
  });

  it("takes either chain: one proof straight to the checkpoint, or two through the latest landmark", () => {
    const w = world();
    for (const chain of Object.keys(CHAINS) as (keyof typeof CHAINS)[]) {
      const r = run(w, { chain, maxAge: "day" });
      expect(r.verification.ok, chain).toBe(true);
      expect(r.verification.response?.proofs.length, chain).toBe(chain === "direct" ? 1 : 2);
    }
  });

  it.each(LDP_FAULTS.map((f) => [f.id, f.step] as const))("%s: refused at step %s, or accepted where the draft is open", (id, step) => {
    const r = run(world(), { chain: "viaLandmark", maxAge: "day", fault: id });
    const last = r.verification.steps[r.verification.steps.length - 1];
    if (step === null) {
      expect(r.verification.ok).toBe(true);
    } else {
      expect(r.verification.ok).toBe(false);
      expect(last.step.startsWith(step), `${id} stopped at ${last.step}: ${last.detail}`).toBe(true);
    }
  });

  it("step 6 says how many cosignatures the policy asks for and how old a checkpoint may be", () => {
    for (const [policy, least] of [["ca", 1], ["caAndOne", 2], ["caAndBoth", 3]] as const) for (const [maxAge, seconds] of [["hour", 3600], ["day", 86400]] as const) {
      const detail = run(newLdpWorld(seeded(), "ML-DSA-44", policy), { chain: "direct", maxAge, fault: null }).verification.steps.find((x) => x.step.startsWith("6."))!.detail;
      expect(detail).toContain(`asks for at least ${least};`);
      expect(detail).toContain(`where ${seconds} s is the oldest taken`);
    }
  });

  it("the second witness a second late counts for nothing, so only a policy that needs it refuses (issue 5)", () => {
    const w = world();
    const late = serve(w, `${LDP_BASE}?st=${w.site.subtree[0]}&ed=${w.site.subtree[1]}`, { chain: "direct", fault: "secondApart", now: w.now });
    const r = verifyWithLdp(w.site.certificate, w.rp, { now: w.now, maxCheckpointAge: 86400n, ldp: () => late });
    expect(r.ok).toBe(true); // the CA and one witness: the policy the scene's relying party has
    const strict = run(w, { chain: "direct", maxAge: "day", fault: "secondApart" });
    expect(strict.verification.steps.at(-1)?.detail).toMatch(/2 of 3 cosignatures verify/);
  });

  it("a rewritten URI is followed before anything authenticates it, and the proofs refuse it (issues 6 and 7)", () => {
    const w = world();
    const bad = withRewrittenUri(w.site.certificate);
    expect(bad.length).toBe(w.site.certificate.length);
    const fields = readTbsCertificate(decode(bad).children[0].raw).fields;
    expect(readLdpExtension(fields.extensions)?.uris).toEqual([REWRITTEN_BASE]);
    const r = run(w, { chain: "direct", maxAge: "day", fault: "uriRewritten" }).verification;
    // MTC's step 10 only evaluates the inclusion proof; nothing compares that hash before the LDP's proofs arrive.
    expect(r.requested).toEqual([`${REWRITTEN_BASE}?st=${w.site.subtree[0]}&ed=${w.site.subtree[1]}`]);
    expect(r.steps.at(-1)?.detail).toMatch(/proof 1: its source root is not the hash the inclusion proof gives/);
  });

  it("fetches nothing when the certificate's LDP is not a configured location (issue 6)", () => {
    const r = run(world(), { chain: "direct", maxAge: "day", fault: "configuredOnly" });
    expect(r.verification.requested).toEqual([]);
    expect(r.verification.steps.at(-1)?.detail).toContain(`${LDP_BASE}: not a location this relying party fetches from`);
    expect(CONFIGURED_BASE).not.toBe(LDP_BASE);
  });

  it("an LDP's answer must be a 200 with the octet-stream type, or the certificate is not accepted", () => {
    const w = world();
    const ok = serve(w, `${LDP_BASE}?st=${w.site.subtree[0]}&ed=${w.site.subtree[1]}`, { chain: "direct", now: w.now });
    expect([ok.status, ok.contentType]).toEqual([200, LDP_CONTENT_TYPE]);
    expect(serve(w, `${LDP_BASE}?st=0`, { chain: "direct", now: w.now }).status).toBe(400);
    expect(serve(w, `${LDP_BASE}?st=1&ed=3`, { chain: "direct", now: w.now }).status).toBe(404); // not a valid subtree
  });
});
