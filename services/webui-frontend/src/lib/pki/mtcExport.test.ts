/**
 * The Merkle Tree certificates of /ca's model, written out for Bouncy Castle 1.87 in the CI job `enterprise-pki`
 * (tools/enterprise-pki/MtcAgrees.java, checklist row 4.4h.27).
 *
 * With PKI_EXPORT_DIR set, this writes under enterprise-pki/mtc/:
 * - ca.der, the CA certificate (unsigned, RFC 9925), and cosigners.tsv: each cosigner's ID and ML-DSA-44 public key,
 *   in hex, the CA's first;
 * - <case>.der, a certificate, and cases.tsv: the case, its kind (standalone or landmark-relative), what /ca's relying
 *   party makes of it ("ok", or the step of section 7.2 it stops at), its entry hash, and the CosignedSubtree the CA
 *   cosigner signed for it (standalone ones), in hex;
 * - trusted.tsv, the landmark subtrees /ca's relying party trusts (log, start, end, hash), and landmarks.txt with
 *   now.txt, the landmarks in -08's format and the time they were written at;
 * - ids.tsv: the log ID, landmark ID and landmark group ID /ca computes for the CA, and the serial of an entry.
 * A sixth column of cases.tsv names a difference Bouncy Castle is recorded to have: "bc-accepts", a certificate /ca refuses
 * and Bouncy Castle 1.87 accepts (a TBSCertificate whose signature field names another algorithm).
 * Each certificate is first checked by /ca's relying party, as mtcVerify.test.ts does. Without PKI_EXPORT_DIR the
 * file is skipped: mtcVerify.test.ts and mtcScenario.test.ts already make and check these.
 */
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { decode, hex, oid, seq } from "./der";
import { decodeMtcProof, encodeCosignedSubtree, entryHash, ID_ML_DSA_44, landmarkGroupId, landmarkId, logId, mtcSerial } from "./mtcCert";
import { advance, MTC_TAMPERS, newWorld, updateRelyingParty, view } from "./mtcScenario";
import { findSubtrees } from "./mtcTree";
import { ml_dsa44 } from "@noble/post-quantum/ml-dsa.js";
import { bitString } from "./der";
import { verifyMtcCertificate } from "./mtcVerify";

const OUT = process.env.PKI_EXPORT_DIR;
const hexBytes = (h: string) => Uint8Array.from(h.match(/../g) ?? [], (b) => parseInt(b, 16));
/** The demo's CA cosigner and two witnesses, and the bytes their test-only ML-DSA-44 seeds repeat. */
const DEMO_COSIGNERS = ["32473.1", "32473.900.1", "32473.900.2"] as const;
const DEMO_SEEDS = [0x11, 0x12, 0x13] as const;

/** Deterministic bytes: the same certificates on every run. */
function seeded(): (n: number) => Uint8Array {
  let k = 0;
  return (n) => Uint8Array.from({ length: n }, (_, i) => (k * 131 + i * 17 + 7) & 0xff).map((b, i) => (i === 0 ? (k++, b) : b));
}

describe.skipIf(!OUT)("the Merkle Tree certificates, written out for Bouncy Castle", () => {
  it("writes the CA, its cosigners, standalone and landmark-relative certificates, broken ones, trusted subtrees and landmarks", () => {
    const dir = join(OUT!, "enterprise-pki", "mtc");
    rmSync(dir, { recursive: true, force: true });
    mkdirSync(dir, { recursive: true });
    // An hour on, the relying party updates, and another two batches come after.
    const { world } = updateRelyingParty(advance(newWorld("caAndOne", seeded()), 1));
    const w = advance(advance(world, 1), 1);
    const caId = w.issuer.caId;
    writeFileSync(join(dir, "ca.der"), w.caCertificate);
    writeFileSync(join(dir, "cosigners.tsv"), [w.ca, ...w.witnesses].map((c) => `${hex(c.id)}\t${hex(c.publicKey)}\n`).join(""));
    writeFileSync(join(dir, "trusted.tsv"), w.rp.trustedSubtrees.map((t) => `${t.logNumber}\t${t.start}\t${t.end}\t${hex(t.hash)}\n`).join(""));
    writeFileSync(join(dir, "landmarks.txt"), w.landmarks.format(w.now));
    writeFileSync(join(dir, "now.txt"), `${w.now}\n`);
    writeFileSync(join(dir, "ids.tsv"), [
      `log\t${hex(logId(caId, 1))}`, `landmark\t${hex(landmarkId(caId, 1, 1))}`, `group\t${hex(landmarkGroupId(caId, 1, 1))}`,
      `serial-1-5\t${mtcSerial(1, 5).toString(16)}`,
    ].map((l) => `${l}\n`).join(""));

    const rows: string[] = [];
    const write = (label: string, kind: string, cert: Uint8Array, expected: string, bc = "") => {
      const top = decode(cert).children;
      const verdict = verifyMtcCertificate(cert, w.rp);
      const got = verdict.ok ? "ok" : verdict.steps.at(-1)!.step.split(" ")[0];
      expect(got, label).toBe(expected);
      if (expected === "2.") {
        // Its MTCProof does not decode: nothing more to compare.
        writeFileSync(join(dir, `${label}.der`), cert);
        rows.push(`${label}\t${kind}\t${expected}\t\t\t${bc}\n`);
        return;
      }
      const proof = decodeMtcProof(top[2].value.subarray(1));
      const eh = hex(entryHash(top[0].raw, proof.extensionsWire));
      // The CosignedSubtree the CA signed for a standalone certificate: over the subtree hash the proof evaluates to.
      let cosigned = "";
      if (kind === "standalone" && expected === "ok") {
        const index = BigInt(`0x${hex(top[0].children[1].value)}`) & (2n ** 48n - 1n);
        const sub = w.issuer.hash(proof.start, proof.end);
        expect(index >= proof.start && index < proof.end).toBe(true);
        cosigned = hex(encodeCosignedSubtree({ cosignerId: caId, logId: logId(caId, 1), start: proof.start, end: proof.end, subtreeHash: sub }));
      }
      writeFileSync(join(dir, `${label}.der`), cert);
      rows.push(`${label}\t${kind}\t${expected}\t${eh}\t${cosigned}\t${bc}\n`);
    };

    // Every entry of the log, standalone, over the subtree of its batch that holds it (section 6.3).
    for (let b = 1; b < w.issuer.checkpoints.length; b++) {
      const [from, to] = [w.issuer.checkpoints[b - 1], w.issuer.checkpoints[b]];
      for (const sub of findSubtrees(from, to)) {
        if (sub[0] === sub[1]) continue;
        const signatures = w.issuer.cosign(sub);
        for (let i = sub[0] < from ? from : sub[0]; i < sub[1]; i++) write(`standalone-${i}`, "standalone", w.issuer.certificate(i, sub, signatures), "ok");
      }
    }
    // Every entry a landmark covers, landmark-relative: the relying party trusts landmark 1's subtrees, not the later ones.
    const trustedEnd = w.landmarks.landmarks[1].treeSize;
    for (let i = 0n; i < w.issuer.size; i++) {
      const rel = w.issuer.landmarkRelative(i, w.landmarks);
      if (rel) write(`relative-${i}`, "landmark-relative", rel.certificate, i < trustedEnd ? "ok" : "12.");
    }
    // The site's standalone certificate broken in each of the page's ways.
    for (const t of MTC_TAMPERS) {
      const broken = view(w, "week", t.id);
      write(`broken-${t.id}`, "standalone", broken.certificates.get(broken.candidates[0])!, t.step);
    }
    // A difference Bouncy Castle 1.87 is recorded to have: its validator reads only the outer signatureAlgorithm, so a
    // TBSCertificate whose signature field names another algorithm, which section 7.2 step 1 refuses, passes it.
    const site = view(w, "week");
    const good = site.certificates.get(site.candidates[0])!;
    const top = decode(good).children;
    const tbs = decode(top[0].raw).children;
    tbs[2] = decode(seq(oid(ID_ML_DSA_44)));
    write("broken-inner-algorithm", "standalone", seq(seq(...tbs.map((n) => n.raw)), top[1].raw, top[2].raw), "1.", "bc-accepts");
    writeFileSync(join(dir, "cases.tsv"), rows.join(""));
    expect(rows.filter((r) => r.includes("\tok\t")).length).toBe(20);
  });

  it("writes a configuration for the PLANTS demo's generate, with the same CA ID, cosigners and policy, and test-only keys", () => {
    // The other direction (row 4.4h.28): the demo issues, /ca's relying party verifies (mtcFromDemo.test.ts).
    const dir = join(OUT!, "enterprise-pki", "mtc-demo");
    rmSync(dir, { recursive: true, force: true });
    mkdirSync(dir, { recursive: true });
    const seeds = DEMO_SEEDS.map((b) => new Uint8Array(32).fill(b));
    const pkcs8 = (seed: Uint8Array) => Uint8Array.from([...hexBytes("3034020100300b06096086480165030403110422" + "8020"), ...seed]);
    const subject = (n: number) => btoa(String.fromCharCode(...seq(seq(oid(ID_ML_DSA_44)), bitString(ml_dsa44.keygen(new Uint8Array(32).fill(0x40 + n)).publicKey))));
    const all = DEMO_COSIGNERS;
    const entry = (name: string, n: number, checkpoints: string[], cosigners: readonly string[]) => ({
      PublicKey: subject(n), NotBefore: "2026-12-01T00:00:00Z", NotAfter: "2026-12-08T00:00:00Z", DNSNames: [name],
      KeyUsage: ["DigitalSignature"], Checkpoints: checkpoints,
      Certificates: [{ Checkpoint: "standalone", Cosigners: cosigners }, { Checkpoint: "landmark" }],
    });
    const config = {
      Version: "plants-07", ID: "32473.1", LogNumber: 1,
      Cosigners: all.map((id, k) => ({ CosignerID: id, SignatureAlgorithm: "mldsa44", PrivateKey: btoa(String.fromCharCode(...pkcs8(seeds[k]))) })),
      CACert: { NotBefore: "2026-12-01T00:00:00Z", NotAfter: "2027-12-01T00:00:00Z", IsCA: true, KeyUsage: ["CertSign"],
        MinSerial: { Log: 1, Index: 0 }, MaxSerial: { Log: 1, Index: 281474976710655 } },
      Entries: [
        entry("a.example", 0, [], all), entry("b.example", 1, [], all), entry("c.example", 2, [], all), entry("site.example", 3, ["standalone"], all),
        entry("e.example", 4, [], [all[0], all[1]]), entry("f.example", 5, [], [all[0], all[1]]), entry("g.example", 6, [], [all[0], all[2]]),
        entry("h.example", 7, ["standalone", "landmark"], [all[0], all[2]]),
      ],
    };
    writeFileSync(join(dir, "config.json"), JSON.stringify(config, null, 1));
    expect(config.Entries).toHaveLength(8);
  });
});
