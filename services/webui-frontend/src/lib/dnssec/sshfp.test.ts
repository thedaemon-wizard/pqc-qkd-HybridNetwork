/**
 * The SSHFP records of the DNSSEC lab's zone (sshfp.ts; checklist row 4.4j.12). The two examples of
 * draft-ietf-sshm-composite-sigs-04 as known answers: the fingerprints of its section 6 from its example public keys, and
 * its example signatures verified with composite.ts, each half checked. Then the lab's own: what a new host key's blob
 * holds, the records in the signed zone, and what a client that follows them makes of the host's key, of another, and of
 * a zone broken at the record, at its RRSIG or at the DS.
 */
import { describe, expect, it } from "vitest";

import { generateComposite, signComposite, verifyComposite } from "../pki/composite";
import { p384FromSsh, p384ToSsh, readPair, SSH_COMPOSITES } from "../pki/sshKeys";
import { EXAMPLE_MESSAGE, SSH_COMPOSITE_EXAMPLES } from "../pki/vectors/sshCompositeSigsDraft04";
import { atOnce } from "./algorithms";
import { runDnssec, sizesFor, type DnssecRun, type DnssecTamperId } from "./lab";
import { fingerprintOf, followSshfp, HOST_KEY_NAMES, makeHostKey, publicKeyLine, SSH_HOST, SSHFP_ALGORITHM, sshfpOf, type HostKey } from "./sshfp";
import { fromBase64, presentRr, rdataWire, toHex } from "./wire";
import { makeKeys, NSEC, NSEC3_DEFAULT, ordered, rrset, zoneFile } from "./zone";
import { readZoneFile } from "./zoneFile";

const random = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const NOW = Date.UTC(2026, 11, 25) / 1000;
const flip = (b: Uint8Array, i: number) => {
  const o = Uint8Array.from(b);
  o[i] ^= 1;
  return o;
};

describe("the examples of draft-ietf-sshm-composite-sigs-04", () => {
  it.each(SSH_COMPOSITE_EXAMPLES)("$name: section 6's fingerprint, and the signature with each half checked", (x) => {
    const blob = fromBase64(x.publicKey);
    expect(toHex(fingerprintOf({ name: x.name, blob }))).toBe(x.fingerprint);
    const [keyName, key] = readPair(blob);
    const [sigName, sig] = readPair(fromBase64(x.signature));
    expect([keyName, sigName]).toEqual([x.name, x.name]);
    const alg = SSH_COMPOSITES[x.name];
    const verify = (s: Uint8Array, m = EXAMPLE_MESSAGE) => {
      const rfc = x.name === "ssh-mldsa87-p384" ? p384FromSsh(key, s)! : { key, sig: s };
      return verifyComposite(alg, rfc.key, new TextEncoder().encode(m), rfc.sig);
    };
    expect(EXAMPLE_MESSAGE).toHaveLength(42);
    expect(verify(sig)).toMatchObject({ mldsa: true, traditional: true, ok: true });
    expect(verify(flip(sig, 100))).toMatchObject({ mldsa: false, traditional: true, ok: false });
    expect(verify(flip(sig, sig.length - 1))).toMatchObject({ mldsa: true, traditional: false, ok: false });
    expect(verify(sig, EXAMPLE_MESSAGE.toLowerCase())).toMatchObject({ mldsa: false, traditional: false, ok: false });
  });
});

describe("a host key the lab makes", () => {
  it("has the draft's blob, of the same length as its example's, and another key each time", () => {
    for (const [i, name] of HOST_KEY_NAMES.entries()) {
      const key = makeHostKey(name, random);
      expect(readPair(key.blob)[0]).toBe(name);
      expect(key.blob.length).toBe(fromBase64(SSH_COMPOSITE_EXAMPLES[i].publicKey).length);
      expect(toHex(fingerprintOf(makeHostKey(name, random)))).not.toBe(toHex(fingerprintOf(key)));
      expect(publicKeyLine(key).split(" ")).toHaveLength(2);
    }
  });

  it("goes to ssh-mldsa87-p384's framing and back with a signature", async () => {
    const alg = SSH_COMPOSITES["ssh-mldsa87-p384"];
    const { publicKey, priv } = await generateComposite(alg, random);
    const m = random(32);
    const ssh = p384ToSsh(publicKey, await signComposite(priv, m));
    const back = p384FromSsh(ssh.key, ssh.sig)!;
    expect(verifyComposite(alg, back.key, m, back.sig).ok).toBe(true);
  });
});

describe("the records in the signed zone, and a client that follows them", () => {
  const host: HostKey[] = HOST_KEY_NAMES.map((n) => makeHostKey(n, random));
  const keys = atOnce(makeKeys(18, random));
  const run = (tamper: DnssecTamperId | null = null, denial = NSEC) =>
    atOnce(runDnssec({ keys, now: NOW, tamper, random, denial, sshfp: host.map(sshfpOf) }));
  const good = run();
  const oks = (r: DnssecRun, offered: HostKey) => followSshfp(r, offered).map((s) => s.ok);

  it("are two, of types 7 and 8 with SHA-256, signed as one RRset and listed by the denial of existence", () => {
    const set = rrset(good.published, SSH_HOST, "SSHFP");
    expect(set.map(presentRr)).toEqual(host.map((k) => `${SSH_HOST} 3600 IN SSHFP ${SSHFP_ALGORITHM[k.name]} 2 ${toHex(fingerprintOf(k))}`));
    expect(rdataWire(set[0].rdata)).toEqual(Uint8Array.of(7, 2, ...fingerprintOf(host[0])));
    const nsec = rrset(good.published, SSH_HOST, "NSEC")[0].rdata;
    expect(nsec.type === "NSEC" && nsec.types).toEqual([1, 28, 44, 46, 47]);
    expect(readZoneFile(zoneFile(good.published, "x"))).toEqual(ordered(good.published));
  });

  it("change no answer the page sizes, with NSEC and with NSEC3", () => {
    for (const denial of [NSEC, NSEC3_DEFAULT]) expect(run(null, denial).validation.sizes).toEqual(sizesFor(18, denial).responses);
  });

  it("lead from the host's own key to the DS, every step passing, for both keys", () => {
    expect(good.validation.firstFailure).toBeUndefined();
    for (const k of host) expect(oks(good, k)).toEqual([true, true, true, true]);
  });

  it("refuse another host key at the record, its RRSIG and the chain still good", () => {
    for (const k of host) {
      const steps = followSshfp(good, makeHostKey(k.name, random));
      expect(steps.map((s) => s.ok)).toEqual([true, false, true, true]);
      expect(steps[1].note).toContain(toHex(fingerprintOf(k)));
    }
  });

  it("are not trusted when the record was changed after signing, or the DS does not match", () => {
    // The zone's record rewritten to another host key's fingerprint, its RRSIG left as it was: the fingerprint matches, the RRSIG does not.
    const other = makeHostKey("ssh-mldsa44-ed25519", random);
    const forged: DnssecRun = { ...good, published: good.published.map((r) => (r.rdata.type === "SSHFP" && r.rdata.algorithm === 7 ? { ...r, rdata: sshfpOf(other) } : r)) };
    expect(oks(forged, other)).toEqual([true, true, false, true]);
    expect(oks(run("ds-digest"), host[0])).toEqual([true, true, true, false]);
    // A break of the A RRset's RRSIG does not touch them.
    expect(oks(run("rrsig-byte"), host[0])).toEqual([true, true, true, true]);
  });
});
