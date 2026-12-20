/**
 * What SPIRE 1.16.1 (spiffe/spire, Apache-2.0) issues with ML-DSA keys, read by /ca's path checks and /pki's JOSE code
 * (RFC 9964): checklist row 4.4h.114. tools/spire/run.sh runs SPIRE's server and agent from the release archive on
 * 127.0.0.1, once for each of the key types ml-dsa-44, ml-dsa-65 and ml-dsa-87 (its ca_key_type, jwt_key_type,
 * agent_svid_key_type and workload_x509_svid_key_type all of that type), and fetches from the agent's Workload API, as a
 * workload would, the X509-SVID of spiffe://lab.example/workload with its key and the bundle, and a JWT-SVID for the
 * audience lab, with the server's bundle in SPIFFE format. For each key type:
 *
 * - the X509-SVID's path from the bundle's CA certificate passes every check /ca makes of a path; the SVID is a leaf
 *   of the set, its one URI SAN the SPIFFE ID (SPIFFE X509-SVID section 2), its key usage digitalSignature alone as
 *   RFC 9881 section 5 asks of an ML-DSA key, and its key RFC 9881's seed form, regenerating the certificate's key;
 * - the bundle's X.509 authority is an AKP JWK (RFC 9964) whose x5c is the CA certificate and whose pub its key, and its
 *   JWT authority an AKP JWK the page's readAkpJwk takes;
 * - the JWT-SVID's header names the set and the JWT authority's kid, and the page's verifyJws verifies it with that
 *   key, its claims the SPIFFE ID and the audience; the Workload API gives the same JWT authority as the server;
 * - one changed byte is refused: of the JWT-SVID's signature (the page's verifyJws), and of the X509-SVID's signature
 *   (/ca's path checks fail its signature check and nothing else).
 *
 * SPIRE's ML-DSA is Go 1.27's crypto/mldsa (SPIRE 1.16.1 is built with Go 1.27.4), through go-jose v4.1.9 for the
 * JWTs, so it is not independent of the rows of Go's crypto/x509, step-ca and go-jose. Runs only with SPIRE_DIR set, as
 * the CI job spire sets it: no fixtures are kept, since the run holds private keys.
 */
import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { decode, equalBytes, expect as expectDer, pemBlocks, TAG } from "./der";
import { checkCertificatePath } from "./hierarchy";
import { fromB64u, parseCompact, readAkpJwk, verifyJws, JWS_CHECK } from "./jose";
import { checkPrivateKey, ML_DSA, readPrivateKeyInfo } from "./mldsaKeys";
import { OID } from "./oids";
import { keyUsage, readCertificate, type Certificate } from "./x509";

const DIR = process.env.SPIRE_DIR ?? "";
const KEY_TYPES = { "ml-dsa-44": "ML-DSA-44", "ml-dsa-65": "ML-DSA-65", "ml-dsa-87": "ML-DSA-87" } as const;
const SPIFFE_ID = "spiffe://lab.example/workload";
const SIGNATURE_CHECK = "signature verifies over the TBSCertificate";

type Jwk = Record<string, unknown> & { use?: string; kid?: string; x5c?: string[] };
/** `spire-agent api fetch jwt -output json`: the JWT-SVIDs, then the JWT bundles by trust domain, each base64 JSON. */
type JwtAnswer = [{ svids: { spiffe_id: string; svid: string }[] }, { bundles: Record<string, string> }];
const certsOf = (file: string): Certificate[] => pemBlocks(readFileSync(file, "utf8"), "CERTIFICATE").map(readCertificate);
const b64 = (s: string) => new Uint8Array(Buffer.from(s, "base64"));
const flipped = (b: Uint8Array, at: number) => {
  const c = b.slice();
  c[at] ^= 0x01;
  return c;
};
/** The subjectAltName's GeneralNames as tag and text; [6] is a uniformResourceIdentifier (RFC 5280's GeneralName). */
const altNames = (cert: Certificate) => {
  const ext = cert.extensions.find((e) => e.oid === OID.subjectAltName);
  return ext ? expectDer(decode(ext.value), TAG.SEQUENCE, "GeneralNames").children
    .map((g) => `[${g.tag & 0x1f}] ${new TextDecoder().decode(g.value)}`) : [];
};
/** Every check of the path from `root` to `leaf` that fails, named by the certificate's place in it. */
const failing = (root: Certificate, leaf: Certificate) => {
  const at = new Date(Math.max(root.notBefore.getTime(), leaf.notBefore.getTime()) + 1000);
  return checkCertificatePath([root, leaf], at).flatMap((checks, i) =>
    checks.filter((c) => !c.ok).map((c) => `${i === 0 ? "CA" : "SVID"}: ${c.name}`));
};

describe.skipIf(!DIR)("what SPIRE 1.16.1 issues with ML-DSA keys, read by /ca's path checks and /pki's JOSE code", () => {
  for (const [keyType, setName] of Object.entries(KEY_TYPES)) describe(keyType, () => {
    const dir = join(DIR, keyType);
    // Vitest runs a skipped suite's body to collect it: without SPIRE_DIR there is nothing to read.
    const read = (file: string) => (DIR ? readFileSync(join(dir, file), "utf8") : "");
    const bundle = () => certsOf(join(dir, "x509", "bundle.0.pem"));
    const svid = () => certsOf(join(dir, "x509", "svid.0.pem"));
    const spiffeBundle = () => JSON.parse(read("bundle.spiffe.json")) as { keys: Jwk[] };
    const jwt = () => {
      const answer = JSON.parse(read("jwt.json")) as JwtAnswer;
      return { svids: answer[0].svids, bundles: answer[1].bundles };
    };
    const jwtKey = () => spiffeBundle().keys.find((k) => k.use === "jwt-svid")!;

    it("the X509-SVID's path from the bundle's CA passes every check /ca makes of a path", () => {
      const [root] = bundle();
      const chain = svid();
      expect([bundle().length, chain.length]).toEqual([1, 1]);
      expect([ML_DSA[root.spkiOid]?.name, ML_DSA[chain[0].spkiOid]?.name]).toEqual([setName, setName]);
      expect(failing(root, chain[0])).toEqual([]);
    });

    it("the X509-SVID is a leaf of the SPIFFE ID, with digitalSignature alone, and its key is RFC 9881's seed form", () => {
      const [leaf] = svid();
      expect(altNames(leaf)).toEqual([`[6] ${SPIFFE_ID}`]);
      expect(keyUsage(leaf)).toEqual(["digitalSignature"]);
      const key = readPrivateKeyInfo(pemBlocks(read("x509/svid.0.key"), "PRIVATE\x20KEY")[0]);
      expect([key.form, key.set.name]).toEqual(["seed", setName]);
      expect(checkPrivateKey(key, leaf.publicKey).checks.filter((c) => !c.ok).map((c) => c.name)).toEqual([]);
    });

    it("the bundle's two authorities are AKP JWKs (RFC 9964): the CA certificate and its key, and the JWT key", () => {
      const keys = spiffeBundle().keys;
      expect(keys.map((k) => k.use)).toEqual(["x509-svid", "jwt-svid"]);
      const [root] = bundle();
      const x509 = keys[0];
      expect(x509.x5c?.length).toBe(1);
      expect(equalBytes(b64(x509.x5c![0]), root.raw)).toBe(true);
      for (const k of keys) {
        const read = readAkpJwk(k);
        expect(read.checks.filter((c) => !c.ok).map((c) => `${k.use}: ${c.name}: ${c.detail}`)).toEqual([]);
        expect(read.set?.name).toBe(setName);
      }
      expect(equalBytes(readAkpJwk(x509).publicKey!, root.publicKey)).toBe(true);
    });

    it("the page's verifyJws verifies the JWT-SVID with the bundle's JWT key, and refuses it with a byte changed", () => {
      const { svids, bundles } = jwt();
      expect(svids.map((s) => s.spiffe_id)).toEqual([SPIFFE_ID]);
      const jws = parseCompact(svids[0].svid);
      const key = readAkpJwk(jwtKey());
      const verdict = verifyJws(jws, { set: key.set!, publicKey: key.publicKey! });
      expect(verdict.checks.filter((c) => !c.ok).map((c) => c.name)).toEqual([]);
      expect(verdict.header).toMatchObject({ alg: setName, kid: jwtKey().kid, typ: "JWT" });
      const claims = JSON.parse(new TextDecoder().decode(verdict.payload)) as { sub: string; aud: string[] };
      expect([claims.sub, claims.aud]).toEqual([SPIFFE_ID, ["lab"]]);
      // The Workload API's JWT bundle for the trust domain is the server's JWT authority.
      const fromAgent = JSON.parse(Buffer.from(bundles["spiffe://lab.example"], "base64").toString("utf8")) as { keys: Jwk[] };
      expect(fromAgent.keys.map((k) => [k.kid, k.pub])).toEqual([[jwtKey().kid, jwtKey().pub]]);
      const signature = fromB64u(jws.signature);
      const changed = { ...jws, signature: Buffer.from(flipped(signature, signature.length - 1)).toString("base64url") };
      expect(verifyJws(changed, { set: key.set!, publicKey: key.publicKey! }).checks.filter((c) => !c.ok).map((c) => c.name))
        .toEqual([JWS_CHECK.signature]);
    });

    it("the X509-SVID with a byte of its signature changed fails /ca's signature check, and nothing else", () => {
      const [root] = bundle();
      const der = svid()[0].raw;
      const broken = readCertificate(flipped(der, der.length - 1));
      expect(failing(root, broken)).toEqual([`SVID: ${SIGNATURE_CHECK}`]);
    });
  });
});
