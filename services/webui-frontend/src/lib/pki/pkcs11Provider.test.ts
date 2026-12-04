/**
 * OpenSSL 4.1.1 itself as a PKCS#11 consumer of /ca's token (the CI job enterprise-pki, checklist rows 4.4h.62 to
 * 4.4h.64), through pkcs11-provider 1.3.0 (openssl-projects/pkcs11-provider, Apache-2.0) built from
 * submodules/pkcs11-provider against the job's OpenSSL 4.1.1. The token is Kryoptic 1.5.5's (pkcs11Kryoptic.test.ts),
 * made as /ca's model makes its own (pkcs11Script.ts, through tools/enterprise-pki/pkcs11_token.py, its directory kept
 * once that process has finished); OpenSSL reaches the keys in it only by pkcs11: URIs (RFC 7512).
 *
 * The issuing CA's ML-DSA-65 key (row 4.4h.62): OpenSSL makes an ML-DSA hierarchy of /ca's shape around it, `openssl
 * req` signing the issuing CA's request inside the token, `openssl x509 -req` the end entity's certificate and `openssl
 * ca -gencrl` the issuing CA's two CRLs; the root's, the intermediate's and the end entity's keys are in files, as
 * cfssl's and pyca's are (cfsslInterop.test.ts, pycaInterop.test.ts). /ca's checks pass the path, the three requests
 * and the CRL with no entry, the CRL listing the end entity failing only "not revoked"; each signature made in the token
 * is refused, one byte changed, at its signature check alone; and OpenSSL cannot write the private key out. One
 * difference from /ca's model is pinned: pkcs11-provider asks the token to copy the key into a session object
 * (C_CopyObject, its pkcs11-module-cache-keys) and signs with the copy, then destroys it, where the model signs with the
 * key's own handle. PKCS#11 3.2 section 4.1.3 lets an object be copied unless its CKA_COPYABLE is FALSE, and it is TRUE
 * by default, which /ca's model leaves as it is. The copy's template (pkcs11-provider's src/obj/object.c) changes its
 * CKA_TOKEN, CKA_ID and CKA_LABEL alone, so it is as sensitive and as unextractable as the key, and it is the token's.
 *
 * The end entity's ML-KEM key (row 4.4h.63): /ca's CMP exchange by the indirect method with the key made in the token,
 * the page's token path decapsulating through the tool (cmpWithTokenKey). Then `openssl cms -decrypt` opens the
 * certificate's envelope, a KEMRecipientInfo (RFC 9629, RFC 9936), with the same key by its URI; pkcs11-provider calls
 * C_DecapsulateKey once, on a session copy of the key, and what OpenSSL opens is, byte for byte, the certificate the
 * page's token path recovered, for ML-KEM-512, -768 and -1024. Of /ca's ways of breaking the exchange, a changed KEM
 * ciphertext and a changed wrapped key are refused by both.
 *
 * /ca's refusals, asked of the token through OpenSSL (row 4.4h.64): where OpenSSL asks the token, the token answers as
 * the model's step does, read from pkcs11-provider's debug log (PKCS11_PROVIDER_DEBUG); what OpenSSL then reports is
 * pinned beside it, since it names the token's answer for one of the four steps alone. Two the token is never asked.
 *
 * Each token of the first two rows also holds a second key, made as the first. With PKCS11_PROVIDER_OTHER_KEYS set,
 * OpenSSL is given its URI instead of the right one's, to sign as the issuing CA and to decapsulate: the CI step that
 * sets it is the control, and must see OpenSSL refuse to sign (the issuing CA's certificate certifies the other key) and
 * the three envelopes stay closed, and nothing else fail.
 *
 * Runs only with OPENSSL41 (an OpenSSL 4.1.1 command), PKCS11_PROVIDER (the pkcs11.so built against it),
 * LAB_PKCS11_MODULE (libkryoptic_pkcs11.so) and LAB_PKCS11_HEADER (its pkcs11.h) set.
 */
import { execFile } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { shake256 } from "@noble/hashes/sha3.js";
import { readCp, readPkiMessage, type CmpRun, type CmpTamperId } from "./cmp";
import { CRL_CHECK, checkRevocation, readCrl, type CertList } from "./crl";
import { checkRequest, readRequest, type Request } from "./csr";
import { context, oid, pemBlocks, seq } from "./der";
import { checkPath, COMMON_NAME, makeMlDsaHierarchy, TIERS, type Hierarchy } from "./hierarchy";
import { ML_DSA, verifyMlDsa } from "./mldsaKeys";
import { ML_KEM_BY_NAME, type MlKemSetName } from "./mlkemKeys";
import { CMS_OID } from "./oids";
import { Pkcs11Token, type AttributeName } from "./pkcs11Model";
import { Pkcs11ProcessDriver } from "./pkcs11ProcessDriver";
import { cmpWithTokenKey, KEM_STEPS, KEY_ID, ModelDriver, SIGNED_MESSAGE, SO_PIN, TOKEN_STEPS, USER_PIN } from "./pkcs11Script";
import { readCertificate, type Certificate } from "./x509";

const OPENSSL = process.env.OPENSSL41 ?? "";
const PROVIDER = process.env.PKCS11_PROVIDER ?? "";
const MODULE = process.env.LAB_PKCS11_MODULE ?? "";
const HEADER = process.env.LAB_PKCS11_HEADER ?? "";
/** The control: OpenSSL is given the URI of the second key of each token. */
const OTHER = !!process.env.PKCS11_PROVIDER_OTHER_KEYS;
const ML_DSA_65 = ML_DSA["2.16.840.1.101.3.4.3.18"];

/** The labels /ca's model gives its tokens and keys, and the second key's. */
const CA_TOKEN = "Lab issuing CA (simulated)";
const EE_TOKEN = "Lab end entity (simulated)";
const EE_KEY = "end entity";
const NO_SIGN = "no-sign";
const NO_DECAP = "no-decapsulate";
const SECOND = "other";

function seeded(label: string) {
  let n = 0;
  return (len: number) => shake256(new TextEncoder().encode(`pkcs11 provider/${label}/${n++}`), { dkLen: len });
}

/** The pkcs11: URI (RFC 7512) of a private key, by its token's label and its own. */
const keyUri = (token: string, object: string) =>
  `pkcs11:token=${encodeURIComponent(token)};object=${encodeURIComponent(object)};type=private`;

/**
 * The configuration `name` OpenSSL reads in `dir`: the default provider and pkcs11-provider, which loads Kryoptic and
 * logs in with the user's PIN (or `o.pin`) from a file beside it, copying the keys it uses into session objects unless
 * `o.cacheKeys` is false; the extensions /ca's tiers carry (hierarchy.ts: basicConstraints and keyUsage critical, the
 * issuing CA's digitalSignature among its usages, the key identifiers); and the issuing CA's database for `openssl ca`.
 */
function writeConfig(dir: string, name = "openssl.cnf", o: { pin?: string; cacheKeys?: boolean } = {}): string {
  const pinFile = join(dir, `${name}.pin`);
  writeFileSync(pinFile, `${o.pin ?? USER_PIN}\n`);
  if (!existsSync(join(dir, "index.txt"))) {
    writeFileSync(join(dir, "index.txt"), "");
    writeFileSync(join(dir, "crlnumber"), "01\n");
  }
  const ids = ["subjectKeyIdentifier = hash", "authorityKeyIdentifier = keyid:always"];
  writeFileSync(join(dir, name), [
    "openssl_conf = openssl_init",
    "[openssl_init]", "providers = provider_sect",
    "[provider_sect]", "default = default_sect", "pkcs11 = pkcs11_sect",
    "[default_sect]", "activate = 1",
    "[pkcs11_sect]", `module = ${PROVIDER}`, `pkcs11-module-path = ${MODULE}`, `pkcs11-module-token-pin = file:${pinFile}`,
    ...(o.cacheKeys === false ? ["pkcs11-module-cache-keys = false"] : []),
    "activate = 1",
    "[req]", "distinguished_name = dn", "[dn]",
    "[root]", "basicConstraints = critical,CA:TRUE", "keyUsage = critical,keyCertSign,cRLSign", ids[0],
    "[intermediate]", "basicConstraints = critical,CA:TRUE,pathlen:1", "keyUsage = critical,keyCertSign,cRLSign", ...ids,
    "[issuing]", "basicConstraints = critical,CA:TRUE,pathlen:0", "keyUsage = critical,digitalSignature,keyCertSign,cRLSign", ...ids,
    "[end_entity]", "basicConstraints = critical,CA:FALSE", "keyUsage = critical,digitalSignature", ...ids,
    "[ca]", "default_ca = issuing_ca",
    "[issuing_ca]", `database = ${join(dir, "index.txt")}`, `crlnumber = ${join(dir, "crlnumber")}`, "default_md = default",
    "default_crl_days = 7", "crl_extensions = crl_ext",
    "[crl_ext]", "authorityKeyIdentifier = keyid:always",
    "",
  ].join("\n"));
  return name;
}

/** The names of PKCS#11's return values, from the header the token was built with. */
const RV_NAMES = new Map<number, string>();
function rvName(rv: number): string {
  if (!RV_NAMES.size) {
    for (const m of readFileSync(HEADER, "utf8").matchAll(/#define\s+(CKR_\w+)\s+(0x[0-9A-Fa-f]+)UL?\b/g)) {
      if (!RV_NAMES.has(Number(m[2]))) RV_NAMES.set(Number(m[2]), m[1]);
    }
  }
  return RV_NAMES.get(rv) ?? `${rv}`;
}

interface Asked {
  code: number;
  out: string;
  /** Each PKCS#11 function pkcs11-provider called, in order, with the return value it logged. */
  calls: { fn: string; rv: string }[];
}

/**
 * `openssl args` in `dir`, on the token whose Kryoptic configuration is in `tokenDir`, with the configuration `config`
 * in `dir`: its exit code, what it printed, and the PKCS#11 calls pkcs11-provider's debug log records (level 1: each
 * call, and the return value of each that does not return CKR_OK).
 */
function openssl(dir: string, tokenDir: string, args: string[], config = "openssl.cnf"): Promise<Asked> {
  const log = join(dir, `debug-${Math.random().toString(36).slice(2)}.log`);
  return new Promise((resolve) => {
    execFile(OPENSSL, args, { cwd: dir, timeout: 60_000, env: { ...process.env, OPENSSL_CONF: join(dir, config),
      KRYOPTIC_CONF: join(tokenDir, "kryoptic.conf"), PKCS11_PROVIDER_DEBUG: `file:${log},level:1` } },
    (error, stdout, stderr) => {
      const calls: { fn: string; rv: string }[] = [];
      for (const m of (existsSync(log) ? readFileSync(log, "utf8") : "").matchAll(/Calling (C_\w+)|Error (\d+) returned by (C_\w+)/g)) {
        if (m[1]) calls.push({ fn: m[1], rv: "CKR_OK" });
        else if (calls.length && calls[calls.length - 1].fn === m[3]) calls[calls.length - 1].rv = rvName(Number(m[2]));
      }
      resolve({ code: error ? (typeof error.code === "number" ? error.code : -1) : 0, out: `${stdout}${stderr}`, calls });
    });
  });
}

/** OpenSSL's first error, as the line names it: library, function and reason, without the thread id and the source line. */
const reason = (out: string) => /error:[0-9A-F]+:([^:]+):([^:]+):([^:]+)/.exec(out)?.slice(1).join(", ") ?? out.trim().slice(0, 200);

/** The calls of a run that are not the provider's start, look-up and end, each with its answer: what it asked the key for. */
const DECAPSULATE = "C_DecapsulateKey";
const KEY_CALLS = new Set(["C_Login", "C_CopyObject", "C_SignInit", "C_Sign", "C_DestroyObject", DECAPSULATE]);
const keyCalls = (a: Asked) => a.calls.filter((c) => KEY_CALLS.has(c.fn)).map((c) => [c.fn, c.rv]);
/** The same calls, each answered CKR_OK. */
const allOk = (...fns: string[]) => fns.map((fn) => [fn, "CKR_OK"]);

/** The DER with its last byte, the last of its signature, changed. */
function changedLast(der: Uint8Array): Uint8Array {
  const out = Uint8Array.from(der);
  out[out.length - 1] ^= 0x01;
  return out;
}

const failing = (checks: { name: string; ok: boolean }[]) => checks.filter((c) => !c.ok).map((c) => c.name);

/** A token made as /ca's model makes its own, its keys `keys`, kept in `tokenDir` for OpenSSL. */
async function makeToken(tokenDir: string, label: string, keys: [Parameters<Pkcs11ProcessDriver["generate"]>[0], string, boolean][]) {
  const kryoptic = new Pkcs11ProcessDriver(MODULE, HEADER, { dir: tokenDir });
  try {
    const rv = await kryoptic.init(SO_PIN, USER_PIN, label);
    if (rv !== "CKR_OK") throw new Error(`the token was not made ready: ${rv}`);
    const made = [];
    for (const [set, id, use] of keys) {
      const g = await kryoptic.generate(set, id, use);
      if (g.rv !== "CKR_OK") throw new Error(`no ${set} key pair "${id}" in the token: ${g.rv}`);
      made.push(g);
    }
    return made;
  } finally {
    await kryoptic.finish();
  }
}

let work = "";

describe.skipIf(!OPENSSL || !PROVIDER || !MODULE || !HEADER)(
  "OpenSSL 4.1.1 through pkcs11-provider 1.3.0, a consumer of /ca's token in Kryoptic 1.5.5", () => {
    beforeAll(() => {
      work = mkdtempSync(join(tmpdir(), "pkcs11-provider-"));
    });
    afterAll(() => {
      if (work) rmSync(work, { recursive: true, force: true });
    });

    it("OpenSSL 4.1.1 loads pkcs11-provider 1.3.0, built against it", async () => {
      const dir = join(work, "provider");
      mkdirSync(dir, { recursive: true });
      await makeToken(join(dir, "token"), CA_TOKEN, []);
      writeConfig(dir);
      expect((await openssl(dir, join(dir, "token"), ["version"])).out).toMatch(/^OpenSSL 4\.1\.1 /);
      const listed = (await openssl(dir, join(dir, "token"), ["list", "-providers", "-verbose"])).out;
      expect(listed).toMatch(/\n {2}pkcs11\n {4}name: PKCS#11 Provider\n {4}version: 1\.3\.0\n {4}status: active\n {4}build info: Built with OpenSSL version 4\.1\.1\n/);
    });

    describe("the issuing CA's ML-DSA-65 key in the token, signing a hierarchy of /ca's shape that OpenSSL makes (row 4.4h.62)", () => {
      const made: { dir: string; tokenDir: string; publicKey: Uint8Array; kept: Partial<Record<AttributeName, boolean>>;
        certs: Certificate[]; requests: Request[]; empty: CertList; revoked: CertList; at: Date } = {} as never;

      beforeAll(async () => {
        const dir = join(work, "hierarchy");
        const tokenDir = join(dir, "token");
        mkdirSync(dir, { recursive: true });
        // The token as /ca's model makes its own (tokenCa): a new one, the user logged in, the issuing CA's ML-DSA-65 key
        // pair made inside it, the private key sensitive and not extractable, CKM_ML_DSA its one allowed mechanism; and a
        // second pair made the same way, for the control.
        const [issuing] = await makeToken(tokenDir, CA_TOKEN, [["ML-DSA-65", KEY_ID, true], ["ML-DSA-65", SECOND, true]]);
        writeConfig(dir);
        const run = async (...args: string[]) => {
          const r = await openssl(dir, tokenDir, args);
          if (r.code !== 0) throw new Error(`openssl ${args.join(" ")}: ${r.out}`);
        };
        const subject = (tier: (typeof TIERS)[number]) => `/O=PQC-QKD Hybrid PoC lab/CN=${COMMON_NAME[tier]}`;
        const signsAsIssuer = keyUri(CA_TOKEN, OTHER ? SECOND : KEY_ID);
        await run("genpkey", "-algorithm", "ML-DSA-87", "-out", "root.key");
        await run("req", "-new", "-x509", "-key", "root.key", "-subj", subject("root"), "-days", "365", "-extensions", "root",
          "-out", "0-root.pem");
        await run("genpkey", "-algorithm", "ML-DSA-65", "-out", "int.key");
        await run("req", "-new", "-key", "int.key", "-subj", subject("intermediate"), "-out", "1-intermediate-request.pem");
        await run("x509", "-req", "-in", "1-intermediate-request.pem", "-CA", "0-root.pem", "-CAkey", "root.key", "-days", "270",
          "-extfile", "openssl.cnf", "-extensions", "intermediate", "-out", "1-intermediate.pem");
        // The issuing CA's request, signed inside the token: its key is there and nowhere else.
        await run("req", "-new", "-key", keyUri(CA_TOKEN, KEY_ID), "-subj", subject("issuing"), "-out", "2-issuing-request.pem");
        await run("x509", "-req", "-in", "2-issuing-request.pem", "-CA", "1-intermediate.pem", "-CAkey", "int.key",
          "-days", "180", "-extfile", "openssl.cnf", "-extensions", "issuing", "-out", "2-issuing.pem");
        await run("genpkey", "-algorithm", "ML-DSA-44", "-out", "ee.key");
        await run("req", "-new", "-key", "ee.key", "-subj", subject("end entity"), "-out", "3-end-entity-request.pem");
        // The end entity's certificate and the two CRLs, signed inside the token as the issuing CA.
        await run("x509", "-req", "-in", "3-end-entity-request.pem", "-CA", "2-issuing.pem", "-CAkey", signsAsIssuer, "-days", "30",
          "-extfile", "openssl.cnf", "-extensions", "end_entity", "-out", "3-end-entity.pem");
        await run("ca", "-gencrl", "-cert", "2-issuing.pem", "-keyfile", signsAsIssuer, "-out", "crl-empty.pem");
        await run("ca", "-revoke", "3-end-entity.pem", "-crl_reason", "keyCompromise", "-cert", "2-issuing.pem", "-keyfile", signsAsIssuer);
        await run("ca", "-gencrl", "-cert", "2-issuing.pem", "-keyfile", signsAsIssuer, "-out", "crl-revoked.pem");

        const read = (name: string, label: string) => pemBlocks(readFileSync(join(dir, `${name}.pem`), "utf8"), label)[0];
        const files = ["0-root", "1-intermediate", "2-issuing", "3-end-entity"];
        Object.assign(made, {
          dir, tokenDir, publicKey: issuing.publicKey!, kept: issuing.kept!,
          certs: files.map((f) => readCertificate(read(f, "CERTIFICATE"))),
          requests: files.slice(1).map((f) => readRequest(read(`${f}-request`, "CERTIFICATE REQUEST"))),
          empty: readCrl(read("crl-empty", "X509 CRL")), revoked: readCrl(read("crl-revoked", "X509 CRL")),
          at: new Date(Date.now() + 60_000),
        });
      }, 120_000);

      it("/ca's checks pass the path, the three requests and the CRL with no entry; the one listing the end entity fails only not revoked", () => {
        const { certs, requests, empty, revoked, at, publicKey } = made;
        // The hierarchy as /ca holds its own, without the parties' keys, which checkPath does not use.
        const h = { tiers: TIERS.map((tier, i) => ({ tier, cert: certs[i], der: certs[i].raw })), madeAt: at } as unknown as Hierarchy;
        expect(checkPath(h, at).flatMap((r) => r.checks.filter((c) => !c.ok).map((c) => `${r.tier}: ${c.name}: ${c.detail}`))).toEqual([]);
        requests.forEach((req, i) => {
          expect(failing(checkRequest(req)), TIERS[i + 1]).toEqual([]);
          expect(req.publicKey).toEqual(certs[i + 1].publicKey);
        });
        // The issuing CA's certificate certifies the key the token made: the one OpenSSL signed its request with.
        expect(certs[2].publicKey).toEqual(publicKey);
        expect(failing(checkRevocation(empty, certs[3], certs[2], at))).toEqual([]);
        expect([empty.version, empty.number, empty.revoked.length]).toEqual([2, 1n, 0]);
        expect(failing(checkRevocation(revoked, certs[3], certs[2], at, empty.number))).toEqual([CRL_CHECK.notRevoked]);
        expect([revoked.number, revoked.revoked.map((r) => r.serial)]).toEqual([2n, [certs[3].serial]]);
      });

      it("each signature made in the token, one byte changed, is refused at its signature check and nowhere else", () => {
        const { certs, requests, empty, at } = made;
        expect(failing(checkRequest(readRequest(changedLast(requests[1].raw))))).toEqual(["signature verifies over the CertificationRequestInfo"]);
        const tiers = [...certs.slice(0, 3), readCertificate(changedLast(certs[3].raw))];
        const h = { tiers: TIERS.map((tier, i) => ({ tier, cert: tiers[i], der: tiers[i].raw })), madeAt: at } as unknown as Hierarchy;
        expect(checkPath(h, at).flatMap((r) => r.checks.filter((c) => !c.ok).map((c) => `${r.tier}: ${c.name}`)))
          .toEqual(["end entity: signature verifies over the TBSCertificate"]);
        expect(failing(checkRevocation(readCrl(changedLast(empty.raw)), certs[3], certs[2], at)))
          .toEqual(["CRL: signature verifies over the TBSCertList"]);
      });

      it("signs with a session copy of the key (C_CopyObject), which the model does not make; without the copy, the same", async () => {
        const { dir, tokenDir, publicKey } = made;
        writeFileSync(join(dir, "message.bin"), SIGNED_MESSAGE);
        const sign = (config: string, out: string) => openssl(dir, tokenDir,
          ["pkeyutl", "-sign", "-rawin", "-inkey", keyUri(CA_TOKEN, KEY_ID), "-in", "message.bin", "-out", out], config);
        const copied = await sign("openssl.cnf", "copied.sig");
        expect(copied.code, copied.out).toBe(0);
        expect(keyCalls(copied)).toEqual(allOk("C_Login", "C_CopyObject", "C_SignInit", "C_Sign", "C_DestroyObject"));
        const own = await sign(writeConfig(dir, "no-copy.cnf", { cacheKeys: false }), "own.sig");
        expect(own.code, own.out).toBe(0);
        expect(keyCalls(own)).toEqual(allOk("C_Login", "C_SignInit", "C_Sign"));
        for (const f of ["copied.sig", "own.sig"]) {
          expect(verifyMlDsa(ML_DSA_65, publicKey, SIGNED_MESSAGE, new Uint8Array(readFileSync(join(dir, f)))), f).toBe(true);
        }
      });

      it("keeps its private key in the token as /ca's model does; OpenSSL cannot write it out, and does not ask the token for it", async () => {
        const model = new ModelDriver(new Pkcs11Token(seeded("model")));
        await model.init(SO_PIN, USER_PIN, CA_TOKEN);
        expect(made.kept).toEqual((await model.generate("ML-DSA-65", KEY_ID, true)).kept);
        const out = join(made.dir, "written-out.pem");
        const r = await openssl(made.dir, made.tokenDir, ["pkey", "-in", keyUri(CA_TOKEN, KEY_ID), "-out", out]);
        expect(r.code).toBe(1);
        expect(existsSync(out) ? statSync(out).size : 0).toBe(0);
        // The model's step read-value would get CKR_ATTRIBUTE_SENSITIVE (section 4.2, footnote 7); no call here got it,
        // nor any other refusal: pkcs11-provider refuses by itself.
        expect(r.calls.filter((c) => c.rv !== "CKR_OK")).toEqual([]);
        const text = await openssl(made.dir, made.tokenDir, ["pkey", "-in", keyUri(CA_TOKEN, KEY_ID), "-noout", "-text"]);
        expect(text.out.split("\n").slice(0, 2)).toEqual(["PKCS11 ML-DSA-65 Private Key (15616 bits)", "[Can't export and print private key data]"]);
      });
    });

    describe("the end entity's ML-KEM key in the token, opening the envelope of /ca's CMP exchange (row 4.4h.63)", () => {
      /** /ca's exchange with the token's key, the page's token path decapsulating; then OpenSSL's cms with the key's URI. */
      async function exchange(setName: MlKemSetName, tamper?: CmpTamperId): Promise<Asked & { run: CmpRun; opened?: Uint8Array }> {
        const dir = join(work, `cms-${setName}-${tamper ?? "good"}`);
        const tokenDir = join(dir, "token");
        mkdirSync(dir, { recursive: true });
        const h = makeMlDsaHierarchy(["ML-DSA-87", "ML-DSA-65", "ML-DSA-65", "ML-DSA-44"], new Date(), seeded(`hierarchy ${setName}`));
        const kryoptic = new Pkcs11ProcessDriver(MODULE, HEADER, { dir: tokenDir });
        let run: CmpRun;
        try {
          run = await cmpWithTokenKey(kryoptic, h, setName, seeded(`cmp ${setName} ${tamper ?? "good"}`),
            new Date(h.madeAt.getTime() + 60_000), tamper);
          const second = await kryoptic.generate(setName, SECOND, true);
          if (second.rv !== "CKR_OK") throw new Error(`no second key pair in the token: ${second.rv}`);
        } finally {
          await kryoptic.finish();
        }
        const cp = run.messages.find((m) => m.name === "cp");
        const envelope = cp && readCp(readPkiMessage(cp.der).body).envelopedData;
        if (!envelope) throw new Error("the CA sent no envelope");
        writeFileSync(join(dir, "envelope.der"), seq(oid(CMS_OID.envelopedData), context(0, envelope)));
        writeConfig(dir);
        const r = await openssl(dir, tokenDir, ["cms", "-decrypt", "-inform", "DER", "-in", "envelope.der",
          "-inkey", keyUri(EE_TOKEN, OTHER ? SECOND : EE_KEY), "-out", "opened.der"]);
        return { run, ...r, ...(r.code === 0 ? { opened: new Uint8Array(readFileSync(join(dir, "opened.der"))) } : {}) };
      }

      it.each(["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"] as const)(
        "%s: OpenSSL's cms opens it to the certificate the page's token path recovered", async (setName) => {
          const got = await exchange(setName);
          expect(got.run.stop).toBeUndefined();
          expect(got.run.checks.filter((c) => !c.ok).map((c) => `${c.by} ${c.on}: ${c.name}`)).toEqual([]);
          expect(got.run.published).toBe(true);
          expect(got.code, got.out).toBe(0);
          expect(got.opened).toEqual(got.run.certificate);
          // One decapsulation, inside the token, on a session copy of the key; the shared secret's object destroyed once
          // read (src/kem.c), and the copy left to go with its session, which pkcs11-provider then closes.
          expect(keyCalls(got)).toEqual(allOk("C_Login", "C_CopyObject", DECAPSULATE, "C_DestroyObject"));
          expect(got.calls.slice(-3).map((c) => c.fn)).toEqual(["C_CloseSession", "C_CloseSession", "C_Finalize"]);
        }, 120_000);

      it.each([["kem-ciphertext"], ["wrapped-key"]] as const)(
        "ML-KEM-768, /ca's %s broken: the page's token path and OpenSSL's cms both refuse it", async (tamper) => {
          const got = await exchange("ML-KEM-768", tamper);
          expect([got.run.stop?.by, got.run.stop?.on, got.run.certificate]).toEqual(["end entity", "cp", undefined]);
          // The token decapsulates once; with the ciphertext changed, ML-KEM's implicit rejection gives another secret.
          // Either way the key unwrap that follows fails, as it does with a key in a file (row 4.4h.32).
          expect(got.code).toBe(4);
          expect(reason(got.out)).toBe("Provider routines, aes_wrap_cipher_internal, cipher operation failed");
          expect(keyCalls(got).filter(([fn]) => fn === DECAPSULATE)).toEqual(allOk(DECAPSULATE));
        }, 120_000);
    });

    describe("/ca's refusals, asked of the token through OpenSSL (row 4.4h.64)", () => {
      const at: { dir: string; tokenDir: string } = {} as never;
      const step = (id: string) => [...TOKEN_STEPS, ...KEM_STEPS].find((s) => s.id === id)!.expect;

      beforeAll(async () => {
        const dir = join(work, "refusals");
        const tokenDir = join(dir, "token");
        mkdirSync(dir, { recursive: true });
        // The keys of the model's token steps and ML-KEM steps: the issuing CA's, one that may not sign, the end entity's
        // ML-KEM-768 key and an ML-KEM-512 one that may not decapsulate.
        const [, , ee, nd] = await makeToken(tokenDir, CA_TOKEN, [["ML-DSA-65", KEY_ID, true], ["ML-DSA-44", NO_SIGN, false],
          ["ML-KEM-768", EE_KEY, true], ["ML-KEM-512", NO_DECAP, false]]);
        // Ciphertexts made outside the token, by /ca's ML-KEM, to the two public keys; one cut a byte short.
        const ct768 = ML_KEM_BY_NAME["ML-KEM-768"].impl.encapsulate(ee.publicKey!, seeded("m768")(32)).cipherText;
        writeFileSync(join(dir, "short.bin"), ct768.subarray(0, ct768.length - 1));
        writeFileSync(join(dir, "ct512.bin"), ML_KEM_BY_NAME["ML-KEM-512"].impl.encapsulate(nd.publicKey!, seeded("m512")(32)).cipherText);
        writeFileSync(join(dir, "message.bin"), SIGNED_MESSAGE);
        writeConfig(dir);
        writeConfig(dir, "wrong-pin.cnf", { pin: "not-the-pin" });
        Object.assign(at, { dir, tokenDir });
      }, 120_000);

      // [the model's step, what OpenSSL is asked, the call that answers it (none: the token is not asked), OpenSSL's report]
      const ASKED: [string, string[], string | undefined, string, string?][] = [
        ["no-sign", ["pkeyutl", "-sign", "-rawin", "-inkey", keyUri(CA_TOKEN, NO_SIGN), "-in", "message.bin", "-out", "x.sig"],
          "C_SignInit", "digital envelope routines, EVP_DigestSign, provider signature failure"],
        ["no-decapsulate", ["pkeyutl", "-decap", "-inkey", keyUri(CA_TOKEN, NO_DECAP), "-in", "ct512.bin", "-secret", "x.bin"],
          DECAPSULATE, "pkcs11, p11prov_mlkem_decapsulate, The key attributes do not allow this operation to be executed"],
        ["short-ciphertext", ["pkeyutl", "-decap", "-inkey", keyUri(CA_TOKEN, EE_KEY), "-in", "short.bin", "-secret", "x.bin"],
          DECAPSULATE, "pkcs11, p11prov_mlkem_decapsulate, reason(274)"],
        ["kem-sign", ["pkeyutl", "-sign", "-rawin", "-inkey", keyUri(CA_TOKEN, EE_KEY), "-in", "message.bin", "-out", "x.sig"],
          undefined, "digital envelope routines, do_sigver_init, operation not supported for this keytype"],
        // Last: one wrong PIN, which counts against the token's limit of attempts.
        ["wrong-pin", ["req", "-new", "-key", keyUri(CA_TOKEN, KEY_ID), "-subj", "/CN=x", "-out", "x.csr"],
          "C_Login", `Could not find or decode private key from ${keyUri(CA_TOKEN, KEY_ID)}`, "wrong-pin.cnf"],
      ];

      it.each(ASKED)("%s: the token answers as the model's step does, and OpenSSL reports it so", async (id, args, fn, report, config) => {
        const r = await openssl(at.dir, at.tokenDir, args, config);
        expect(r.code).not.toBe(0);
        const refused = r.calls.filter((c) => c.rv !== "CKR_OK");
        if (fn) {
          expect(refused).toEqual([{ fn, rv: step(id) }]);
        } else {
          // OpenSSL refuses before it asks the token: no signing call is made at all.
          expect([refused, r.calls.filter((c) => c.fn === "C_SignInit")]).toEqual([[], []]);
        }
        expect(id === "wrong-pin" ? r.out.split("\n")[0] : reason(r.out)).toBe(report);
      }, 60_000);
    });
  });
