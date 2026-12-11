/**
 * The ACME client and certificate profiles, in the tab (checklist row 4.4h.92). Without a profile the client sends the
 * new order it always has, whatever the directory offers, and checks the chain as it always has. Asked for a profile
 * (draft-ietf-acme-profiles-03), it names it in the new order only if the directory's meta.profiles has it (sections 3
 * and 4), and otherwise sends nothing past the directory; it checks that the order names the profile back. Told that
 * the profile issues Merkle Tree certificates and given the Merkle Tree CA's certificate, it takes one certificate and no
 * chain, verifies it as /ca's relying party does (draft-ietf-plants-merkle-tree-certs-09 section 7.2) and checks it is
 * current; asked for a profile it is not told that of, it refuses a single certificate. The server is /ca's ACME server
 * model behind a wrapper that offers profiles, names the profile in its orders, and can answer the certificate request
 * with a Merkle Tree certificate from /ca's model of a Merkle Tree CA for the same key and name. Against Let's
 * Encrypt's Boulder, the CI job boulder runs the same client (acmeBoulder.test.ts).
 */
import { describe, expect, it } from "vitest";
import { shake256 } from "@noble/hashes/sha3.js";
import { ACME_CLIENT_CHECK, ACME_PROFILE_CHECK, AcmeServerModel, runAcme, type AcmeClientOptions, type AcmeRequest, type AcmeResponse } from "./acme";
import { keyUsageExt, KU, mlDsaParty, setByName, subjectAltNameExt } from "./build";
import { context, decode, integer, pemBlocks, seq, toPem } from "./der";
import { makeMlDsaHierarchy } from "./hierarchy";
import { fromB64u } from "./jose";
import { MtcIssuer } from "./mtcCa";
import { mlDsaCosigner, mtcCaCertificate, MTC_MAX_SERIAL, MTC_MIN_SERIAL } from "./mtcCert";
import { STEPS } from "./mtcVerify";
import { taiFromDotted, taiName } from "./tai";
import { readCertificate, subjectAltNames } from "./x509";

function seeded(label: string) {
  let n = 0;
  return (len: number) => shake256(new TextEncoder().encode(`acme-profile/${label}/${n++}`), { dkLen: len });
}
const AT = new Date(Date.UTC(2026, 11, 11, 12));
const h = makeMlDsaHierarchy(["ML-DSA-87", "ML-DSA-65", "ML-DSA-65", "ML-DSA-44"], AT, seeded("hierarchy"));
const LATER = new Date(h.madeAt.getTime() + 60_000);
const BASE = "https://acme.lab.example";
const PROFILES = { classic: "data:text/plain,a chain", mtc: "data:text/plain,a Merkle Tree certificate" };

/** /ca's model of a Merkle Tree CA (mtcCa.ts): its CA certificate, and a log whose CA cosigner signs from `seed`. */
function merkleTreeCa(seed: string) {
  const set = setByName("ML-DSA-44");
  const caId = taiFromDotted("32473.44");
  const ca = mlDsaCosigner(set, caId, seeded(seed)(32));
  const certificate = mtcCaCertificate({ caId, cosignerPublicKey: ca.publicKey, cosignerSet: set, minSerial: MTC_MIN_SERIAL,
    maxSerial: MTC_MAX_SERIAL, notBefore: h.madeAt, notAfter: new Date(h.madeAt.getTime() + 365 * 86_400_000) });
  return { caId, certificate, issuer: new MtcIssuer(caId, 1, ca) };
}

/**
 * The model behind a wrapper: its directory offers `profiles`, each order asked for one names it when `echo`, and with
 * `mtc` the certificate request is answered by one Merkle Tree certificate, from that CA's log, for the validity,
 * subject, key and names of the certificate the model issued. `newOrders` keeps the payload of each new order.
 */
function wrapped(server: AcmeServerModel, w: { profiles?: Record<string, string>; echo?: boolean; mtc?: ReturnType<typeof merkleTreeCa> }) {
  const newOrders: string[] = [];
  let asked: string | undefined;
  const transport = async (req: AcmeRequest): Promise<AcmeResponse> => {
    const kind = req.url.startsWith(`${BASE}/`) ? req.url.slice(BASE.length + 1).split("/")[0] : "";
    if (kind === "new-order") {
      const payload = new TextDecoder().decode(fromB64u(String(JSON.parse(req.body ?? "{}").payload)));
      newOrders.push(payload);
      asked = (JSON.parse(payload) as { profile?: string }).profile;
    }
    const res = await server.handle(req);
    if (kind === "directory" && w.profiles) {
      const dir = JSON.parse(res.body) as Record<string, unknown>;
      return { ...res, body: JSON.stringify({ ...dir, meta: { ...(dir.meta as object | undefined), profiles: w.profiles } }) };
    }
    if (["new-order", "order", "finalize"].includes(kind) && res.status < 300 && w.echo && asked) {
      return { ...res, body: JSON.stringify({ ...JSON.parse(res.body), profile: asked }) };
    }
    if (kind === "cert" && res.status === 200 && w.mtc) {
      const der = pemBlocks(res.body, "CERTIFICATE")[0];
      const tbs = decode(der).children[0].children;
      const index = w.mtc.issuer.append({ version: context(0, integer(2)), issuer: taiName(w.mtc.caId), validity: tbs[4].raw,
        subject: tbs[5].raw, spki: tbs[6].raw,
        extensions: context(3, seq(keyUsageExt([KU.digitalSignature]), subjectAltNameExt(subjectAltNames(readCertificate(der)) ?? []))) });
      const mtc = w.mtc.issuer.issueStandalone(BigInt(Math.floor(LATER.getTime() / 1000))).certificates.get(index)!;
      return { ...res, body: toPem("CERTIFICATE", mtc) };
    }
    return res;
  };
  return { transport, newOrders };
}

function setup(label: string, w: Parameters<typeof wrapped>[1] = {}, profile?: AcmeClientOptions["profile"], at: Date = LATER) {
  const wellKnown = new Map<string, string>();
  const server = new AcmeServerModel({ base: BASE, ca: { party: h.tiers[2].party, der: h.tiers[2].der! }, random: seeded(`${label}/server`),
    at: LATER, fetchHttp01: (id, token) => wellKnown.get(`${id}/${token}`) });
  const { transport, newOrders } = wrapped(server, w);
  const options: AcmeClientOptions = {
    transport, directoryUrl: server.directoryUrl, account: { alg: "ML-DSA-44", seed: seeded(`${label}/account`)(32) },
    random: seeded(`${label}/sign`), serveHttp01: (id, token, ka) => wellKnown.set(`${id}/${token}`, ka), at,
    ...(profile ? { profile } : {}),
  };
  return { options, newOrders, wellKnown, certKey: mlDsaParty("ML-DSA-44", "lab.example", seeded(`${label}/certificate key`)) };
}
const results = (checks: { name: string; ok: boolean }[]) => checks.map((c) => [c.name, c.ok]);
const ORDER = JSON.stringify({ identifiers: [{ type: "dns", value: "lab.example" }] });

describe("without a profile, the client does as it did", () => {
  it("sends the same new order and makes the same checks, though the directory offers profiles", async () => {
    for (const w of [{}, { profiles: PROFILES, echo: true }]) {
      const { options, newOrders, certKey } = setup("none", w);
      const run = await runAcme(options, "lab.example", certKey);
      expect(run.stop).toBeUndefined();
      expect(newOrders).toEqual([ORDER]);
      expect(results(run.clientChecks)).toEqual([[ACME_CLIENT_CHECK.chain, true], [ACME_CLIENT_CHECK.key, true], [ACME_CLIENT_CHECK.names, true]]);
      expect(run.chain).toHaveLength(2);
    }
  });

  it("awaits the http-01 callback, so one that returns a promise is served before the server looks", async () => {
    const { options, wellKnown, certKey } = setup("later");
    const run = await runAcme({ ...options, serveHttp01: async (id, token, ka) => {
      await new Promise((r) => setTimeout(r, 5));
      wellKnown.set(`${id}/${token}`, ka);
    } }, "lab.example", certKey);
    expect(run.stop).toBeUndefined();
    expect(run.clientChecks.every((c) => c.ok)).toBe(true);
  });
});

describe("asked for a profile (draft-ietf-acme-profiles-03)", () => {
  it("sends nothing past the directory when the directory does not name it", async () => {
    for (const w of [{}, { profiles: { classic: PROFILES.classic } }]) {
      const { options, newOrders, certKey } = setup("unoffered", w, { name: "mtc" });
      const run = await runAcme(options, "lab.example", certKey);
      expect(run.steps.map((s) => [s.resource, s.status])).toEqual([["directory", 200]]);
      expect(run.stop).toEqual({ resource: "directory", problem: "profile not advertised", detail: "the directory's meta.profiles does not name mtc" });
      expect(newOrders).toEqual([]);
    }
  });

  it("names an offered profile in the new order, and checks the order names it back", async () => {
    const { options, newOrders, certKey } = setup("classic", { profiles: PROFILES, echo: true }, { name: "classic" });
    const run = await runAcme(options, "lab.example", certKey);
    expect(newOrders).toEqual([JSON.stringify({ identifiers: [{ type: "dns", value: "lab.example" }], profile: "classic" })]);
    expect(results(run.clientChecks)).toEqual([[ACME_PROFILE_CHECK.profile, true], [ACME_CLIENT_CHECK.chain, true],
      [ACME_CLIENT_CHECK.key, true], [ACME_CLIENT_CHECK.names, true]]);
  });

  it("fails the profile check when the order does not name the profile", async () => {
    const { options, certKey } = setup("silent", { profiles: PROFILES }, { name: "classic" });
    const run = await runAcme(options, "lab.example", certKey);
    expect(run.clientChecks.filter((c) => !c.ok).map((c) => [c.name, c.detail])).toEqual([[ACME_PROFILE_CHECK.profile, "the order names no profile"]]);
  });
});

describe("a profile said to issue Merkle Tree certificates", () => {
  it("takes one Merkle Tree certificate that /ca's relying party verifies under the CA it was given", async () => {
    const ca = merkleTreeCa("mtca");
    const { options, certKey } = setup("mtc", { profiles: PROFILES, echo: true, mtc: ca }, { name: "mtc", mtcCa: ca.certificate });
    const run = await runAcme(options, "lab.example", certKey);
    expect(run.stop).toBeUndefined();
    expect(run.chain).toHaveLength(1);
    expect(results(run.clientChecks)).toEqual([[ACME_PROFILE_CHECK.profile, true], [ACME_PROFILE_CHECK.mtc, true],
      [ACME_CLIENT_CHECK.key, true], [ACME_CLIENT_CHECK.names, true]]);
    expect(run.clientChecks[1].detail).toBe("verified by 1 cosignature");
  });

  it("refuses it under another CA's key, at the cosigner policy", async () => {
    const { options, certKey } = setup("other", { profiles: PROFILES, echo: true, mtc: merkleTreeCa("mtca") },
      { name: "mtc", mtcCa: merkleTreeCa("another").certificate });
    const run = await runAcme(options, "lab.example", certKey);
    const failed = run.clientChecks.filter((c) => !c.ok);
    expect(failed.map((c) => c.name)).toEqual([ACME_PROFILE_CHECK.mtc]);
    expect(failed[0].detail).toMatch(new RegExp(`^refused at ${STEPS.cosigned.replace(/[.^]/g, "\\$&")}: `));
  });

  it("refuses it when it is not current at the time the client checks", async () => {
    const ca = merkleTreeCa("mtca");
    const { options, certKey } = setup("late", { profiles: PROFILES, echo: true, mtc: ca }, { name: "mtc", mtcCa: ca.certificate },
      new Date(LATER.getTime() + 400 * 86_400_000));
    const run = await runAcme(options, "lab.example", certKey);
    const failed = run.clientChecks.filter((c) => !c.ok);
    expect(failed.map((c) => c.name)).toEqual([ACME_PROFILE_CHECK.mtc]);
    expect(failed[0].detail).toMatch(/^verified, but not valid at the time checked: /);
  });

  it("refuses a chain where it was told to expect a Merkle Tree certificate", async () => {
    const ca = merkleTreeCa("mtca");
    const { options, certKey } = setup("chain", { profiles: PROFILES, echo: true }, { name: "mtc", mtcCa: ca.certificate });
    const run = await runAcme(options, "lab.example", certKey);
    expect(run.clientChecks.filter((c) => !c.ok).map((c) => [c.name, c.detail]))
      .toEqual([[ACME_PROFILE_CHECK.mtc, "2 certificate(s), not one Merkle Tree certificate"]]);
  });

  it("refuses the same single certificate under a profile it was not told issues them", async () => {
    const { options, certKey } = setup("untold", { profiles: PROFILES, echo: true, mtc: merkleTreeCa("mtca") }, { name: "mtc" });
    const run = await runAcme(options, "lab.example", certKey);
    expect(run.chain).toHaveLength(1);
    expect(run.clientChecks.filter((c) => !c.ok).map((c) => [c.name, c.detail]))
      .toEqual([[ACME_CLIENT_CHECK.chain, "one certificate, and no issuing CA's certificate after it"]]);
  });
});
