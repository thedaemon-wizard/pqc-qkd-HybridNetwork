/**
 * /tls's client authentication (checklist row 4.4g.54): the CertificateRequest and the client's answer in the place and
 * with the content RFC 9846 gives them, each choice of the client's certificate taken or refused with the alert it names,
 * the purpose by RFC 5280 section 4.2.1 (extended key usage), and the two ways of breaking the answer.
 */
import { describe, expect, it } from "vitest";
import { shake256 } from "@noble/hashes/sha3.js";
import { makeMlDsaChain } from "../pki/build";
import { hex } from "../pki/der";
import { ANY_EXTENDED_KEY_USAGE, ID_KP_CLIENT_AUTH, ID_KP_SERVER_AUTH } from "../pki/oids";
import { allowsPurpose, readCertificate } from "../pki/x509";
import { CLIENT_CERTIFICATES, CLIENT_CHECK, issueClientCertificate, makeClientPki, type ClientCertificateId } from "./clientAuth";
import { runHandshake, schedulesAgree, tamperApplies, TLS_TAMPERS, type TlsTamperId } from "./handshake";
import { transcriptHash } from "./keySchedule";
import { certificateVerifyContent, readCertificateMessage, readCertificateRequest } from "./messages";

function seeded(label: string) {
  let n = 0;
  return (len: number) => shake256(new TextEncoder().encode(`${label}/${n++}`), { dkLen: len });
}
const AT = new Date(Date.UTC(2026, 11, 25, 12));
const chain = makeMlDsaChain("ML-DSA-65", "ML-DSA-44", AT, seeded("server chain"));
const pki = makeClientPki(AT, seeded("client pki"));
const run = (sends: ClientCertificateId, tamper?: TlsTamperId) =>
  runHandshake("X25519MLKEM768", chain, seeded(`${sends}/${tamper}`), tamper, { clientAuth: { pki, sends } });
const names = (r: ReturnType<typeof run>) => r.sent.map((s) => `${s.from}:${s.name}`);
const SERVER_FLIGHT = ["client:ClientHello", "server:ServerHello", "server:EncryptedExtensions", "server:CertificateRequest",
  "server:Certificate", "server:CertificateVerify", "server:Finished"];
const WITH_CERTIFICATE = [...SERVER_FLIGHT, "client:Certificate", "client:CertificateVerify", "client:Finished"];
const WITHOUT = [...SERVER_FLIGHT, "client:Certificate", "client:Finished"];

describe("the CertificateRequest (RFC 9846 section 4.4.2)", () => {
  it("follows EncryptedExtensions, with an empty context and signature_algorithms of the three ML-DSA schemes alone", () => {
    const sent = run("client-auth").sent[3];
    // Type 13, 15 bytes: no context, 12 bytes of extensions, signature_algorithms (13), 8 bytes, a list of 6.
    expect(hex(sent.bytes)).toBe("0d00000f" + "00" + "000c" + "000d" + "0008" + "0006" + "090409050906");
    expect(readCertificateRequest(sent.bytes)).toEqual([0x0904, 0x0905, 0x0906]);
  });

  it("is refused by the reader without signature_algorithms, or with a context", () => {
    expect(() => readCertificateRequest(Uint8Array.of(13, 0, 0, 3, 0, 0, 0))).toThrow(/no signature_algorithms/);
    expect(() => readCertificateRequest(Uint8Array.of(13, 0, 0, 4, 1, 7, 0, 0))).toThrow(/not empty/);
  });
});

describe("the client's answer, by the certificate it has", () => {
  it.each(CLIENT_CERTIFICATES.map((c) => [c.label, c] as const))("%s", (_, c) => {
    const r = run(c.id);
    const empty = c.id === "none" || c.id === "none-required";
    expect(names(r)).toEqual(empty ? WITHOUT : WITH_CERTIFICATE);
    expect(readCertificateMessage(r.sent[7].bytes)).toHaveLength(empty ? 0 : 1);
    expect(r.checks!.every((x) => x.ok)).toBe(true);
    if (c.alert) expect(r.alert).toMatchObject({ from: "server", alert: c.alert });
    else expect(r.alert).toBeUndefined();
    expect(!!r.clientAuth!.certificate).toBe(c.id === "client-auth" || c.id === "no-purpose");
    // The client has finished when the server refuses it: both schedules are there, the resumption secret only without a refusal.
    expect(schedulesAgree(r)).toBe(true);
    expect(!!r.server!.schedule!.resumptionSecret).toBe(!c.alert);
  });

  it("is checked in order, up to the first check that fails", () => {
    const checked = (id: ClientCertificateId) => run(id).clientAuth!.checks.map((c) => `${c.name}: ${c.ok}`);
    const { empty, chain: chained, purpose, verify, finished } = CLIENT_CHECK;
    expect(checked("client-auth")).toEqual([chained, purpose, verify, finished].map((n) => `${n}: true`));
    expect(checked("server-auth")).toEqual([`${chained}: true`, `${purpose}: false`]);
    expect(checked("other-ca")).toEqual([`${chained}: false`]);
    expect(checked("none")).toEqual([`${empty}: true`, `${finished}: true`]);
    expect(checked("none-required")).toEqual([`${empty}: false`]);
  });

  it("says why it refuses serverAuth alone: the purposes in the certificate", () => {
    expect(run("server-auth").alert!.why).toMatch(/^extKeyUsage holds id-kp-serverAuth, and not id-kp-clientAuth \(RFC 5280 section 4\.2\.1/);
  });

  it("goes into the resumption secret's transcript, the client's Certificate and CertificateVerify before its Finished", () => {
    const r = run("client-auth");
    expect(hex(r.client!.schedule!.transcriptHashToClientFinished!)).toBe(hex(transcriptHash(...r.sent.map((s) => s.bytes))));
  });
});

describe("the context strings (RFC 9846 section 4.5.2)", () => {
  it("are 64 spaces, the string of the end that signs, a zero byte and the hash, so the two differ", () => {
    const hash = new Uint8Array(32).fill(1);
    const text = (who: "server" | "client") => new TextDecoder().decode(certificateVerifyContent(hash, who).subarray(64, 97));
    expect([text("server"), text("client")]).toEqual(["TLS 1.3, server CertificateVerify", "TLS 1.3, client CertificateVerify"]);
    expect(certificateVerifyContent(hash, "client")).toHaveLength(64 + 33 + 1 + 32);
  });
});

describe("breaking the client's answer", () => {
  const ways = TLS_TAMPERS.filter((t) => t.for === "client");

  it.each(ways.map((t) => [t.id, t] as const))("%s stops the server with the alert named", (id, t) => {
    const r = run("client-auth", id);
    expect(names(r)).toEqual(WITH_CERTIFICATE);
    expect(r.alert).toMatchObject({ from: t.stops, alert: t.alert });
    const last = r.clientAuth!.checks.at(-1)!;
    expect([last.ok, last.name]).toEqual([false, id === "client-context" ? CLIENT_CHECK.verify : CLIENT_CHECK.finished]);
  });

  it("applies only where the client sends a certificate the server accepts", () => {
    expect(ways).toHaveLength(2);
    for (const t of ways) {
      const where = [undefined, ...CLIENT_CERTIFICATES.map((c) => c.id)].filter((id) => tamperApplies(t, "x25519", id));
      expect(where).toEqual(["client-auth", "no-purpose"]);
      expect(() => runHandshake("x25519", chain, seeded("no"), t.id)).toThrow(/no such part/);
    }
  });
});

describe("the purpose (RFC 5280 section 4.2.1, extended key usage)", () => {
  const cert = (purposes?: string[]) => readCertificate(issueClientCertificate(pki.ca.party, pki.client, AT, seeded("purpose"), purposes));
  it.each([
    ["no extension", undefined, true, true],
    ["clientAuth", [ID_KP_CLIENT_AUTH], true, false],
    ["serverAuth", [ID_KP_SERVER_AUTH], false, true],
    ["both", [ID_KP_SERVER_AUTH, ID_KP_CLIENT_AUTH], true, true],
    ["anyExtendedKeyUsage", [ANY_EXTENDED_KEY_USAGE], true, true],
    ["an empty list, which the syntax does not allow", [], false, false],
  ] as const)("%s", (_, purposes, client, server) => {
    const c = cert(purposes && [...purposes]);
    expect([allowsPurpose(c, ID_KP_CLIENT_AUTH).ok, allowsPurpose(c, ID_KP_SERVER_AUTH).ok]).toEqual([client, server]);
  });
});
