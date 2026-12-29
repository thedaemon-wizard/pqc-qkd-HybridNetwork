/**
 * The message sequences that /tls and /ca replay against the figures and tables of their standards, typed in from the RFCs on
 * 2026-12-29: the same messages, in the same order, between the same ends, and for TLS the same ones under encryption. What a
 * standard's figure has and the page has not is in the list below as `left out`, so that a page cannot lose a message unnoticed.
 */
import { shake256 } from "@noble/hashes/sha3.js";
import { describe, expect, it } from "vitest";
import rotation from "../rotation/rotationSteps.json";
import { AcmeServerModel, runAcme } from "../pki/acme";
import { makeMlDsaChain, mlDsaParty } from "../pki/build";
import { runCmp } from "../pki/cmp";
import { runCmpMac } from "../pki/cmpMac";
import { makeMlDsaHierarchy } from "../pki/hierarchy";
import { ML_KEM_BY_NAME } from "../pki/mlkemKeys";
import { acmeSteps } from "../replay/acmeSteps";
import { cmpMacSteps } from "../replay/cmpMacSteps";
import { cmpSteps } from "../replay/cmpSteps";
import { pskSteps } from "../replay/pskSteps";
import type { ReplayStep } from "../replay/replay";
import { retrySteps } from "../replay/retrySteps";
import { tlsSteps } from "../replay/tlsSteps";
import { makeClientPki } from "../tls/clientAuth";
import { runHandshake } from "../tls/handshake";
import { runRetryHandshake } from "../tls/helloRetryHandshake";
import { labPsk } from "../tls/psk";
import { runPskHandshake } from "../tls/pskHandshake";

let n = 0;
const random = (len: number) => shake256(new TextEncoder().encode(`standards/${n++}`), { dkLen: len });
const day = new Date(Date.UTC(2026, 11, 29, 12));
const chain = makeMlDsaChain("ML-DSA-65", "ML-DSA-44", day, random);
const h = makeMlDsaHierarchy(["ML-DSA-87", "ML-DSA-65", "ML-DSA-65", "ML-DSA-44"], day, random);
const at = new Date(h.madeAt.getTime() + 60_000);

/** One line per message: `>` from the client or end entity, `<` to it, and the braces and brackets of RFC 9846 for what the handshake and the application keys encrypt. */
const sequence = (steps: readonly ReplayStep[], asks: string) => steps.flatMap(({ message: m }) =>
  m ? [`${m.from === asks ? ">" : "<"} ${m.sealed === "handshake" ? `{${m.name}}` : m.sealed ? `[${m.name}]` : m.name}`] : []);

// Left out: the [Application Data] of Figures 2 and 3, and in Figure 3 the first handshake with its [NewSessionTicket]; those tabs end at Finished.
const SERVER_AUTH = ["< ServerHello", "< {EncryptedExtensions}", "< {Certificate}", "< {CertificateVerify}", "< {Finished}"];
const APPLICATION = ["> [Application Data]", "< [Application Data]"];
const RFC9846_FIG1 = ["> ClientHello", "< ServerHello", "< {EncryptedExtensions}", "< {CertificateRequest}", "< {Certificate}", "< {CertificateVerify}",
  "< {Finished}", "> {Certificate}", "> {CertificateVerify}", "> {Finished}", ...APPLICATION];

describe("RFC 9846 (TLS 1.3), Figures 1 to 3", () => {
  it("/tls, a full handshake: Figure 1, with the client's certificate and without it", () => {
    const pki = makeClientPki(day, random);
    expect(sequence(tlsSteps(runHandshake("X25519MLKEM768", chain, random, undefined, { clientAuth: { pki, sends: "client-auth" } })), "client")).toEqual(RFC9846_FIG1);
    expect(sequence(tlsSteps(runHandshake("X25519MLKEM768", chain, random)), "client")).toEqual(["> ClientHello", ...SERVER_AUTH, "> {Finished}", ...APPLICATION]);
  });

  it("/tls, a HelloRetryRequest: Figure 2", () => {
    const run = runRetryHandshake({ supportedGroups: ["x25519", "X25519MLKEM768"], keyShares: ["x25519"] }, "X25519MLKEM768", chain, random);
    expect(sequence(retrySteps(run), "client").map((m) => m.replace(/Hello[12]$/, "Hello")))
      .toEqual(["> ClientHello", "< HelloRetryRequest", "> ClientHello", ...SERVER_AUTH, "> {Finished}"]);
  });

  it("/tls, a pre-shared key: the subsequent handshake of Figure 3", () => {
    expect(sequence(pskSteps(runPskHandshake("X25519MLKEM768", labPsk(), random)), "client"))
      .toEqual(["> ClientHello", "< ServerHello", "< {EncryptedExtensions}", "< {Finished}", "> {Finished}"]);
  });
});

describe("the certificate protocols on /ca", () => {
  it("RFC 8555 (ACME) section 7.1: the table's requests, in its order", async () => {
    const wellKnown = new Map<string, string>();
    const server = new AcmeServerModel({ base: "https://acme.lab.example", ca: { party: h.tiers[2].party, der: h.tiers[2].der! }, random, at,
      fetchHttp01: (id, token) => wellKnown.get(`${id}/${token}`) });
    const run = await runAcme({ transport: async (r) => server.handle(r), directoryUrl: server.directoryUrl, account: { alg: "ML-DSA-65", seed: random(32) },
      random, serveHttp01: (id, token, ka) => wellKnown.set(`${id}/${token}`, ka), serverChecks: () => server.checks, at }, "lab.example",
    mlDsaParty("ML-DSA-44", "lab.example", random));
    // The table's ten, and one more: the client polls the authorization (section 7.5.1) before the order.
    expect(sequence(acmeSteps(run, "ML-DSA-65"), "client").map((m) => m.slice(2))).toEqual(["GET directory", "HEAD new-nonce", "new-account", "new-order", "authz", "chall",
      "authz", "order", "finalize", "order", "cert"]);
  });

  it("RFC 9810 (CMP), the table of an initial registration: ir, ip, certConf, pkiconf, and the same with cr and cp", async () => {
    const four = (request: string, response: string) => [`> ${request}`, `< ${response}`, "> certConf", "< pkiconf"];
    expect(sequence(cmpMacSteps(await runCmpMac(h, random, at)), "end entity")).toEqual(four("ir", "ip"));
    expect(sequence(cmpSteps(await runCmp(h, ML_KEM_BY_NAME["ML-KEM-768"], random, at)), "end entity")).toEqual(four("cr", "cp"));
  });
});

describe("the exchanges read from strongSwan's log on /key-rotation", () => {
  it("RFC 9242: a pair each of IKE_SA_INIT, IKE_INTERMEDIATE and IKE_AUTH, each complete before the next", () => {
    const ike = rotation.ipsec.flatMap((s) => (s.wire.startsWith("IKE_") ? [`${s.from} ${s.wire}`] : []));
    expect(ike).toEqual(["IKE_SA_INIT", "IKE_INTERMEDIATE", "IKE_AUTH"].flatMap((x) => [`a ${x}`, `b ${x}`]));
  });
});
