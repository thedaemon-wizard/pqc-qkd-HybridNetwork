/**
 * Checklist row 4.4g.42: what /tls's group choice gives for OpenSSL 3.5's group tuples ("openssl-tuples",
 * groupChoice.ts) is what OpenSSL 3.5.10's libssl answers. Row 4.4g.21 holds the policy to the rule OpenSSL's manual
 * documents; here a real server is asked. It is tools/symcrypt/symcrypt_tls_server.c in the CI job symcrypt: libssl
 * picks, and every group it can pick is the SymCrypt provider's (SymCrypt-OpenSSL 1.11.3), the only provider beside
 * OpenSSL's base one in its library context. Its groups are TLS_SERVER_GROUPS, an OpenSSL group list, which the model
 * reads with parseOpenSslGroupList; the job gives it NCSC's server list (NCSC_SERVER_GROUPS).
 *
 * For each ClientHello, the clients the model lists (each its supported_groups and the groups it sends shares for, with
 * shares the page makes, each from its own key) and offers made to reach each of the model's outcomes, the page sends
 * the ClientHello to the server and reads the first record that comes back: a ServerHello and the group of its key
 * share, a HelloRetryRequest and the group it names, or an alert. That must be the model's outcome, the group or the
 * alert included. Nothing past the first record is read.
 *
 * Runs only with TLS_GROUP_CHOICE_PORT (the server's port on 127.0.0.1) and TLS_SERVER_GROUPS set; TLS_PEER names the
 * server in the test's title.
 */
import { connect } from "node:net";
import { describe, expect, it } from "vitest";
import { x25519 } from "@noble/curves/ed25519.js";
import { choose, CLIENTS, NAMED_GROUPS, parseOpenSslGroupList, type ClientOffer, type NamedGroupName } from "./groupChoice";
import { isHelloRetryRequest, readHelloRetryRequest } from "./helloRetry";
import { clientShare, ecdhKeyPair, HYBRIDS, isHybrid, type GroupName } from "./hybrid";
import { clientHelloExtensions, EXTENSION, extension, readServerHello, readServerKeyShare, SIGNATURE_SCHEME, TLS_AES_128_GCM_SHA256, writeClientHello } from "./messages";
import { ALERT_NAMES, RECORD } from "./testRecords";

const PORT = Number(process.env.TLS_GROUP_CHOICE_PORT ?? 0);
const SERVER_GROUPS = process.env.TLS_SERVER_GROUPS ?? "";
const PEER = process.env.TLS_PEER ?? "OpenSSL";
const random = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const NAME_OF = new Map<number, NamedGroupName>(
  (Object.entries(NAMED_GROUPS) as [NamedGroupName, number][]).map(([name, code]) => [code, name]));

/**
 * Offers that reach each outcome of the tuple policy with NCSC's list, beside the model's clients: a hybrid share where
 * the client prefers a group the server lacks; a share only in a later tuple while an earlier tuple has a listed group
 * (a retry, though the server could use the share); a retry for a hybrid on another curve; a share in the second tuple;
 * a retry in the third; and no group the server has.
 */
const OFFERS: (ClientOffer & { id: string })[] = [
  { id: "x25519 first, then X25519MLKEM768, a share for each", supportedGroups: ["x25519", "X25519MLKEM768"], keyShares: ["x25519", "X25519MLKEM768"] },
  { id: "SecP384r1MLKEM1024 with a share, X25519MLKEM768 without", supportedGroups: ["SecP384r1MLKEM1024", "X25519MLKEM768"], keyShares: ["SecP384r1MLKEM1024"] },
  { id: "P-384 with a share, SecP256r1MLKEM768 without", supportedGroups: ["secp384r1", "SecP256r1MLKEM768"], keyShares: ["secp384r1"] },
  { id: "P-384 and SecP384r1MLKEM1024, a share for each", supportedGroups: ["secp384r1", "SecP384r1MLKEM1024"], keyShares: ["secp384r1", "SecP384r1MLKEM1024"] },
  { id: "x25519 with a share, P-384 without", supportedGroups: ["x25519", "secp384r1"], keyShares: ["x25519"] },
  { id: "x25519 alone", supportedGroups: ["x25519"], keyShares: ["x25519"] },
];

/** A key share for a group, made by the page from a key of its own. */
function shareFor(group: NamedGroupName): Uint8Array {
  if (group === "x25519") return x25519.getPublicKey(random(32));
  if (group === "secp256r1") return ecdhKeyPair(HYBRIDS.SecP256r1MLKEM768.ecdh, random).share;
  if (group === "secp384r1") return ecdhKeyPair(HYBRIDS.SecP384r1MLKEM1024.ecdh, random).share;
  if (isHybrid(group as GroupName)) return clientShare(group as GroupName, random).share;
  throw new Error(`the page makes no share for ${group} here`);
}

type Answer = { kind: "server-hello" | "hello-retry"; group: NamedGroupName | string } | { kind: "abort"; alert: string };

/** Sends the ClientHello in a handshake record and reads the first record back. */
function firstAnswer(clientHello: Uint8Array): Promise<Answer> {
  return new Promise((resolve, reject) => {
    const socket = connect(PORT, "127.0.0.1");
    let got = Buffer.alloc(0);
    let done = false;
    const finish = (error?: Error, answer?: Answer) => {
      if (done) return;
      done = true;
      socket.destroy();
      if (error) reject(error);
      else resolve(answer!);
    };
    const named = (code: number) => NAME_OF.get(code) ?? `0x${code.toString(16).padStart(4, "0")}`;
    socket.setTimeout(10_000, () => finish(new Error("no answer within 10 s")));
    socket.on("error", (e) => finish(e));
    socket.on("connect", () => {
      socket.write(Buffer.concat([Buffer.from([RECORD.handshake, 0x03, 0x01, clientHello.length >> 8, clientHello.length & 0xff]), clientHello]));
    });
    socket.on("data", (chunk: Buffer) => {
      got = Buffer.concat([got, chunk]);
      if (got.length < 5 || got.length < 5 + got.readUInt16BE(3)) return;
      const body = Uint8Array.from(got.subarray(5, 5 + got.readUInt16BE(3)));
      if (got[0] === RECORD.alert) return finish(undefined, { kind: "abort", alert: ALERT_NAMES[body[1]] ?? `alert ${body[1]}` });
      if (got[0] !== RECORD.handshake || body[0] !== 2) return finish(new Error(`not a ServerHello: record ${got[0]}, message ${body[0]}`));
      const message = body.subarray(0, 4 + ((body[1] << 16) | (body[2] << 8) | body[3]));
      if (isHelloRetryRequest(message)) {
        const hrr = readHelloRetryRequest(message);
        return finish(undefined, { kind: "hello-retry", group: hrr.selectedGroup === undefined ? "none" : named(hrr.selectedGroup) });
      }
      const share = readServerKeyShare(extension(readServerHello(message).extensions, EXTENSION.keyShare)!);
      finish(undefined, { kind: "server-hello", group: named(share.group) });
    });
  });
}

const CASES: (ClientOffer & { id: string })[] = [...CLIENTS.map((c) => ({ id: c.label, supportedGroups: c.supportedGroups, keyShares: c.keyShares })), ...OFFERS];

describe.skipIf(!PORT || !SERVER_GROUPS)(`/tls's group choice for OpenSSL 3.5's tuples is what ${PEER} answers`, () => {
  const { tuples } = SERVER_GROUPS ? parseOpenSslGroupList(SERVER_GROUPS) : { tuples: [] };
  const server = { groups: tuples.flat(), policy: "openssl-tuples" as const, tuples };

  it("reaches each of the model's outcomes at least once", () => {
    const kinds = new Set(CASES.map((c) => choose(c, server).kind));
    expect([...kinds].sort()).toEqual(["abort", "hello-retry", "server-hello"]);
  });

  it.each(CASES.map((c) => [c.id, c] as const))("%s", async (_id, offer) => {
    const expected = choose(offer, server);
    const clientHello = writeClientHello({
      random: random(32), sessionId: random(32), cipherSuites: [TLS_AES_128_GCM_SHA256],
      extensions: clientHelloExtensions(offer.supportedGroups.map((g) => NAMED_GROUPS[g]),
        [SIGNATURE_SCHEME.mldsa44, SIGNATURE_SCHEME.mldsa65, SIGNATURE_SCHEME.mldsa87],
        offer.keyShares.map((g) => ({ group: NAMED_GROUPS[g], share: shareFor(g) }))),
    });
    const answer = await firstAnswer(clientHello);
    if (expected.kind === "abort") expect(answer).toEqual({ kind: "abort", alert: expected.alert });
    else expect(answer).toEqual({ kind: expected.kind, group: expected.group });
  }, 30_000);
});
