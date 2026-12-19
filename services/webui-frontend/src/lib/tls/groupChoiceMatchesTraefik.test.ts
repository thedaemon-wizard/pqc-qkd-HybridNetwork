/**
 * Checklist row 4.4g.48: the group Traefik v3.8.3 takes, and writes in its access log's TLSCurve field, is what /tls's
 * group choice gives under its "go-pq-share" policy, Go 1.27.5's server rule, for the model's clients and offers that
 * reach each outcome; and under its "server-order" policy too, but at two offers, pinned, where that policy and Go's
 * rule part. Traefik's TLS is Go 1.27.5's crypto/tls (the release binary's `traefik version`); it hands the groups of its
 * TLS options' curvePreferences to tls.Config.CurvePreferences (pkg/tls/tlsmanager.go at v3.8.3), and Go ranks the
 * enabled groups in its own order whatever the order of that list: curvePreferenceOrder() in src/crypto/tls/defaults.go
 * at go1.27.5, X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM1024, then P-384, P-521, X25519 and P-256
 * (Config.curvePreferences in common.go keeps that order and drops what is not enabled). The model's "go-pq-share"
 * server is given the groups enabled in the order the server's configuration lists them, and ranks them itself; its
 * "server-order" server is given them in Go's order.
 *
 * Go's server does not stop at its order (processClientHello, src/crypto/tls/handshake_server_tls13.go at go1.27.5): of
 * its groups the client lists, it sorts those the client sent a key share for first, then the post-quantum ones first
 * (both stable sorts), and takes the first, with a HelloRetryRequest if no share came for it. RFC 9846 section 4.3.8
 * leaves the choice to the server; Go's comment cites draft-ietf-tls-key-share-prediction section 4 for putting
 * post-quantum groups first. goTakes() below is that rule as this file reads the source, apart from groupChoice.ts's
 * reading, which must give the same at every case. Where goTakes() and "server-order" part is pinned (PINNED): a share
 * for a group later in the server's order than one the client lists without a share, within the post-quantum groups or
 * within the classical ones, is taken by Go at once, where "server-order" asks for the other group. Every answer must be
 * goTakes()'s and the "go-pq-share" policy's, and every answer outside PINNED the "server-order" policy's.
 *
 * Two servers: "default", whose TLS options set no curvePreferences (tools/traefik/default.yml: Go's defaults, all but
 * MLKEM1024), and "listed", whose curvePreferences are TRAEFIK_LISTED_CURVES (tools/traefik/listed.yml, listed as P-256,
 * X25519, X25519MLKEM768, an order Go does not follow: a client with shares for P-256 and X25519 gets X25519).
 *
 * For each server and each case: the page sends a ClientHello it makes (the case's groups and shares, shares from keys
 * of its own, offering ML-DSA and ecdsa_secp256r1_sha256, the test certificate's scheme) and reads the first record
 * back, as groupChoiceMatchesOpenssl.test.ts does: a ServerHello and its key share's group, a HelloRetryRequest and the
 * group it names, or an alert. Then OpenSSL 3.5.10's s_client, given the case's groups with a "*" before each it sends a
 * share for, makes a request to /<TRAEFIK_RUN>/case-<n> and must get Traefik's noop service's 418, or fail where the
 * model says abort; and the Go client (tools/traefik/goclient, a default tls.Config, the model's go-crypto-tls client)
 * has asked for /<TRAEFIK_RUN>/go-default. Traefik's access log must hold one entry for each request that was answered,
 * none for the others, its TLSCurve the group taken (after a HelloRetryRequest, the one it asked for), as crypto/tls's
 * CurveID.String names it, its TLSVersion 1.3.
 *
 * Runs only with TRAEFIK_DEFAULT_PORT, TRAEFIK_LISTED_PORT, TRAEFIK_LISTED_CURVES, TRAEFIK_DEFAULT_LOG,
 * TRAEFIK_LISTED_LOG, TRAEFIK_OPENSSL (OpenSSL 3.5.10's openssl) and TRAEFIK_RUN set; the model's own checks against
 * goTakes() and PINNED run always.
 */
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { connect } from "node:net";
import { beforeAll, describe, expect, it } from "vitest";
import { x25519 } from "@noble/curves/ed25519.js";
import {
  choose, CLIENTS, GO_CURVE_PREFERENCE_ORDER, GO_POST_QUANTUM as GO_POST_QUANTUM_OF_MODEL, NAMED_GROUPS, type ClientOffer, type NamedGroupName,
  type Outcome, type ServerConfig,
} from "./groupChoice";
import { isHelloRetryRequest, readHelloRetryRequest } from "./helloRetry";
import { clientShare, ecdhKeyPair, HYBRIDS, isHybrid, type GroupName } from "./hybrid";
import { clientHelloExtensions, EXTENSION, extension, readServerHello, readServerKeyShare, SIGNATURE_SCHEME, TLS_AES_128_GCM_SHA256, writeClientHello } from "./messages";
import { ALERT_NAMES, RECORD } from "./testRecords";

const env = process.env;
const RUN = env.TRAEFIK_RUN ?? "";
const OPENSSL = env.TRAEFIK_OPENSSL ?? "";
const READY = [env.TRAEFIK_DEFAULT_PORT, env.TRAEFIK_LISTED_PORT, env.TRAEFIK_LISTED_CURVES, env.TRAEFIK_DEFAULT_LOG,
  env.TRAEFIK_LISTED_LOG, OPENSSL, RUN].every((v) => !!v);

/** curvePreferenceOrder() of Go 1.27.5 (src/crypto/tls/defaults.go), with the default tlsdemote256ecc. */
const GO_ORDER: readonly NamedGroupName[] = [
  "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM1024", "secp384r1", "secp521r1", "x25519", "secp256r1",
];
/** defaultCurveEnabled(): all of GO_ORDER but MLKEM1024 for a main module whose go line is 1.26 or later (Traefik's: 1.27.0). */
const GO_DEFAULT_ENABLED = GO_ORDER.filter((g) => g !== "MLKEM1024");
/** isPQKeyExchange() (src/crypto/tls/common.go). */
const GO_POST_QUANTUM = new Set<NamedGroupName>(["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM1024"]);
/** Traefik's curvePreferences names (CurveIDs, pkg/tls/certificate.go at v3.8.3) for the groups the model has. */
const TRAEFIK_NAMES: Record<string, NamedGroupName> = {
  secp256r1: "secp256r1", CurveP256: "secp256r1", secp384r1: "secp384r1", CurveP384: "secp384r1", secp521r1: "secp521r1",
  CurveP521: "secp521r1", x25519: "x25519", X25519: "x25519", x25519mlkem768: "X25519MLKEM768", X25519MLKEM768: "X25519MLKEM768",
  secp256r1mlkem768: "SecP256r1MLKEM768", SecP256r1MLKEM768: "SecP256r1MLKEM768", secp384r1mlkem1024: "SecP384r1MLKEM1024",
  SecP384r1MLKEM1024: "SecP384r1MLKEM1024", mlkem1024: "MLKEM1024", MLKEM1024: "MLKEM1024",
};
/** crypto/tls's CurveID.String() (src/crypto/tls/common_string.go), which Traefik writes as TLSCurve. */
const GO_NAME: Partial<Record<NamedGroupName, string>> = {
  secp256r1: "CurveP256", secp384r1: "CurveP384", secp521r1: "CurveP521", x25519: "X25519", X25519MLKEM768: "X25519MLKEM768",
  SecP256r1MLKEM768: "SecP256r1MLKEM768", SecP384r1MLKEM1024: "SecP384r1MLKEM1024", MLKEM1024: "MLKEM1024",
};
/** OpenSSL 3.5's group names for s_client -groups. */
const OPENSSL_NAME: Partial<Record<NamedGroupName, string>> = {
  secp256r1: "P-256", secp384r1: "P-384", secp521r1: "P-521", x25519: "X25519", X25519MLKEM768: "X25519MLKEM768",
  SecP256r1MLKEM768: "SecP256r1MLKEM768", SecP384r1MLKEM1024: "SecP384r1MLKEM1024",
};

/** The groups a server's configuration enables, in the order it lists them: what the model's "go-pq-share" server is given. */
function configured(curvePreferences?: readonly string[]): NamedGroupName[] {
  if (!curvePreferences) return [...GO_DEFAULT_ENABLED];
  return curvePreferences.map((c) => {
    const g = TRAEFIK_NAMES[c];
    if (!g) throw new RangeError(`${c} is not a curvePreferences name Traefik has`);
    return g;
  });
}

/** The groups a server enables, in the order Go ranks them: what goTakes() and the model's "server-order" server are given. */
const goEnabled = (curvePreferences?: readonly string[]): NamedGroupName[] =>
  GO_ORDER.filter((g) => configured(curvePreferences).includes(g));

/** Go 1.27.5's server rule (processClientHello): what it answers to an offer, in the model's Outcome form. */
function goTakes(offer: ClientOffer, enabled: readonly NamedGroupName[]): Pick<Outcome, "kind"> & { group?: NamedGroupName } {
  const preferred = enabled.filter((g) => offer.supportedGroups.includes(g));
  if (preferred.length === 0) return { kind: "abort" };
  const hasShare = (g: NamedGroupName) => offer.keyShares.includes(g);
  // Two stable sorts, as the source has them: shares first, then post-quantum first.
  const byShare = [...preferred].sort((a, b) => Number(hasShare(b)) - Number(hasShare(a)));
  const ranked = byShare.sort((a, b) => Number(GO_POST_QUANTUM.has(b)) - Number(GO_POST_QUANTUM.has(a)));
  const group = ranked[0];
  return { kind: hasShare(group) ? "server-hello" : "hello-retry", group };
}

/**
 * Offers beside the model's clients: a retry for a hybrid where only the classical group came with a share; a share
 * for a hybrid later in Go's order than one listed without a share; a share for X25519 while P-384, earlier in Go's
 * order, is listed without one; shares for P-256 and X25519, which "listed" lists in that order; P-384 alone, which
 * "listed" does not enable; and a retry for SecP384r1MLKEM1024 where only P-256 came with a share.
 */
const OFFERS: (ClientOffer & { id: string })[] = [
  { id: "x25519 with a share, X25519MLKEM768 without", supportedGroups: ["x25519", "X25519MLKEM768"], keyShares: ["x25519"] },
  { id: "SecP256r1MLKEM768 with a share, X25519MLKEM768 without", supportedGroups: ["SecP256r1MLKEM768", "X25519MLKEM768"], keyShares: ["SecP256r1MLKEM768"] },
  { id: "x25519 with a share, P-384 without", supportedGroups: ["x25519", "secp384r1"], keyShares: ["x25519"] },
  { id: "P-256 and x25519, a share for each", supportedGroups: ["secp256r1", "x25519"], keyShares: ["secp256r1", "x25519"] },
  { id: "P-384 alone", supportedGroups: ["secp384r1"], keyShares: ["secp384r1"] },
  { id: "P-256 with a share, SecP384r1MLKEM1024 without", supportedGroups: ["secp256r1", "SecP384r1MLKEM1024"], keyShares: ["secp256r1"] },
];
const CASES: (ClientOffer & { id: string })[] = [
  ...CLIENTS.map((c) => ({ id: c.label, supportedGroups: c.supportedGroups, keyShares: c.keyShares })), ...OFFERS,
];
const GO_CLIENT = CLIENTS.find((c) => c.id === "go-crypto-tls")!;

const LISTED_CURVES = (env.TRAEFIK_LISTED_CURVES ?? "secp256r1,x25519,X25519MLKEM768").split(",");
const SERVERS = [
  { name: "default", port: Number(env.TRAEFIK_DEFAULT_PORT ?? 0), log: env.TRAEFIK_DEFAULT_LOG ?? "", configured: configured(), enabled: goEnabled() },
  {
    name: "listed", port: Number(env.TRAEFIK_LISTED_PORT ?? 0), log: env.TRAEFIK_LISTED_LOG ?? "",
    configured: configured(LISTED_CURVES), enabled: goEnabled(LISTED_CURVES),
  },
] as const;
/** The model's server under Go's rule, given the groups as the configuration lists them, and under the server's order, in Go's order. */
const goServer = (s: (typeof SERVERS)[number]): ServerConfig => ({ groups: s.configured, policy: "go-pq-share" });
const orderServer = (s: (typeof SERVERS)[number]): ServerConfig => ({ groups: s.enabled, policy: "server-order" });

/** Where Go's rule and the model's "server-order" policy part, by server: each must be one, and no other. */
const PINNED: Record<string, readonly string[]> = {
  default: ["SecP256r1MLKEM768 with a share, X25519MLKEM768 without", "x25519 with a share, P-384 without"],
  listed: [],
};

const outcomeOf = (o: Outcome) => (o.kind === "abort" ? { kind: o.kind } : { kind: o.kind, group: o.group });

describe("Go 1.27.5's server rule, as goTakes() reads it, against /tls's model", () => {
  it("is the model's go-pq-share policy at every case, on both servers, and groupChoice.ts reads Go's order and its post-quantum groups as this file does", () => {
    expect(GO_CURVE_PREFERENCE_ORDER).toEqual(GO_ORDER);
    expect([...GO_POST_QUANTUM_OF_MODEL].sort()).toEqual([...GO_POST_QUANTUM].sort());
    for (const s of SERVERS) {
      const parted = CASES.filter((c) => JSON.stringify(goTakes(c, s.enabled)) !== JSON.stringify(outcomeOf(choose(c, goServer(s)))));
      expect(parted.map((c) => c.id), s.name).toEqual([]);
    }
  });

  it("parts from the model's server-order policy exactly at the pinned offers", () => {
    for (const s of SERVERS) {
      const parted = CASES.filter((c) => JSON.stringify(goTakes(c, s.enabled)) !== JSON.stringify(outcomeOf(choose(c, orderServer(s)))));
      expect(parted.map((c) => c.id), s.name).toEqual(PINNED[s.name]);
    }
  });

  it("takes the shares and the post-quantum groups first, and ignores the order curvePreferences lists", () => {
    const [def, listed] = SERVERS;
    expect(listed.enabled).toEqual(["X25519MLKEM768", "x25519", "secp256r1"]);
    expect(goTakes(OFFERS[1], def.enabled)).toEqual({ kind: "server-hello", group: "SecP256r1MLKEM768" });
    expect(goTakes(OFFERS[2], def.enabled)).toEqual({ kind: "server-hello", group: "x25519" });
    expect(goTakes(OFFERS[0], def.enabled)).toEqual({ kind: "hello-retry", group: "X25519MLKEM768" });
    expect(goTakes(OFFERS[3], listed.enabled)).toEqual({ kind: "server-hello", group: "x25519" });
    expect(goTakes(OFFERS[4], listed.enabled)).toEqual({ kind: "abort" });
    for (const s of SERVERS) expect(goTakes(GO_CLIENT, s.enabled), s.name).toEqual({ kind: "server-hello", group: "X25519MLKEM768" });
  });
});

const random = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const NAME_OF = new Map<number, NamedGroupName>(
  (Object.entries(NAMED_GROUPS) as [NamedGroupName, number][]).map(([name, code]) => [code, name]));
/** ecdsa_secp256r1_sha256 (RFC 9846 section 4.3.3): the test certificate's scheme. */
const ECDSA_SECP256R1_SHA256 = 0x0403;

/** A key share for a group, made by the page from a key of its own (as in groupChoiceMatchesOpenssl.test.ts). */
function shareFor(group: NamedGroupName): Uint8Array {
  if (group === "x25519") return x25519.getPublicKey(random(32));
  if (group === "secp256r1") return ecdhKeyPair(HYBRIDS.SecP256r1MLKEM768.ecdh, random).share;
  if (group === "secp384r1") return ecdhKeyPair(HYBRIDS.SecP384r1MLKEM1024.ecdh, random).share;
  if (isHybrid(group as GroupName)) return clientShare(group as GroupName, random).share;
  throw new Error(`the page makes no share for ${group} here`);
}

type Answer = { kind: "server-hello" | "hello-retry"; group: NamedGroupName | string } | { kind: "abort"; alert: string };

/** Sends the ClientHello in a handshake record to 127.0.0.1:port and reads the first record back. */
function firstAnswer(port: number, clientHello: Uint8Array): Promise<Answer> {
  return new Promise((resolve, reject) => {
    const socket = connect(port, "127.0.0.1");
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

/** s_client's -groups for an offer: its groups in order, "*" before each it sends a share for. */
const opensslGroups = (offer: ClientOffer) =>
  offer.supportedGroups.map((g) => `${offer.keyShares.includes(g) ? "*" : ""}${OPENSSL_NAME[g] ?? g}`).join(":");

interface LogEntry { RequestPath?: string; TLSCurve?: string; TLSVersion?: string; DownstreamStatus?: number }
const readLog = (path: string): LogEntry[] =>
  readFileSync(path, "utf8").split("\n").filter((l) => l.trim()).map((l) => JSON.parse(l) as LogEntry);

describe.skipIf(!READY)("/tls's group choice is what Traefik v3.8.3 answers and logs", () => {
  /**
   * s_client's request for each case to each server, made before any test reads an access log, so that each log holds
   * every request of the run whichever test reads it first.
   */
  const answered = new Map<string, { answered: boolean; stderr: string }[]>();
  beforeAll(() => {
    for (const s of SERVERS) {
      answered.set(s.name, CASES.map((offer, n) => {
        const run = spawnSync(OPENSSL, ["s_client", "-connect", `127.0.0.1:${s.port}`, "-tls1_3", "-groups", opensslGroups(offer), "-ign_eof"],
          { input: `GET /${RUN}/case-${n} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n`, encoding: "utf8", timeout: 15_000 });
        return { answered: /^HTTP\/1\.1 418 /m.test(run.stdout ?? ""), stderr: run.stderr ?? "" };
      }));
    }
  }, 120_000);

  for (const s of SERVERS) {
    describe(`the ${s.name} server`, () => {
      const asAnswer = (o: Outcome): Answer => (o.kind === "abort" ? { kind: "abort", alert: o.alert } : { kind: o.kind, group: o.group });

      it("reaches a ServerHello, a HelloRetryRequest and an abort among its cases, or as many as its groups allow", () => {
        const kinds = new Set(CASES.map((c) => goTakes(c, s.enabled).kind));
        expect([...kinds].sort()).toEqual(s.name === "default" ? ["hello-retry", "server-hello"] : ["abort", "hello-retry", "server-hello"]);
      });

      it.each(CASES.map((c) => [c.id, c] as const))("first record: %s", async (id, offer) => {
        const go = goTakes(offer, s.enabled);
        const clientHello = writeClientHello({
          random: random(32), sessionId: random(32), cipherSuites: [TLS_AES_128_GCM_SHA256],
          extensions: clientHelloExtensions(offer.supportedGroups.map((g) => NAMED_GROUPS[g]),
            [SIGNATURE_SCHEME.mldsa44, SIGNATURE_SCHEME.mldsa65, SIGNATURE_SCHEME.mldsa87, ECDSA_SECP256R1_SHA256],
            offer.keyShares.map((g) => ({ group: NAMED_GROUPS[g], share: shareFor(g) }))),
        });
        const answer = await firstAnswer(s.port, clientHello);
        if (go.kind === "abort") expect(answer).toEqual({ kind: "abort", alert: "handshake_failure" });
        else expect(answer).toEqual({ kind: go.kind, group: go.group });
        expect(answer, "the model's go-pq-share policy").toEqual(asAnswer(choose(offer, goServer(s))));
        const byOrder = asAnswer(choose(offer, orderServer(s)));
        if (PINNED[s.name].includes(id)) expect(answer, "the model's server-order policy, which parts here").not.toEqual(byOrder);
        else expect(answer, "the model's server-order policy").toEqual(byOrder);
      }, 30_000);

      it("its access log names the group taken for each request OpenSSL 3.5.10's s_client and the Go client made, and none for the aborts", () => {
        const sent = answered.get(s.name)!;
        CASES.forEach((offer, n) => {
          expect(sent[n].answered, `${s.name} ${offer.id}: ${sent[n].stderr}`).toBe(goTakes(offer, s.enabled).kind !== "abort");
        });
        const entries = readLog(s.log);
        const at = (path: string) => entries.filter((e) => e.RequestPath === path);
        CASES.forEach((offer, n) => {
          const go = goTakes(offer, s.enabled);
          const logged = at(`/${RUN}/case-${n}`);
          if (go.kind === "abort") {
            expect(logged, `${s.name} ${offer.id}`).toEqual([]);
            return;
          }
          expect(logged.map((e) => [e.TLSCurve, e.TLSVersion, e.DownstreamStatus]), `${s.name} ${offer.id}`)
            .toEqual([[GO_NAME[go.group!], "1.3", 418]]);
          const curveOf = (o: Outcome) => (o.kind === "abort" ? undefined : GO_NAME[o.group]);
          expect(curveOf(choose(offer, goServer(s))), `${s.name} ${offer.id}: the model's go-pq-share policy`).toBe(logged[0].TLSCurve);
          const byOrder = curveOf(choose(offer, orderServer(s)));
          if (PINNED[s.name].includes(offer.id)) expect(byOrder, `${s.name} ${offer.id}: server-order, which parts here`).not.toBe(logged[0].TLSCurve);
          else expect(byOrder, `${s.name} ${offer.id}: the model's server-order policy`).toBe(logged[0].TLSCurve);
        });
        const goLogged = at(`/${RUN}/go-default`);
        for (const model of [goServer(s), orderServer(s)]) {
          const expected = choose(GO_CLIENT, model);
          expect(expected.kind, model.policy).toBe("server-hello");
          expect(goLogged.map((e) => [e.TLSCurve, e.TLSVersion, e.DownstreamStatus]), `${s.name}: the Go client, ${model.policy}`)
            .toEqual([[GO_NAME[(expected as { group: NamedGroupName }).group], "1.3", 418]]);
        }
      });
    });
  }
});
