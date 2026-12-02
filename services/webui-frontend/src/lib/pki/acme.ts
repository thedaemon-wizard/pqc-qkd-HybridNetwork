/**
 * ACME (RFC 8555) with ML-DSA: a client whose account key is an AKP key (RFC 9964) and whose
 * certificate key is ML-DSA, and a model of a CA's ACME server over `/ca`'s issuing CA. On the
 * page both run in the tab; in CI the client also talks to Pebble.
 *
 * Every POST is a JWS in the flattened JSON serialization, its protected header carrying alg,
 * nonce, url, and jwk for a new account or kid otherwise (section 6.2). Every response carries a
 * fresh Replay-Nonce (section 6.5), and an error is a problem document (section 6.7). The server
 * proves the client controls the identifier with http-01 (section 8.3): it reads the key
 * authorization, the challenge's token and the account key's JWK Thumbprint (section 8.1), from
 * the client's well-known path, here a map the client fills.
 *
 * Account keys are ML-DSA-44, -65 or -87 (AKP keys, RFC 9964) or ES256 (EC P-256, RFC 7518),
 * which RFC 8555 section 6.2 asks every server to implement. A model, not a server: it
 * validates at once, where a server would validate later, and holds everything in memory.
 */
import { issue, keyIdentifier, KU, subjectAltNameExt, type MlDsaParty, type Party } from "./build";
import { checkRequest, makeRequestNow, readRequest, requestedExtensions } from "./csr";
import { equalBytes, pemBlocks, toPem } from "./der";
import { sha256 } from "@noble/hashes/sha2.js";
import {
  ACCOUNT_ALGS, accountJwk, accountThumbprint, b64u, ecPrivateJwk, ES256, fromB64u, privateJwk, readAccountJwk, signJws, signJwsEs256,
  verifyAccountJws, type AccountKey, type AkpJwk, type EcJwk, type FlattenedJws, type JoseAlg, type JoseCheck,
} from "./jose";
import { altNamesOf, checkCertificate, readCertificate, subjectAltNames, type Certificate } from "./x509";
import { OID } from "./oids";

export const PROBLEM = "urn:ietf:params:acme:error:";
export type ProblemType = "badNonce" | "badSignatureAlgorithm" | "malformed" | "unauthorized" | "accountDoesNotExist" | "badPublicKey"
  | "badCSR" | "orderNotReady" | "incorrectResponse" | "unsupportedIdentifier";

export interface AcmeRequest { method: "GET" | "HEAD" | "POST"; url: string; body?: string }
export interface AcmeResponse { status: number; headers: Record<string, string>; body: string }

/** One check the server made of a request: on which resource, its name, whether it held, and what it found. */
export interface AcmeCheck extends JoseCheck { on: string }

export const ACME_CHECK = {
  flattened: "the body is a flattened JWS: one signature, no unprotected header",
  alg: "alg is one this server accepts",
  nonce: "the nonce is one this server gave out and has not taken back",
  url: "url is the URL of the request",
  keyRef: "jwk or kid, as the resource asks",
  key: "jwk is a key of the header's alg, with its key type's checks passing",
  account: "kid is an account of this server, its key's alg the header's",
  signature: "the signature verifies with the key",
  owns: "the resource is the account's",
  identifiers: "the identifiers are DNS names",
  challenge: "the key authorization at the well-known path is the token and the account key's thumbprint",
  ready: "the order is ready",
  csr: "the CSR passes its checks",
  csrNames: "the CSR's subjectAltName names exactly the order's identifiers",
} as const;

const DAY_MS = 86_400_000;
const utf8 = (s: string) => new TextEncoder().encode(s);
const text = (b: Uint8Array) => new TextDecoder("utf-8", { fatal: true }).decode(b);

function parseObject(s: string): Record<string, unknown> | undefined {
  try {
    const v = JSON.parse(s);
    return v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : undefined;
  } catch {
    return undefined;
  }
}

type Identifier = { type: "dns"; value: string };
interface Account { url: string; jwk: AkpJwk | EcJwk; key: AccountKey; thumbprint: string }
interface Challenge { url: string; token: string; authz: string; status: "pending" | "valid" | "invalid"; error?: Record<string, unknown> }
interface Authz { url: string; account: string; identifier: Identifier; status: "pending" | "valid" | "invalid"; challenge: string; expires: string }
interface Order {
  url: string; account: string; identifiers: Identifier[]; authorizations: string[]; finalize: string; expires: string;
  status: "pending" | "ready" | "valid" | "invalid"; certificate?: string;
}
interface Verified { header: Record<string, unknown>; payload: Uint8Array; account?: Account; key: AccountKey }

export interface AcmeServerOptions {
  /** Where the server's resources hang, without a trailing slash. */
  base: string;
  /** The issuing CA that signs what the server issues. */
  ca: { party: Party; der: Uint8Array };
  random: (n: number) => Uint8Array;
  at: Date;
  /**
   * What the server's validation reads at http://<identifier>/.well-known/acme-challenge/<token>, if anything: from a map
   * in the tab, or, in front of a real client, over HTTP from the client's own challenge server.
   */
  fetchHttp01: (identifier: string, token: string) => string | undefined | Promise<string | undefined>;
}

/** A model of a CA's ACME server (RFC 8555) over one issuing CA. Every check it makes is in `checks`. */
export class AcmeServerModel {
  readonly checks: AcmeCheck[] = [];
  private readonly nonces = new Set<string>();
  private readonly accounts = new Map<string, Account>();
  private readonly byThumbprint = new Map<string, string>();
  private readonly orders = new Map<string, Order>();
  private readonly authzs = new Map<string, Authz>();
  private readonly challenges = new Map<string, Challenge>();
  private readonly certificates = new Map<string, { account: string; pem: string }>();

  constructor(private readonly o: AcmeServerOptions) {}

  get directoryUrl(): string {
    return `${this.o.base}/directory`;
  }

  directory(): Record<string, unknown> {
    const u = (p: string) => `${this.o.base}/${p}`;
    return { newNonce: u("new-nonce"), newAccount: u("new-account"), newOrder: u("new-order"), revokeCert: u("revoke-cert"),
      keyChange: u("key-change"), meta: { externalAccountRequired: false } };
  }

  private id(): string {
    return b64u(this.o.random(9));
  }

  private nonce(): string {
    const n = b64u(this.o.random(16));
    this.nonces.add(n);
    return n;
  }

  private ok(status: number, body: unknown, headers: Record<string, string> = {}): AcmeResponse {
    return { status, headers: { "Replay-Nonce": this.nonce(), "Content-Type": "application/json", ...headers }, body: JSON.stringify(body) };
  }

  private problem(type: ProblemType, status: number, detail: string, extra: Record<string, unknown> = {}): AcmeResponse {
    return { status, headers: { "Replay-Nonce": this.nonce(), "Content-Type": "application/problem+json" },
      body: JSON.stringify({ type: PROBLEM + type, detail, status, ...extra }) };
  }

  private note(on: string, name: string, ok: boolean, detail: string): boolean {
    this.checks.push({ on, name, ok, detail });
    return ok;
  }

  async handle(req: AcmeRequest): Promise<AcmeResponse> {
    const path = req.url.startsWith(`${this.o.base}/`) ? req.url.slice(this.o.base.length + 1) : "";
    if (path === "directory" && req.method === "GET") {
      return { status: 200, headers: { "Content-Type": "application/json" }, body: JSON.stringify(this.directory()) };
    }
    if (path === "new-nonce" && (req.method === "HEAD" || req.method === "GET")) {
      return { status: req.method === "HEAD" ? 200 : 204, headers: { "Replay-Nonce": this.nonce(), "Cache-Control": "no-store" }, body: "" };
    }
    const kind = path.split("/")[0];
    if (req.method !== "POST" || !["new-account", "new-order", "authz", "chall", "order", "finalize", "cert"].includes(kind)) {
      return this.problem("malformed", 404, `nothing to ${req.method} at ${req.url}`);
    }
    const v = this.verify(req, kind, kind === "new-account");
    if ("problem" in v) return v.problem;
    switch (kind) {
      case "new-account": return this.newAccount(v);
      case "new-order": return this.newOrder(v);
      case "authz": return this.getAuthz(req.url, v);
      case "chall": return this.respondChallenge(req.url, v);
      case "order": return this.getOrder(req.url, v);
      case "finalize": return this.finalize(req.url, v);
      default: return this.getCertificate(req.url, v);
    }
  }

  /** RFC 8555 sections 6.2 to 6.5, in order: the serialization, alg, the nonce, url, jwk or kid, the key, the signature. */
  private verify(req: AcmeRequest, on: string, wantsJwk: boolean): Verified | { problem: AcmeResponse } {
    const jws = parseObject(req.body ?? "");
    const flat = !!jws && typeof jws.protected === "string" && typeof jws.payload === "string" && typeof jws.signature === "string"
      && !("header" in jws) && !("signatures" in jws);
    let header: Record<string, unknown> | undefined;
    try {
      header = flat ? parseObject(text(fromB64u(jws!.protected as string))) : undefined;
    } catch {
      header = undefined;
    }
    if (!this.note(on, ACME_CHECK.flattened, !!header, header ? "protected, payload, signature" : "not a flattened JWS with a JSON protected header")) {
      return { problem: this.problem("malformed", 400, "the body is not a JWS in the flattened JSON serialization") };
    }
    const h = header!;
    const alg = h.alg;
    if (!this.note(on, ACME_CHECK.alg, (ACCOUNT_ALGS as readonly unknown[]).includes(alg), `alg ${JSON.stringify(alg)}`)) {
      return { problem: this.problem("badSignatureAlgorithm", 400, `alg ${JSON.stringify(alg)} is not accepted`, { algorithms: [...ACCOUNT_ALGS] }) };
    }
    const fresh = typeof h.nonce === "string" && this.nonces.delete(h.nonce);
    if (!this.note(on, ACME_CHECK.nonce, fresh, fresh ? "a nonce it gave out, now taken back" : "unknown or used already")) {
      return { problem: this.problem("badNonce", 400, "the nonce is not one this server gave out, or it was used") };
    }
    if (!this.note(on, ACME_CHECK.url, h.url === req.url, `url ${JSON.stringify(h.url)}`)) {
      return { problem: this.problem("unauthorized", 403, `url is not ${req.url}`) };
    }
    const hasJwk = "jwk" in h;
    const hasKid = "kid" in h;
    if (!this.note(on, ACME_CHECK.keyRef, wantsJwk ? hasJwk && !hasKid : hasKid && !hasJwk,
      `${hasJwk ? "jwk" : ""}${hasJwk && hasKid ? " and " : ""}${hasKid ? "kid" : ""}${!hasJwk && !hasKid ? "neither" : ""}`)) {
      return { problem: this.problem("malformed", 400, wantsJwk ? "a new account is signed with the key in jwk, and has no kid" : "this resource takes kid, and no jwk") };
    }
    let key: Verified["key"];
    let account: Account | undefined;
    if (wantsJwk) {
      const read = readAccountJwk(h.jwk);
      if (!this.note(on, ACME_CHECK.key, !!read.key && read.key.alg === alg,
        read.key ? `an ${read.key.alg} key` : read.checks.filter((c) => !c.ok).map((c) => c.name).join("; "))) {
        return { problem: this.problem("badPublicKey", 400, "jwk is not a key of the header's alg") };
      }
      key = read.key!;
    } else {
      account = this.accounts.get(String(h.kid));
      if (!this.note(on, ACME_CHECK.account, !!account && account.key.alg === alg, account ? `account ${account.url}` : `no account ${JSON.stringify(h.kid)}`)) {
        return { problem: account ? this.problem("malformed", 400, "alg is not the account key's")
          : this.problem("accountDoesNotExist", 400, "kid names no account of this server") };
      }
      key = account!.key;
    }
    const read = verifyAccountJws(jws as unknown as FlattenedJws, key);
    if (!this.note(on, ACME_CHECK.signature, read.checks.every((c) => c.ok), read.checks.find((c) => c.name.startsWith("the signature"))!.detail)) {
      return { problem: this.problem("malformed", 400, "JWS verification error") };
    }
    return { header: h, payload: read.payload!, key, ...(account ? { account } : {}) };
  }

  private owns(on: string, v: Verified, account: string | undefined, url: string): boolean {
    return this.note(on, ACME_CHECK.owns, !!account && account === v.account!.url, account ? url : `no resource at ${url}`);
  }

  private accountObject(a: Account): Record<string, unknown> {
    return { status: "valid", orders: `${a.url}/orders` };
  }

  private newAccount(v: Verified): AcmeResponse {
    const jwk = accountJwk(v.key);
    const thumbprint = accountThumbprint(v.key);
    const existing = this.byThumbprint.get(thumbprint);
    if (existing) return this.ok(200, this.accountObject(this.accounts.get(existing)!), { Location: existing });
    const url = `${this.o.base}/acct/${this.id()}`;
    const a: Account = { url, jwk, key: v.key, thumbprint };
    this.accounts.set(url, a);
    this.byThumbprint.set(thumbprint, url);
    return this.ok(201, this.accountObject(a), { Location: url });
  }

  private newOrder(v: Verified): AcmeResponse {
    const payload = parseObject(text(v.payload));
    const ids = payload?.identifiers;
    const good = Array.isArray(ids) && ids.length > 0 && ids.every((i) => i && typeof i === "object" && (i as Identifier).type === "dns"
      && typeof (i as Identifier).value === "string" && /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/.test((i as Identifier).value));
    if (!this.note("new-order", ACME_CHECK.identifiers, good, JSON.stringify(ids ?? null))) {
      return this.problem("unsupportedIdentifier", 400, "each identifier is {\"type\": \"dns\", \"value\": a DNS name}");
    }
    const identifiers = (ids as Identifier[]).map((i) => ({ type: "dns" as const, value: i.value }));
    const expires = new Date(this.o.at.getTime() + 7 * DAY_MS).toISOString();
    const authorizations = identifiers.map((identifier) => {
      const url = `${this.o.base}/authz/${this.id()}`;
      const challenge = `${this.o.base}/chall/${this.id()}`;
      this.challenges.set(challenge, { url: challenge, token: b64u(this.o.random(32)), authz: url, status: "pending" });
      this.authzs.set(url, { url, account: v.account!.url, identifier, status: "pending", challenge, expires });
      return url;
    });
    const id = this.id();
    const order: Order = { url: `${this.o.base}/order/${id}`, account: v.account!.url, identifiers, authorizations,
      finalize: `${this.o.base}/finalize/${id}`, expires, status: "pending" };
    this.orders.set(order.url, order);
    return this.ok(201, this.orderObject(order), { Location: order.url });
  }

  private challengeObject(c: Challenge): Record<string, unknown> {
    return { type: "http-01", url: c.url, status: c.status, token: c.token, ...(c.error ? { error: c.error } : {}) };
  }

  private getAuthz(url: string, v: Verified): AcmeResponse {
    const a = this.authzs.get(url);
    if (!this.owns("authz", v, a?.account, url)) return this.problem("unauthorized", 403, "not an authorization of this account");
    return this.ok(200, { identifier: a!.identifier, status: a!.status, expires: a!.expires, challenges: [this.challengeObject(this.challenges.get(a!.challenge)!)] });
  }

  private async respondChallenge(url: string, v: Verified): Promise<AcmeResponse> {
    const c = this.challenges.get(url);
    const a = c && this.authzs.get(c.authz);
    if (!this.owns("chall", v, a?.account, url)) return this.problem("unauthorized", 403, "not a challenge of this account");
    if (c!.status === "pending") {
      const expected = `${c!.token}.${v.account!.thumbprint}`;
      const got = await this.o.fetchHttp01(a!.identifier.value, c!.token);
      const valid = this.note("chall", ACME_CHECK.challenge, got === expected,
        got === undefined ? `nothing at http://${a!.identifier.value}/.well-known/acme-challenge/${c!.token}` : `${got.length} characters, ${got === expected ? "the same" : "not the same"}`);
      c!.status = valid ? "valid" : "invalid";
      a!.status = c!.status;
      if (!valid) c!.error = { type: `${PROBLEM}incorrectResponse`, detail: "the key authorization at the well-known path is not the expected one", status: 403 };
      for (const o of this.orders.values()) if (o.authorizations.includes(a!.url) && !valid) o.status = "invalid";
    }
    return this.ok(200, this.challengeObject(c!), { Link: `<${a!.url}>;rel="up"` });
  }

  /** An order's status: ready once each of its authorizations is valid (RFC 8555 section 7.1.6). */
  private orderObject(o: Order): Record<string, unknown> {
    if (o.status === "pending" && o.authorizations.every((u) => this.authzs.get(u)!.status === "valid")) o.status = "ready";
    return { status: o.status, expires: o.expires, identifiers: o.identifiers, authorizations: o.authorizations, finalize: o.finalize,
      ...(o.certificate ? { certificate: o.certificate } : {}) };
  }

  private getOrder(url: string, v: Verified): AcmeResponse {
    const o = this.orders.get(url);
    if (!this.owns("order", v, o?.account, url)) return this.problem("unauthorized", 403, "not an order of this account");
    return this.ok(200, this.orderObject(o!), { Location: url });
  }

  private async finalize(url: string, v: Verified): Promise<AcmeResponse> {
    const o = [...this.orders.values()].find((x) => x.finalize === url);
    if (!this.owns("finalize", v, o?.account, url)) return this.problem("unauthorized", 403, "not an order of this account");
    const status = this.orderObject(o!).status;
    if (!this.note("finalize", ACME_CHECK.ready, status === "ready", `the order is ${status}`)) {
      return this.problem("orderNotReady", 403, `the order is ${status}, not ready`);
    }
    const payload = parseObject(text(v.payload));
    let req;
    try {
      req = readRequest(fromB64u(String(payload?.csr ?? "")));
    } catch (e) {
      this.note("finalize", ACME_CHECK.csr, false, (e as Error).message);
      return this.problem("badCSR", 400, "the CSR does not decode");
    }
    const failed = checkRequest(req).filter((c) => !c.ok);
    if (!this.note("finalize", ACME_CHECK.csr, !failed.length, failed.length ? failed.map((c) => c.name).join("; ") : "its signature and key")) {
      return this.problem("badCSR", 400, `the CSR fails: ${failed.map((c) => c.name).join("; ")}`);
    }
    const san = requestedExtensions(req).find((e) => e.oid === OID.subjectAltName);
    const names = san ? altNamesOf(san.value) : [];
    const want = o!.identifiers.map((i) => i.value);
    const same = names.length === want.length && [...names].sort().join() === [...want].sort().join();
    if (!this.note("finalize", ACME_CHECK.csrNames, same, `the CSR names ${names.join(", ") || "nothing"}; the order ${want.join(", ")}`)) {
      return this.problem("badCSR", 400, "the CSR's names are not the order's identifiers");
    }
    // A request may leave its subject empty and name the entity in its subjectAltName alone, as lego's do; the certificate
    // then carries the subjectAltName critical, as RFC 5280 section 4.2.1 (subject alternative name) requires of the
    // issuing CA.
    const emptySubject = req.subject.children.length === 0;
    const subject = { alg: { oid: req.spkiOid }, publicKey: req.publicKey, name: req.subject.raw, keyId: keyIdentifier(req.publicKey) };
    const caCert = readCertificate(this.o.ca.der);
    const der = await issue({ subject, issuer: this.o.ca.party, notBefore: new Date(this.o.at.getTime() - 60_000),
      notAfter: new Date(Math.min(this.o.at.getTime() + 90 * DAY_MS, caCert.notAfter.getTime())), ca: false, usages: [KU.digitalSignature],
      random: this.o.random, extensions: [subjectAltNameExt(names, emptySubject)] });
    const certUrl = `${this.o.base}/cert/${this.id()}`;
    this.certificates.set(certUrl, { account: o!.account, pem: toPem("CERTIFICATE", der) + toPem("CERTIFICATE", this.o.ca.der) });
    o!.status = "valid";
    o!.certificate = certUrl;
    return this.ok(200, this.orderObject(o!), { Location: o!.url });
  }

  private getCertificate(url: string, v: Verified): AcmeResponse {
    const c = this.certificates.get(url);
    if (!this.owns("cert", v, c?.account, url)) return this.problem("unauthorized", 403, "not a certificate of this account");
    return { status: 200, headers: { "Replay-Nonce": this.nonce(), "Content-Type": "application/pem-certificate-chain" }, body: c!.pem };
  }
}

// --- the client ------------------------------------------------------------------------------------

/** Each way the page breaks the exchange: what the client does wrong, and the problem the server must answer with. */
/** How often the client sends a request again after a badNonce answer, each time with the fresh nonce it carried. */
export const NONCE_RETRIES = 3;

export const ACME_TAMPERS = [
  { id: "nonce", label: "Send a new order with a nonce already used", problem: "badNonce" },
  { id: "url", label: "Name another URL in the new order's header", problem: "unauthorized" },
  { id: "signature", label: "Change one byte of the new order's signature", problem: "malformed" },
  { id: "jwk-and-kid", label: "Put both jwk and kid in the new order's header", problem: "malformed" },
  { id: "key-authorization", label: "Serve the key authorization of another account key", problem: "incorrectResponse" },
  { id: "csr-name", label: "Ask in the CSR for a name the order does not hold", problem: "badCSR" },
] as const;
export type AcmeTamperId = (typeof ACME_TAMPERS)[number]["id"];

/** One message of the exchange as the client saw it: a request and its answer. */
export interface AcmeStep {
  resource: string;
  method: AcmeRequest["method"];
  url: string;
  status: number;
  /** The bytes of the request's body and of the answer's. */
  sent: number;
  received: number;
  /** The problem the server answered with, if any. */
  problem?: { type: string; detail: string };
}

export const ACME_CLIENT_CHECK = {
  chain: "the certificate verifies under the issuing CA's key, with the CA's checks",
  key: "the certificate holds the key the CSR asked for",
  names: "its subjectAltName is the identifier ordered",
} as const;

export interface AcmeRun {
  steps: AcmeStep[];
  /** The server's checks, in order. */
  checks: AcmeCheck[];
  /** The client's checks of what it got. */
  clientChecks: JoseCheck[];
  accountUrl?: string;
  thumbprint?: string;
  keyAuthorization?: string;
  chain?: Uint8Array[];
  /** Where it stopped, if it did: the resource and the problem the server answered with. */
  stop?: { resource: string; problem: string; detail: string };
  tamper?: AcmeTamperId;
  /** How often the client sent a request again with the fresh nonce of a badNonce answer (RFC 8555 section 6.5). */
  nonceRetries: number;
}

export interface AcmeClientOptions {
  transport: (req: AcmeRequest) => Promise<AcmeResponse>;
  directoryUrl: string;
  /** The account key: an ML-DSA seed (RFC 9964), or a P-256 scalar for ES256. */
  account: { alg: JoseAlg; seed: Uint8Array } | { alg: typeof ES256; d: Uint8Array };
  /** ML-DSA's randomness when the client signs; the library's own without it. */
  random?: (n: number) => Uint8Array;
  /** The client's well-known path for http-01: identifier and token to the key authorization. */
  serveHttp01: (identifier: string, token: string, keyAuthorization: string) => void;
  /** Waits between polls (Pebble validates later); the model needs none. */
  pause?: () => Promise<void>;
  /** The server's checks, to put in the run, when the server is the model. */
  serverChecks?: () => AcmeCheck[];
  /** When the client checks the certificate: a time, or a clock read when it checks (a live server issues as it goes). */
  at: Date | (() => Date);
  tamper?: AcmeTamperId;
}

class Stopped extends Error {
  constructor(readonly resource: string, readonly problem: string, readonly detail: string) {
    super(`${resource}: ${problem}`);
  }
}

/**
 * The exchange for a certificate for `identifier` and the ML-DSA key of `certKey`: directory, nonce, account, order,
 * authorization and http-01, finalize with a CSR whose subjectAltName is the identifier, the certificate chain, and the
 * client's checks of it under the issuing CA's key.
 */
export async function runAcme(o: AcmeClientOptions, identifier: string, certKey: MlDsaParty): Promise<AcmeRun> {
  const run: AcmeRun = { steps: [], checks: [], clientChecks: [], nonceRetries: 0, ...(o.tamper ? { tamper: o.tamper } : {}) };
  const account = o.account;
  const keyOf = (a: AcmeClientOptions["account"]): AccountKey => readAccountJwk(a.alg === ES256 ? ecPrivateJwk(a.d) : privateJwk(a.alg, a.seed)).key!;
  const jwk = accountJwk(keyOf(account));
  const thumbprint = accountThumbprint(keyOf(account));
  run.thumbprint = thumbprint;
  const sign = (header: Record<string, unknown>, payload: Uint8Array) => account.alg === ES256
    ? signJwsEs256(header, payload, account.d) : signJws(header, payload, account.alg, account.seed, o.random);
  let nonce = "";
  let usedNonce = "";

  const record = (resource: string, req: AcmeRequest, res: AcmeResponse) => {
    const p = res.status >= 400 ? parseObject(res.body) : undefined;
    run.steps.push({ resource, method: req.method, url: req.url, status: res.status, sent: utf8(req.body ?? "").length,
      received: utf8(res.body).length, ...(p ? { problem: { type: String(p.type ?? ""), detail: String(p.detail ?? "") } } : {}) });
    if (res.headers["Replay-Nonce"]) nonce = res.headers["Replay-Nonce"];
  };
  const send = async (resource: string, req: AcmeRequest) => {
    const res = await o.transport(req);
    record(resource, req, res);
    return res;
  };
  const fail = (resource: string, res: AcmeResponse): never => {
    const p = parseObject(res.body) ?? {};
    throw new Stopped(resource, String(p.type ?? `HTTP ${res.status}`).replace(PROBLEM, ""), String(p.detail ?? ""));
  };

  /**
   * A POST signed with the account key: `payload` JSON, or "" for POST-as-GET (RFC 8555 section 6.3).
   * A badNonce answer is followed by the same request with the fresh nonce it carried (section 6.5),
   * up to NONCE_RETRIES times, since a server may refuse a good nonce (Pebble refuses some at random).
   * A broken new order stays broken when it is sent again; only the used nonce is the first attempt's
   * alone, the fresh one being the point of sending it again.
   */
  const post = async (resource: string, url: string, payload: unknown, ref: "jwk" | string): Promise<AcmeResponse> => {
    for (let attempt = 0; ; attempt++) {
      const broken = o.tamper && resource === "new-order" && (o.tamper !== "nonce" || attempt === 0) ? o.tamper : undefined;
      const header: Record<string, unknown> = { nonce: broken === "nonce" ? usedNonce : nonce, url: broken === "url" ? o.directoryUrl : url,
        ...(ref === "jwk" ? { jwk } : { kid: ref }), ...(broken === "jwk-and-kid" ? { jwk } : {}) };
      usedNonce = nonce;
      const jws = sign(header, payload === "" ? new Uint8Array(0) : utf8(JSON.stringify(payload)));
      if (broken === "signature") {
        const sig = fromB64u(jws.signature);
        sig[10] ^= 0x01;
        jws.signature = b64u(sig);
      }
      const res = await send(resource, { method: "POST", url, body: JSON.stringify(jws) });
      const p = res.status >= 400 ? parseObject(res.body) : undefined;
      if (p?.type === `${PROBLEM}badNonce` && attempt < NONCE_RETRIES) {
        run.nonceRetries++;
        continue;
      }
      return res;
    }
  };
  const json = (res: AcmeResponse) => parseObject(res.body) ?? {};
  const poll = async (resource: string, url: string, ref: string, done: (v: Record<string, unknown>) => boolean) => {
    for (let i = 0; i < 20; i++) {
      const res = await post(resource, url, "", ref);
      if (res.status >= 400) fail(resource, res);
      const v = json(res);
      if (done(v)) return v;
      if (v.status === "invalid") return v;
      await o.pause?.();
    }
    throw new Stopped(resource, "timeout", "the resource did not change in 20 polls");
  };

  try {
    const dir = json(await send("directory", { method: "GET", url: o.directoryUrl }));
    await send("new-nonce", { method: "HEAD", url: String(dir.newNonce) });

    const acct = await post("new-account", String(dir.newAccount), { termsOfServiceAgreed: true }, "jwk");
    if (acct.status >= 400) fail("new-account", acct);
    const kid = acct.headers.Location;
    run.accountUrl = kid;

    const orderRes = await post("new-order", String(dir.newOrder), { identifiers: [{ type: "dns", value: identifier }] }, kid);
    if (orderRes.status >= 400) fail("new-order", orderRes);
    const orderUrl = orderRes.headers.Location;
    const order = json(orderRes);

    for (const authzUrl of order.authorizations as string[]) {
      const authzRes = await post("authz", authzUrl, "", kid);
      if (authzRes.status >= 400) fail("authz", authzRes);
      const authz = json(authzRes);
      // A server may hand out an authorization it validated for this account before (Pebble does so half the time).
      if (authz.status === "valid") continue;
      const ch = (authz.challenges as Record<string, unknown>[]).find((c) => c.type === "http-01")!;
      const token = String(ch.token);
      // The key-authorization breakage serves the thumbprint of another key, made from SHA-256 of this one's secret part.
      const other = o.tamper === "key-authorization" ? accountThumbprint(keyOf(account.alg === ES256
        ? { alg: ES256, d: sha256(account.d) } : { alg: account.alg, seed: sha256(account.seed) })) : thumbprint;
      run.keyAuthorization = `${token}.${thumbprint}`;
      o.serveHttp01(String((authz.identifier as Identifier).value), token, `${token}.${other}`);
      const chRes = await post("chall", String(ch.url), {}, kid);
      if (chRes.status >= 400) fail("chall", chRes);
      const done = await poll("authz", authzUrl, kid, (v) => v.status === "valid");
      if (done.status !== "valid") {
        const err = ((done.challenges as Record<string, unknown>[])?.[0]?.error ?? {}) as Record<string, unknown>;
        throw new Stopped("chall", String(err.type ?? "invalid").replace(PROBLEM, ""), String(err.detail ?? "the authorization is invalid"));
      }
    }
    await poll("order", orderUrl, kid, (v) => v.status === "ready");

    const names = o.tamper === "csr-name" ? [`other.${identifier}`] : [identifier];
    const csr = makeRequestNow(certKey, [subjectAltNameExt(names)]);
    const fin = await post("finalize", String(order.finalize), { csr: b64u(csr) }, kid);
    if (fin.status >= 400) fail("finalize", fin);
    const valid = await poll("order", orderUrl, kid, (v) => v.status === "valid");
    const certRes = await post("cert", String(valid.certificate), "", kid);
    if (certRes.status >= 400) fail("cert", certRes);
    const chain = pemBlocks(certRes.body, "CERTIFICATE");
    run.chain = chain;

    const ee: Certificate = readCertificate(chain[0]);
    const ca: Certificate = readCertificate(chain[1]);
    const failed = checkCertificate(ee, ca.publicKey, typeof o.at === "function" ? o.at() : o.at).filter((c) => !c.ok);
    run.clientChecks.push({ name: ACME_CLIENT_CHECK.chain, ok: !failed.length, detail: failed.length ? failed.map((c) => c.name).join("; ") : `${chain.length} certificates` });
    run.clientChecks.push({ name: ACME_CLIENT_CHECK.key, ok: equalBytes(ee.publicKey, certKey.publicKey), detail: `${ee.publicKey.length}-byte key` });
    const got = subjectAltNames(ee) ?? [];
    run.clientChecks.push({ name: ACME_CLIENT_CHECK.names, ok: got.join() === identifier, detail: got.join(", ") || "none" });
  } catch (e) {
    if (!(e instanceof Stopped)) throw e;
    run.stop = { resource: e.resource, problem: e.problem, detail: e.detail };
  }
  run.checks = o.serverChecks?.() ?? [];
  return run;
}

