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
 *
 * The client can ask a server for a certificate profile (draft-ietf-acme-profiles-03), one its
 * directory advertises, and, told that the profile issues Merkle Tree certificates and given that
 * Merkle Tree CA's certificate, take the single certificate it gets and verify it as `/ca`'s
 * relying party does (draft-ietf-plants-merkle-tree-certs-09 section 7.2). In CI it asks Boulder,
 * Let's Encrypt's CA software, run with its test configuration. The model has no profiles.
 *
 * The server suggests when to renew each certificate (ACME Renewal Information, RFC 9773, `ari.ts`), and the client can ask
 * for that window, pick a time in it and order again, naming the certificate the order replaces. Given CAA records to
 * read (RFC 8659, RFC 8657, `caa.ts`), the server issues only for the account and by the method they allow.
 */
import { certificateId, pastWindow, pickTime, readWindow, suggestedWindow, type RenewalWindow } from "./ari";
import { issue, keyIdentifier, KU, subjectAltNameExt, type MlDsaParty, type Party } from "./build";
import { checkCaa, relevantCaa, type CaaRecord } from "./caa";
import { checkRequest, makeRequestNow, readRequest, requestedExtensions } from "./csr";
import { CRL_LIFETIME_MS, signedCrl, tbsCertList } from "./crl";
import { equalBytes, pemBlocks, readOid, toPem } from "./der";
import { sha256 } from "@noble/hashes/sha2.js";
import {
  ACCOUNT_ALGS, accountJwk, accountThumbprint, b64u, ecPrivateJwk, ES256, fromB64u, privateJwk, publicJwk, readAccountJwk, signingInput, signJws,
  signJwsEs256, verifyAccountJws, type AccountKey, type AkpJwk, type EcJwk, type FlattenedJws, type JoseAlg, type JoseCheck,
} from "./jose";
import { ID_ALG_MTC_PROOF, readMtcCaCertificate } from "./mtcCert";
import { relyingPartyFromCa, verifyMtcCertificate } from "./mtcVerify";
import { ecdsaKey } from "./traditional";
import { altNamesOf, checkCertificate, readCertificate, subjectAltNames, validity, type Certificate } from "./x509";
import { OID } from "./oids";

export const PROBLEM = "urn:ietf:params:acme:error:";
export type ProblemType = "badNonce" | "badSignatureAlgorithm" | "malformed" | "unauthorized" | "accountDoesNotExist" | "badPublicKey"
  | "badCSR" | "orderNotReady" | "incorrectResponse" | "unsupportedIdentifier" | "alreadyRevoked" | "badRevocationReason" | "caa"
  | "alreadyReplaced" // RFC 9773 section 7.4
  // Not a type RFC 8555 defines: Boulder's answer, with 409 and Location, when another account holds a key change's new key.
  | "conflict";

export interface AcmeRequest { method: "GET" | "HEAD" | "POST"; url: string; body?: string }
export interface AcmeResponse { status: number; headers: Record<string, string>; body: string }

/** One check the server made of a request: on which resource, its name, whether it held, and what it found. */
/** `expected`: a check that has to fail, on a request the client sends to see it refused. */
export interface AcmeCheck extends JoseCheck { on: string; expected?: true }

export const ACME_CHECK = {
  flattened: "the body is a flattened JWS: one signature, no unprotected header",
  alg: "alg is one this server accepts",
  nonce: "the nonce is one this server gave out and has not taken back",
  url: "url is the URL of the request",
  keyRef: "jwk or kid, as the resource asks",
  onlyReturnExisting: "onlyReturnExisting: the key already has an account (section 7.3.1)",
  key: "jwk is a key of the header's alg, with its key type's checks passing",
  account: "kid is an account of this server, its key's alg the header's",
  signature: "the signature verifies with the key",
  owns: "the resource is the account's",
  identifiers: "the identifiers are DNS names",
  challenge: "the key authorization at the well-known path is the token and the account key's thumbprint",
  ready: "the order is ready",
  csr: "the CSR passes its checks",
  csrNames: "the CSR's subjectAltName names exactly the order's identifiers",
  issued: "the certificate is one this server issued",
  reason: "the reason is one this server allows (RFC 5280 section 5.3.1 codes 0, 1, 3, 4 or 5)",
  notRevoked: "the certificate is not revoked already",
  mayRevoke: "the signer may revoke it: the account that ordered it, an account with valid authorizations for all its names, or its own key",
  innerJws: "the payload is a flattened JWS whose protected header has jwk (section 7.3.5, steps 2 and 3)",
  innerSignature: "the inner JWS verifies with the key in its jwk (step 4)",
  keyChangeObject: "the inner payload is a keyChange object: account and oldKey (step 5)",
  innerUrl: "the inner JWS's url is the outer one's (step 6)",
  keyChange: "the keyChange object names this account and its current key as oldKey (steps 7 and 8)",
  newKeyFree: "no account holds the new key yet (step 9)",
  knownId: "the identifier is of a certificate this server issued (RFC 9773 section 4.1)",
  replacesOwn: "replaces names a certificate of the account that orders (RFC 9773 section 5)",
  replacesShares: "the certificate and the order share an identifier (RFC 9773 section 5)",
  replacesOnce: "no other order replaces the certificate, unless invalid (RFC 9773 section 5)",
  caa: "the CAA records let this CA issue, for this account and by this method (RFC 8659, RFC 8657)",
} as const;

/** The reason codes this server's policy allows (RFC 8555 section 7.6 lets a server allow a subset), Let's Encrypt's. */
export const ALLOWED_REASONS = [0, 1, 3, 4, 5] as const;

/** Seconds until a client should ask for a certificate's renewal window again: RFC 9773's own example, and Boulder's. */
export const RENEWAL_RETRY_AFTER_S = 21_600;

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
/**
 * A certificate the server issued: who ordered it, its DER, its names, its identifier (RFC 9773 section 4.1), the order
 * that replaces it, if any, and, once revoked, when and why.
 */
interface Issued {
  account: string; pem: string; der: Uint8Array; names: string[]; serial: bigint; id?: string; replacedBy?: Order;
  revoked?: { at: Date; reason?: number };
}
interface Challenge { url: string; token: string; authz: string; status: "pending" | "valid" | "invalid"; error?: Record<string, unknown> }
interface Authz { url: string; account: string; identifier: Identifier; status: "pending" | "valid" | "invalid"; challenge: string; expires: string }
interface Order {
  url: string; account: string; identifiers: Identifier[]; authorizations: string[]; finalize: string; expires: string;
  status: "pending" | "ready" | "valid" | "invalid"; certificate?: string;
  /** The certificate it replaces, as the client named it (RFC 9773 section 5). */
  replaces?: string;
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
  /**
   * The CA's issuer domain name and the CAA records of a name, read before each issuance; without it, the server reads no
   * CAA records. It answers what a DNS query for the name would, and the server climbs to the name's parents itself.
   */
  caa?: { issuer: string; records: (name: string) => readonly CaaRecord[] };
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
  private readonly certificates = new Map<string, Issued>();
  private crlNumber = 0n;

  constructor(private readonly o: AcmeServerOptions) {}

  get directoryUrl(): string {
    return `${this.o.base}/directory`;
  }

  directory(): Record<string, unknown> {
    const u = (p: string) => `${this.o.base}/${p}`;
    return { newNonce: u("new-nonce"), newAccount: u("new-account"), newOrder: u("new-order"), revokeCert: u("revoke-cert"),
      keyChange: u("key-change"), renewalInfo: u("renewal-info"),
      meta: { externalAccountRequired: false, ...(this.o.caa ? { caaIdentities: [this.o.caa.issuer] } : {}) } };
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

  private problem(type: ProblemType, status: number, detail: string, extra: Record<string, unknown> = {}, headers: Record<string, string> = {}): AcmeResponse {
    return { status, headers: { "Replay-Nonce": this.nonce(), "Content-Type": "application/problem+json", ...headers },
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
    if (kind === "renewal-info" && req.method === "GET") return this.renewalInfo(path.slice(kind.length + 1));
    if (req.method !== "POST" || !["new-account", "new-order", "authz", "chall", "order", "finalize", "cert", "acct", "revoke-cert", "key-change"].includes(kind)) {
      return this.problem("malformed", 404, `nothing to ${req.method} at ${req.url}`);
    }
    const v = this.verify(req, kind, kind === "new-account" ? "jwk" : kind === "revoke-cert" ? "either" : "kid");
    if ("problem" in v) return v.problem;
    switch (kind) {
      case "new-account": return this.newAccount(v);
      case "acct": return this.getAccount(req.url, v);
      case "revoke-cert": return this.revokeCert(v);
      case "key-change": return this.keyChange(req.url, v);
      case "new-order": return this.newOrder(v);
      case "authz": return this.getAuthz(req.url, v);
      case "chall": return this.respondChallenge(req.url, v);
      case "order": return this.getOrder(req.url, v);
      case "finalize": return this.finalize(req.url, v);
      default: return this.getCertificate(req.url, v);
    }
  }

  /** RFC 8555 sections 6.2 to 6.5, in order: the serialization, alg, the nonce, url, jwk or kid, the key, the signature. */
  private verify(req: AcmeRequest, on: string, ref: "jwk" | "kid" | "either"): Verified | { problem: AcmeResponse } {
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
    // revokeCert takes either: kid for an account, or jwk for the certificate's own key (section 7.6).
    const wantsJwk = ref === "jwk" || (ref === "either" && hasJwk);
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

  /**
   * Section 7.3: the key's account if it has one (200 and its URL), else a new one (201); with onlyReturnExisting true, a
   * key without an account is refused with accountDoesNotExist and no account is made (sections 7.3 and 7.3.1).
   */
  private newAccount(v: Verified): AcmeResponse {
    const jwk = accountJwk(v.key);
    const thumbprint = accountThumbprint(v.key);
    const existing = this.byThumbprint.get(thumbprint);
    if (parseObject(text(v.payload))?.onlyReturnExisting === true
      && !this.note("new-account", ACME_CHECK.onlyReturnExisting, !!existing, existing ? `account ${existing}` : "no account holds this key")) {
      return this.problem("accountDoesNotExist", 400, "no account holds this key, and onlyReturnExisting asks for one that does");
    }
    if (existing) return this.ok(200, this.accountObject(this.accounts.get(existing)!), { Location: existing });
    const url = `${this.o.base}/acct/${this.id()}`;
    const a: Account = { url, jwk, key: v.key, thumbprint };
    this.accounts.set(url, a);
    this.byThumbprint.set(thumbprint, url);
    return this.ok(201, this.accountObject(a), { Location: url });
  }

  private byId(id: unknown): Issued | undefined {
    return [...this.certificates.values()].find((c) => c.id !== undefined && c.id === id);
  }

  /**
   * RFC 9773 sections 4.1 and 4.2: when the server suggests renewing the certificate the identifier names, to anyone who
   * asks. A revoked certificate's window is past. RFC 9773 names no error for an identifier the server does not know; the
   * model answers as Boulder does, malformed with 404.
   */
  private renewalInfo(id: string): AcmeResponse {
    const c = this.byId(id);
    if (!this.note("renewal-info", ACME_CHECK.knownId, !!c, c ? `serial ${c.serial.toString(16)}` : JSON.stringify(id))) {
      return this.problem("malformed", 404, "the identifier is of no certificate this server issued");
    }
    const { start, end } = c!.revoked ? pastWindow(this.o.at) : suggestedWindow(readCertificate(c!.der));
    return { status: 200, headers: { "Content-Type": "application/json", "Retry-After": String(RENEWAL_RETRY_AFTER_S) },
      body: JSON.stringify({ suggestedWindow: { start: start.toISOString(), end: end.toISOString() },
        ...(c!.revoked ? { explanationURL: `${this.o.base}/docs/revoked` } : {}) }) };
  }

  /**
   * The checks of `replaces` that RFC 9773 section 5 says a server SHOULD make, or the problem to answer with. It names
   * the error type and status of one, alreadyReplaced with 409; the others' are Boulder's.
   */
  private checkReplaces(replaces: unknown, account: string, names: string[]): AcmeResponse | undefined {
    const c = this.byId(replaces);
    if (!this.note("new-order", ACME_CHECK.knownId, !!c, c ? `serial ${c.serial.toString(16)}` : JSON.stringify(replaces))) {
      return this.problem("malformed", 404, "replaces names no certificate this server issued");
    }
    if (!this.note("new-order", ACME_CHECK.replacesOwn, c!.account === account, `ordered by ${c!.account}`)) {
      return this.problem("unauthorized", 403, "replaces names a certificate another account ordered");
    }
    if (!this.note("new-order", ACME_CHECK.replacesShares, c!.names.some((n) => names.includes(n)),
      `the certificate names ${c!.names.join(", ")}; the order ${names.join(", ")}`)) {
      return this.problem("malformed", 400, "the certificate replaces names shares no identifier with the order");
    }
    const by = c!.replacedBy?.status === "invalid" ? undefined : c!.replacedBy;
    if (!this.note("new-order", ACME_CHECK.replacesOnce, !by, by ? `${by.url} replaces it` : "none does")) {
      return this.problem("alreadyReplaced", 409, `${by!.url} already replaces the certificate`);
    }
    return undefined;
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
    const replaces = payload!.replaces;
    const refused = replaces === undefined ? undefined : this.checkReplaces(replaces, v.account!.url, identifiers.map((i) => i.value));
    if (refused) return refused;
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
      finalize: `${this.o.base}/finalize/${id}`, expires, status: "pending", ...(replaces === undefined ? {} : { replaces: String(replaces) }) };
    this.orders.set(order.url, order);
    if (order.replaces) this.byId(order.replaces)!.replacedBy = order;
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
      ...(o.certificate ? { certificate: o.certificate } : {}), ...(o.replaces ? { replaces: o.replaces } : {}) };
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
    // RFC 8659 section 3: before issuing, the CAA records of each name; http-01 is the method that validated them all here.
    if (this.o.caa) {
      for (const n of want) {
        const caa = checkCaa(relevantCaa(n, this.o.caa.records), { issuer: this.o.caa.issuer, accountUri: o!.account, method: "http-01" });
        if (!this.note("finalize", ACME_CHECK.caa, caa.ok, `${n}: ${caa.detail}`)) return this.problem("caa", 403, `CAA forbids issuing for ${n}: ${caa.detail}`);
      }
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
    const cert = readCertificate(der);
    this.certificates.set(certUrl, { account: o!.account, pem: toPem("CERTIFICATE", der) + toPem("CERTIFICATE", this.o.ca.der), der, names,
      serial: cert.serial, id: certificateId(cert) });
    o!.status = "valid";
    o!.certificate = certUrl;
    return this.ok(200, this.orderObject(o!), { Location: o!.url });
  }

  private getCertificate(url: string, v: Verified): AcmeResponse {
    const c = this.certificates.get(url);
    if (!this.owns("cert", v, c?.account, url)) return this.problem("unauthorized", 403, "not a certificate of this account");
    return { status: 200, headers: { "Replay-Nonce": this.nonce(), "Content-Type": "application/pem-certificate-chain" }, body: c!.pem };
  }

  /** POST-as-GET of an account (section 7.3.2): the account's own object, for its own key only. */
  private getAccount(url: string, v: Verified): AcmeResponse {
    if (!this.owns("acct", v, this.accounts.has(url) ? url : undefined, url)) return this.problem("unauthorized", 403, "not this account");
    return this.ok(200, this.accountObject(v.account!), { Location: url });
  }

  /**
   * Section 7.6: the payload's certificate, base64url DER, and an optional reason; signed by an account (kid) or by the
   * certificate's own key (jwk). The server allows the account that ordered it, an account holding valid authorizations
   * for all its names, and its own key; a reason outside its policy is badRevocationReason, a second revocation
   * alreadyRevoked.
   */
  private revokeCert(v: Verified): AcmeResponse {
    const payload = parseObject(text(v.payload));
    let der: Uint8Array | undefined;
    try {
      der = typeof payload?.certificate === "string" ? fromB64u(payload.certificate) : undefined;
    } catch {
      der = undefined;
    }
    const c = der ? [...this.certificates.values()].find((x) => equalBytes(x.der, der!)) : undefined;
    if (!this.note("revoke-cert", ACME_CHECK.issued, !!c, c ? `serial ${c.serial.toString(16)}` : "no certificate of this server")) {
      return this.problem("malformed", 404, "the certificate is not one this server issued");
    }
    const reason = payload!.reason;
    const allowed = reason === undefined || (Number.isInteger(reason) && (ALLOWED_REASONS as readonly unknown[]).includes(reason));
    if (!this.note("revoke-cert", ACME_CHECK.reason, allowed, reason === undefined ? "no reason given" : `reason ${JSON.stringify(reason)}`)) {
      return this.problem("badRevocationReason", 400, `the reason codes this server allows are ${ALLOWED_REASONS.join(", ")}`);
    }
    if (!this.note("revoke-cert", ACME_CHECK.notRevoked, !c!.revoked, c!.revoked ? `revoked at ${c!.revoked.at.toISOString()}` : "not revoked")) {
      return this.problem("alreadyRevoked", 400, "the certificate is already revoked");
    }
    const byOrder = !!v.account && v.account.url === c!.account;
    const byAuthz = !!v.account && c!.names.every((n) => [...this.authzs.values()].some((a) => a.account === v.account!.url
      && a.status === "valid" && a.identifier.value === n));
    const byKey = !v.account && equalBytes(v.key.publicKey, readCertificate(c!.der).publicKey);
    const may = byOrder || byAuthz || byKey;
    if (!this.note("revoke-cert", ACME_CHECK.mayRevoke, may, byOrder ? "the account that ordered it" : byAuthz ? "an account with valid authorizations for its names"
      : byKey ? "the certificate's own key" : v.account ? `account ${v.account.url}, which neither ordered it nor holds authorizations for its names` : "a key that is not the certificate's")) {
      return this.problem("unauthorized", 403, "this key may not revoke the certificate");
    }
    // RFC 5280 section 5.3.1: an unspecified (0) reason leaves the CRL entry without a reasonCode.
    c!.revoked = { at: this.o.at, ...(reason === undefined || reason === 0 ? {} : { reason: reason as number }) };
    return { status: 200, headers: { "Replay-Nonce": this.nonce(), Link: `<${this.directoryUrl}>;rel="index"` }, body: "" };
  }

  /**
   * Section 7.3.5's nine steps, in order: the outer JWS was checked as any request of the account (step 1); the inner
   * one, its payload, must carry jwk and verify with it, and name this account and its current key, with the outer url;
   * and no other account may hold the new key. Like the steps, and like Pebble and Boulder, this does not refuse an inner
   * JWS that carries a nonce or kid, which the client MUST leave out.
   */
  private keyChange(url: string, v: Verified): AcmeResponse {
    const inner = parseObject(text(v.payload));
    const flat = !!inner && typeof inner.protected === "string" && typeof inner.payload === "string" && typeof inner.signature === "string"
      && !("header" in inner) && !("signatures" in inner);
    let h: Record<string, unknown> | undefined;
    try {
      h = flat ? parseObject(text(fromB64u(inner!.protected as string))) : undefined;
    } catch {
      h = undefined;
    }
    if (!this.note("key-change", ACME_CHECK.innerJws, !!h && "jwk" in h, !h ? "not a flattened JWS" : "jwk" in h ? "jwk present" : "no jwk")) {
      return this.problem("malformed", 400, "the payload is not an inner JWS with jwk");
    }
    const newKey = readAccountJwk(h!.jwk).key;
    const verified = newKey && newKey.alg === h!.alg ? verifyAccountJws(inner as unknown as FlattenedJws, newKey) : undefined;
    if (!this.note("key-change", ACME_CHECK.innerSignature, !!verified && verified.checks.every((c) => c.ok),
      !newKey ? "jwk is not an account key" : newKey.alg !== h!.alg ? `alg ${JSON.stringify(h!.alg)} is not the jwk's` : verified!.checks.find((c) => c.name.startsWith("the signature"))!.detail)) {
      return this.problem("malformed", 400, "the inner JWS does not verify with the key in its jwk");
    }
    const kc = parseObject(text(verified!.payload!));
    const old = readAccountJwk(kc?.oldKey).key;
    if (!this.note("key-change", ACME_CHECK.keyChangeObject, typeof kc?.account === "string" && !!old, kc ? "account and oldKey" : "not a JSON object")) {
      return this.problem("malformed", 400, "the inner payload is not a keyChange object");
    }
    if (!this.note("key-change", ACME_CHECK.innerUrl, h!.url === url, `inner url ${JSON.stringify(h!.url)}`)) {
      return this.problem("malformed", 400, "the inner JWS's url is not the outer one's");
    }
    const same = kc!.account === v.account!.url && accountThumbprint(old!) === v.account!.thumbprint;
    if (!this.note("key-change", ACME_CHECK.keyChange, same, kc!.account !== v.account!.url ? `account ${JSON.stringify(kc!.account)}` : same ? "this account, its key" : "oldKey is not the account's key")) {
      return this.problem("malformed", 400, "the keyChange object does not name this account and its current key");
    }
    const thumbprint = accountThumbprint(newKey!);
    const holder = this.byThumbprint.get(thumbprint);
    if (!this.note("key-change", ACME_CHECK.newKeyFree, !holder, holder ? `account ${holder} holds it` : "free")) {
      // 409 and the holder's URL in Location, as the section says the server SHOULD; the problem type is Boulder's.
      return this.problem("conflict", 409, "another account holds the new key", {}, { Location: holder! });
    }
    const a = v.account!;
    this.byThumbprint.delete(a.thumbprint);
    a.key = newKey!;
    a.jwk = accountJwk(newKey!);
    a.thumbprint = thumbprint;
    this.byThumbprint.set(thumbprint, a.url);
    return this.ok(200, this.accountObject(a), { Location: a.url });
  }

  /** The issuing CA's CRL of what this server revoked, numbered from 1 (RFC 5280 section 5): a v2 list with reasons. */
  async crl(at: Date): Promise<Uint8Array> {
    const p = this.o.ca.party;
    const revoked = [...this.certificates.values()].filter((c) => c.revoked).map((c) => ({ serial: c.serial, revocationDate: c.revoked!.at,
      ...(c.revoked!.reason === undefined ? {} : { reason: c.revoked!.reason }) }));
    this.crlNumber += 1n;
    const tbs = tbsCertList({ algOid: p.alg.oid, issuerName: p.name, issuerKeyId: p.keyId, thisUpdate: at,
      nextUpdate: new Date(at.getTime() + CRL_LIFETIME_MS), number: this.crlNumber, revoked });
    return signedCrl(tbs, p.alg.oid, await p.sign(tbs));
  }
}

// --- the client ------------------------------------------------------------------------------------

/**
 * How often the client sends a request again after a badNonce answer, each time with the fresh nonce it carried.
 * RFC 8555 section 6.5 sets no number. With three, Pebble's 5% of good nonces refused at random still stopped a CI run.
 */
export const NONCE_RETRIES = 5;

/**
 * Each way the page breaks the exchange: what the client does wrong, the request the server refuses (`at`), and the
 * problem it must answer with. The nine from "revoke-twice" on break a step after the certificate, which they bring with
 * them; the last three break its renewal (RFC 9773), after a revocation that puts the suggested window in the past.
 */
export const ACME_TAMPERS = [
  { id: "nonce", label: "Send a new order with a nonce already used", at: "new-order", problem: "badNonce" },
  { id: "url", label: "Name another URL in the new order's header", at: "new-order", problem: "unauthorized" },
  { id: "signature", label: "Change one byte of the new order's signature", at: "new-order", problem: "malformed" },
  { id: "jwk-and-kid", label: "Put both jwk and kid in the new order's header", at: "new-order", problem: "malformed" },
  { id: "key-authorization", label: "Serve the key authorization of another account key", at: "chall", problem: "incorrectResponse" },
  { id: "csr-name", label: "Ask in the CSR for a name the order does not hold", at: "finalize", problem: "badCSR" },
  { id: "revoke-twice", label: "Revoke the certificate a second time", at: "revoke-cert", problem: "alreadyRevoked" },
  { id: "revoke-reason", label: "Revoke it with reason 7, a code RFC 5280 leaves unused", at: "revoke-cert", problem: "badRevocationReason" },
  { id: "revoke-stranger", label: "Revoke it with another account, which never ordered it", at: "revoke-cert", problem: "unauthorized" },
  { id: "rollover-taken", label: "Roll the account over to a key another account already holds", at: "key-change", problem: "conflict" },
  { id: "rollover-url", label: "Name another URL in the key change's inner JWS", at: "key-change", problem: "malformed" },
  { id: "rollover-oldkey", label: "Name another key as oldKey", at: "key-change", problem: "malformed" },
  { id: "renew-identifier", label: "Ask for the renewal window of a serial number never issued", at: "renewal-info", problem: "malformed" },
  { id: "renew-other-name", label: "Replace the certificate with an order for another name", at: "new-order", problem: "malformed" },
  { id: "renew-twice", label: "Replace the certificate a second time", at: "new-order", problem: "alreadyReplaced" },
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
  /** A request the client sent to see it refused: the account, asked with its old key after the key change. */
  refusalExpected?: true;
}

export const ACME_CLIENT_CHECK = {
  chain: "the certificate verifies under the issuing CA's key, with the CA's checks",
  key: "the certificate holds the key the CSR asked for",
  names: "its subjectAltName is the identifier ordered",
  newKey: "after the key change, the account answers a request signed with the new key",
  oldKey: "after the key change, a request signed with the old key is refused",
} as const;

/**
 * The checks the client adds when it asks for a profile (draft-ietf-acme-profiles-03): that the order names it back
 * (section 4), and, under a profile said to issue Merkle Tree certificates, the check that takes the place of
 * ACME_CLIENT_CHECK.chain, section 7.2 of draft-ietf-plants-merkle-tree-certs-09 and the validity period apart from it.
 * Kept apart from ACME_CLIENT_CHECK, which lists what a run without a profile checks.
 */
export const ACME_PROFILE_CHECK = {
  profile: "the order names the profile asked for",
  mtc: "it is one Merkle Tree certificate, which /ca's relying party verifies under the Merkle Tree CA, and it is current",
} as const;

/** The checks the client adds when it renews (RFC 9773), beside those of ACME_CLIENT_CHECK, made again of the new certificate. */
export const ACME_RENEWAL_CHECK = {
  window: "the suggested window ends after it starts (RFC 9773 section 4.2)",
  replaces: "the order names the certificate it replaces (RFC 9773 section 5)",
} as const;

/** One answer of the server's renewalInfo resource, as the client read it (RFC 9773 section 4.2). */
export interface AcmeWindow extends RenewalWindow {
  /** The certificate's identifier (section 4.1), when the client asked, and whether it had revoked the certificate by then. */
  id: string;
  askedAt: Date;
  revoked: boolean;
  /** The Retry-After header's seconds, and the explanation, if the server gave them. */
  retryAfter?: number;
  explanationURL?: string;
}

/** The client's renewal: the time it picked in the last window, and, if it renewed, when it ordered and what it got. */
export interface AcmeRenewal { picked: Date; orderedAt?: Date; chain?: Uint8Array[] }

export interface AcmeRun {
  steps: AcmeStep[];
  /** The server's checks, in order. */
  checks: AcmeCheck[];
  /** The client's checks of what it got; `on`, the resource, where it is not the certificate. */
  clientChecks: (JoseCheck & { on?: string })[];
  accountUrl?: string;
  thumbprint?: string;
  keyAuthorization?: string;
  chain?: Uint8Array[];
  /** Where it stopped, if it did: the resource and the problem the server answered with. */
  stop?: { resource: string; problem: string; detail: string };
  tamper?: AcmeTamperId;
  /** How often the client sent a request again with the fresh nonce of a badNonce answer (RFC 8555 section 6.5). */
  nonceRetries: number;
  /** The new account key's thumbprint, once the account was rolled over to it (section 7.3.5). */
  rolledOver?: string;
  /** Whether the certificate was revoked (section 7.6), and by which key. */
  revoked?: "account" | "certificate";
  /** The reason code the revocation carried, if any (RFC 5280 section 5.3.1). */
  revokedReason?: number;
  /** Each renewal window the server suggested, in order, and the renewal, once the client picked a time (RFC 9773). */
  windows: AcmeWindow[];
  renewal?: AcmeRenewal;
}

export interface AcmeClientOptions {
  transport: (req: AcmeRequest) => Promise<AcmeResponse>;
  directoryUrl: string;
  /** The account key: an ML-DSA seed (RFC 9964), or a P-256 scalar for ES256. */
  account: { alg: JoseAlg; seed: Uint8Array } | { alg: typeof ES256; d: Uint8Array };
  /** ML-DSA's randomness when the client signs; the library's own without it. */
  random?: (n: number) => Uint8Array;
  /**
   * The client's well-known path for http-01: identifier and token to the key authorization. The client awaits what it
   * returns before it asks the server to validate, so a callback that returns a promise can first put the key
   * authorization where the server will look (Boulder's challenge test server, in CI); what else it returns is ignored.
   */
  serveHttp01: (identifier: string, token: string, keyAuthorization: string) => unknown;
  /** Waits between polls (Pebble validates later); the model needs none. */
  pause?: () => Promise<void>;
  /** The server's checks, to put in the run, when the server is the model. */
  serverChecks?: () => AcmeCheck[];
  /** When the client checks the certificate: a time, or a clock read when it checks (a live server issues as it goes). */
  at: Date | (() => Date);
  tamper?: AcmeTamperId;
  /**
   * After the certificate: roll the account over to another key (section 7.3.5), then revoke the certificate with the
   * account's key or with the certificate's own (section 7.6), with a reason if given. A breakage of either step brings
   * the step with it: a rollover to a key made from the account key's secret part, a revocation with the account key.
   *
   * `renew` asks for the certificate's renewal window (RFC 9773), again after a revocation, picks a time in it (section
   * 4.2) and, if that time is past or `wait` brings it, orders again with `replaces`, for the new certificate key given or
   * the same one. `wait` is step 4 of the section's algorithm, the client scheduling itself for the time picked; without
   * it the client only records a time still to come.
   */
  then?: { rollover?: AcmeClientOptions["account"]; revoke?: { with: "account" | "certificate"; reason?: number };
    renew?: { key?: MlDsaParty; wait?: (until: Date) => unknown } };
  /**
   * A certificate profile to ask for (draft-ietf-acme-profiles-03). The client names it in the new order (section 4) only if
   * the directory's meta.profiles has it (section 3; section 4 says the client SHOULD NOT ask for one the server does not
   * advertise), and otherwise stops after the directory, having sent nothing else; it checks that the order names it back.
   * `mtcCa`, a Merkle Tree CA's certificate (draft-ietf-plants-merkle-tree-certs-09), says the profile issues Merkle Tree
   * certificates: only then does the client take a single certificate, which must be one, and it verifies it as `/ca`'s
   * relying party does, by that CA's cosignature (section 7.2). Without a profile the new order has no profile field and
   * the client does as it did.
   */
  profile?: { name: string; mtcCa?: Uint8Array };
}

/** A second account key of the same algorithm, made from SHA-256 of `label` and the key's secret part. */
export function derivedAccountKey(a: AcmeClientOptions["account"], label: string): AcmeClientOptions["account"] {
  const secret = a.alg === ES256 ? a.d : a.seed;
  const d = sha256(new Uint8Array([...utf8(label), ...secret]));
  return a.alg === ES256 ? { alg: ES256, d } : { alg: a.alg, seed: d };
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
  const run: AcmeRun = { steps: [], checks: [], clientChecks: [], nonceRetries: 0, windows: [], ...(o.tamper ? { tamper: o.tamper } : {}) };
  let account = o.account;
  const keyOf = (a: AcmeClientOptions["account"]): AccountKey => readAccountJwk(a.alg === ES256 ? ecPrivateJwk(a.d) : privateJwk(a.alg, a.seed)).key!;
  /** Another account key of the same algorithm, for the breakages: another account's, or another key named as oldKey. */
  const otherOf = (a: AcmeClientOptions["account"]) => derivedAccountKey(a, "other");
  const then = { ...(o.tamper?.startsWith("rollover-") ? { rollover: derivedAccountKey(o.account, "rollover") } : {}),
    ...(o.tamper?.startsWith("revoke-") || o.tamper?.startsWith("renew-") ? { revoke: { with: "account" as const } } : {}),
    ...(o.tamper?.startsWith("renew-") ? { renew: {} } : {}), ...o.then };
  const now = () => (typeof o.at === "function" ? o.at() : o.at);
  let jwk: AkpJwk | EcJwk = accountJwk(keyOf(account));
  let thumbprint = accountThumbprint(keyOf(account));
  run.thumbprint = thumbprint;
  type Signer = { jwk: AkpJwk | EcJwk; sign: (header: Record<string, unknown>, payload: Uint8Array) => FlattenedJws };
  const signerOf = (a: AcmeClientOptions["account"]): Signer => ({ jwk: accountJwk(keyOf(a)), sign: (header, payload) => a.alg === ES256
    ? signJwsEs256(header, payload, a.d) : signJws(header, payload, a.alg, a.seed, o.random) });
  /** The certificate's own key (section 7.6): an ML-DSA key whose JWK is an AKP key (RFC 9964). */
  const certSigner = (k: MlDsaParty): Signer => {
    const alg = k.alg.name as JoseAlg;
    const pub = publicJwk(alg, k.publicKey);
    return { jwk: pub, sign: (header, payload) => {
      const protectedB64 = b64u(utf8(JSON.stringify({ ...header, alg })));
      const payloadB64 = b64u(payload);
      return { protected: protectedB64, payload: payloadB64, signature: b64u(k.signNow(signingInput({ protected: protectedB64, payload: payloadB64 }))) };
    } };
  };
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
  const post = async (resource: string, url: string, payload: unknown, ref: "jwk" | string, as: Signer = signerOf(account)): Promise<AcmeResponse> => {
    for (let attempt = 0; ; attempt++) {
      const broken = o.tamper && resource === "new-order" && (o.tamper !== "nonce" || attempt === 0) ? o.tamper : undefined;
      const header: Record<string, unknown> = { nonce: broken === "nonce" ? usedNonce : nonce, url: broken === "url" ? o.directoryUrl : url,
        ...(ref === "jwk" ? { jwk: as.jwk } : { kid: ref }), ...(broken === "jwk-and-kid" ? { jwk: as.jwk } : {}) };
      usedNonce = nonce;
      const jws = as.sign(header, payload === "" ? new Uint8Array(0) : utf8(JSON.stringify(payload)));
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

  /**
   * An order for `ordered` and `key`, its authorizations, its CSR and its certificate, which the client keeps and checks;
   * `replaces` names the certificate it replaces, if any (RFC 9773 section 5).
   */
  const obtain = async (dir: Record<string, unknown>, kid: string, ordered: string, key: MlDsaParty, keep: (chain: Uint8Array[]) => void, replaces?: string) => {
    const orderRes = await post("new-order", String(dir.newOrder),
      { identifiers: [{ type: "dns", value: ordered }], ...(o.profile ? { profile: o.profile.name } : {}), ...(replaces ? { replaces } : {}) }, kid);
    if (orderRes.status >= 400) fail("new-order", orderRes);
    const orderUrl = orderRes.headers.Location;
    const order = json(orderRes);
    if (o.profile) {
      run.clientChecks.push({ name: ACME_PROFILE_CHECK.profile, ok: order.profile === o.profile.name,
        detail: order.profile === undefined ? "the order names no profile" : `the order names ${String(order.profile)}` });
    }

    if (replaces) {
      run.clientChecks.push({ on: "new-order", name: ACME_RENEWAL_CHECK.replaces, ok: order.replaces === replaces,
        detail: order.replaces === undefined ? "the order names no certificate" : `the order names ${String(order.replaces)}` });
    }

    for (const authzUrl of order.authorizations as string[]) {
      const authzRes = await post("authz", authzUrl, "", kid);
      if (authzRes.status >= 400) fail("authz", authzRes);
      const authz = json(authzRes);
      // A server may hand out an authorization it validated for this account before (Pebble does so half the time).
      if (authz.status === "valid") continue;
      const ch = (authz.challenges as Record<string, unknown>[]).find((c) => c.type === "http-01")!;
      const token = String(ch.token);
      // The key-authorization breakage serves the thumbprint of another key, made from SHA-256 of this one's secret part.
      const other = o.tamper === "key-authorization" ? accountThumbprint(keyOf(otherOf(account))) : thumbprint;
      run.keyAuthorization = `${token}.${thumbprint}`;
      await o.serveHttp01(String((authz.identifier as Identifier).value), token, `${token}.${other}`);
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
    const csr = makeRequestNow(key, [subjectAltNameExt(names)]);
    const fin = await post("finalize", String(order.finalize), { csr: b64u(csr) }, kid);
    if (fin.status >= 400) fail("finalize", fin);
    const valid = await poll("order", orderUrl, kid, (v) => v.status === "valid");
    const certRes = await post("cert", String(valid.certificate), "", kid);
    if (certRes.status >= 400) fail("cert", certRes);
    const chain = pemBlocks(certRes.body, "CERTIFICATE");
    keep(chain);

    const ee: Certificate = readCertificate(chain[0]);
    if (o.profile?.mtcCa) {
      // A profile said to issue Merkle Tree certificates: one certificate, its signature an MTCProof, checked against the
      // Merkle Tree CA by section 7.2 (by its cosignature, no subtree being trusted), and current when the client checks,
      // the validity period being checked apart from section 7.2 as RFC 5280 section 6.1.3 does.
      const at = now();
      const mtc = chain.length === 1 && readOid(ee.outerAlgorithm.children[0]) === ID_ALG_MTC_PROOF;
      let detail: string;
      let ok = false;
      if (!mtc) {
        detail = `${chain.length} certificate(s), not one Merkle Tree certificate`;
      } else {
        try {
          const v = verifyMtcCertificate(chain[0], relyingPartyFromCa(readMtcCaCertificate(o.profile.mtcCa)));
          const last = v.steps[v.steps.length - 1];
          const current = validity(ee, at);
          const n = v.signedBy?.length ?? 0;
          ok = v.ok && current.ok;
          detail = !v.ok ? `refused at ${last.step}: ${last.detail}` : !current.ok ? `verified, but not valid at the time checked: ${current.detail}`
            : v.by === "cosignatures" ? `verified by ${n} cosignature${n === 1 ? "" : "s"}` : "verified by a trusted subtree";
        } catch (e) {
          detail = `the Merkle Tree CA's certificate cannot be read: ${(e as Error).message}`;
        }
      }
      run.clientChecks.push({ name: ACME_PROFILE_CHECK.mtc, ok, detail });
    } else if (o.profile && chain.length < 2) {
      // One certificate under a profile not said to issue Merkle Tree certificates: no issuing CA's certificate to check
      // it under. Without a profile the client reads the second certificate as it always has.
      run.clientChecks.push({ name: ACME_CLIENT_CHECK.chain, ok: false, detail: "one certificate, and no issuing CA's certificate after it" });
    } else {
      const ca: Certificate = readCertificate(chain[1]);
      const failed = checkCertificate(ee, ca.publicKey, now(), ecdsaKey(ca.spkiAlgorithm)).filter((c) => !c.ok);
      run.clientChecks.push({ name: ACME_CLIENT_CHECK.chain, ok: !failed.length, detail: failed.length ? failed.map((c) => c.name).join("; ") : `${chain.length} certificates` });
    }
    run.clientChecks.push({ name: ACME_CLIENT_CHECK.key, ok: equalBytes(ee.publicKey, key.publicKey), detail: `${ee.publicKey.length}-byte key` });
    const got = subjectAltNames(ee) ?? [];
    run.clientChecks.push({ name: ACME_CLIENT_CHECK.names, ok: got.join() === identifier, detail: got.join(", ") || "none" });
  };

  /** The renewal window of `id`, checked (RFC 9773 sections 4.1 and 4.2): a GET anyone may make, unsigned. */
  const askWindow = async (dir: Record<string, unknown>, id: string): Promise<AcmeWindow> => {
    const askedAt = now();
    const res = await send("renewal-info", { method: "GET", url: `${String(dir.renewalInfo)}/${id}` });
    if (res.status >= 400) fail("renewal-info", res);
    const info = json(res);
    const w = readWindow(info);
    run.clientChecks.push({ on: "renewal-info", name: ACME_RENEWAL_CHECK.window, ok: !!w,
      detail: w ? `${w.start.toISOString()} to ${w.end.toISOString()}` : JSON.stringify(info.suggestedWindow ?? null) });
    // The section has the client treat an invalid window as no answer; this one has no other schedule, and stops.
    if (!w) throw new Stopped("renewal-info", "invalid window", "the client treats it as no answer (RFC 9773 section 4.2)");
    const retryAfter = Number(res.headers["Retry-After"]);
    const window = { ...w, id, askedAt, revoked: !!run.revoked, ...(retryAfter > 0 ? { retryAfter } : {}),
      ...(typeof info.explanationURL === "string" ? { explanationURL: info.explanationURL } : {}) };
    run.windows.push(window);
    return window;
  };

  try {
    const dir = json(await send("directory", { method: "GET", url: o.directoryUrl }));
    if (o.profile) {
      const offered = (dir.meta as Record<string, unknown> | undefined)?.profiles;
      if (!offered || typeof offered !== "object" || !Object.prototype.hasOwnProperty.call(offered, o.profile.name)) {
        throw new Stopped("directory", "profile not advertised", `the directory's meta.profiles does not name ${o.profile.name}`);
      }
    }
    await send("new-nonce", { method: "HEAD", url: String(dir.newNonce) });

    const acct = await post("new-account", String(dir.newAccount), { termsOfServiceAgreed: true }, "jwk");
    if (acct.status >= 400) fail("new-account", acct);
    const kid = acct.headers.Location;
    run.accountUrl = kid;

    await obtain(dir, kid, identifier, certKey, (chain) => { run.chain = chain; });
    const chain = run.chain!;

    if (then.rollover) {
      // Section 7.3.5: the inner JWS, signed by the new key, carries jwk and the outer url and no nonce; its payload names
      // the account and its current key. The outer one is the usual request of the account, signed by the old key.
      const next = then.rollover;
      const nextSigner = signerOf(next);
      if (o.tamper === "rollover-taken") {
        const taken = await post("new-account", String(dir.newAccount), { termsOfServiceAgreed: true }, "jwk", nextSigner);
        if (taken.status >= 400) fail("new-account", taken);
      }
      const innerHeader = { jwk: nextSigner.jwk, url: o.tamper === "rollover-url" ? String(dir.newOrder) : String(dir.keyChange) };
      const oldKey = o.tamper === "rollover-oldkey" ? accountJwk(keyOf(otherOf(account))) : jwk;
      const inner = nextSigner.sign(innerHeader, utf8(JSON.stringify({ account: kid, oldKey })));
      const kc = await post("key-change", String(dir.keyChange), inner, kid);
      if (kc.status === 409) {
        throw new Stopped("key-change", "conflict", `${String(parseObject(kc.body)?.detail ?? "409 Conflict")}; Location ${kc.headers.Location ?? "absent"}`);
      }
      if (kc.status >= 400) fail("key-change", kc);
      const old = account;
      account = next;
      jwk = nextSigner.jwk;
      thumbprint = accountThumbprint(keyOf(next));
      run.rolledOver = thumbprint;
      const fresh = await post("acct", kid, "", kid);
      run.clientChecks.push({ name: ACME_CLIENT_CHECK.newKey, ok: fresh.status === 200, detail: `HTTP ${fresh.status}` });
      const stale = await post("acct", kid, "", kid, signerOf(old));
      run.steps[run.steps.length - 1].refusalExpected = true;
      const refused = o.serverChecks?.().slice(-1)[0]; // the server's own record: it is copied into the run at the end
      if (refused && !refused.ok) refused.expected = true;
      run.clientChecks.push({ name: ACME_CLIENT_CHECK.oldKey, ok: stale.status >= 400, detail: stale.status >= 400
        ? `HTTP ${stale.status}, ${String(parseObject(stale.body)?.type ?? "").replace(PROBLEM, "") || "no problem type"}` : `HTTP ${stale.status}` });
    }

    let window: AcmeWindow | undefined;
    if (then.renew) {
      if (typeof dir.renewalInfo !== "string") throw new Stopped("directory", "no renewalInfo", "the server does not advertise RFC 9773");
      const id = certificateId(readCertificate(chain[0]));
      if (!id) throw new Stopped("renewal-info", "no identifier", "the certificate has no authorityKeyIdentifier, half of RFC 9773's identifier");
      window = await askWindow(dir, o.tamper === "renew-identifier" ? `${id.split(".")[0]}.${b64u(Uint8Array.of(1))}` : id);
    }

    if (then.revoke) {
      // Section 7.6: the certificate in base64url DER, and the reason if any, signed by the account or the certificate's key.
      const r: { with: "account" | "certificate"; reason?: number } = then.revoke;
      const reason = o.tamper === "revoke-reason" ? 7 : r.reason;
      const body = { certificate: b64u(chain[0]), ...(reason === undefined ? {} : { reason }) };
      let res: AcmeResponse;
      if (o.tamper === "revoke-stranger") {
        const stranger = signerOf(otherOf(account));
        const acct2 = await post("new-account", String(dir.newAccount), { termsOfServiceAgreed: true }, "jwk", stranger);
        if (acct2.status >= 400) fail("new-account", acct2);
        res = await post("revoke-cert", String(dir.revokeCert), body, acct2.headers.Location, stranger);
      } else if (r.with === "certificate") {
        res = await post("revoke-cert", String(dir.revokeCert), body, "jwk", certSigner(certKey));
      } else {
        res = await post("revoke-cert", String(dir.revokeCert), body, kid);
      }
      if (res.status >= 400) fail("revoke-cert", res);
      run.revoked = r.with;
      if (reason !== undefined) run.revokedReason = reason;
      if (o.tamper === "revoke-twice") {
        const again = await post("revoke-cert", String(dir.revokeCert), body, kid);
        if (again.status >= 400) fail("revoke-cert", again);
      }
    }

    if (window) {
      // RFC 9773 section 4.2: the window (step 1), asked for again after a revocation, a uniform random time in it (step 2),
      // and the order at once if that time is past (step 3) or when it comes (step 4).
      if (run.revoked) window = await askWindow(dir, window.id);
      const renewal: AcmeRenewal = { picked: pickTime(window, o.random ?? ((n) => crypto.getRandomValues(new Uint8Array(n)))) };
      run.renewal = renewal;
      if (renewal.picked > now()) await then.renew!.wait?.(renewal.picked);
      if (renewal.picked <= now()) {
        const { id } = window;
        const renew = (name: string) => obtain(dir, kid, name, then.renew!.key ?? certKey, (c) => { renewal.chain = c; }, id);
        renewal.orderedAt = now();
        await renew(o.tamper === "renew-other-name" ? `other.${identifier}` : identifier);
        if (o.tamper === "renew-twice") await renew(identifier);
      }
    }
  } catch (e) {
    if (!(e instanceof Stopped)) throw e;
    run.stop = { resource: e.resource, problem: e.problem, detail: e.detail };
  }
  run.checks = o.serverChecks?.() ?? [];
  return run;
}

