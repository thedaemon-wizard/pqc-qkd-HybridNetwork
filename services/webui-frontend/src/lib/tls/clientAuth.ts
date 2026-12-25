/**
 * Client authentication with an ML-DSA certificate in /tls's handshake: the certificates a private client CA made here
 * issues, the client's answer to a CertificateRequest (RFC 9846 section 4.4.2) and the server's checks of it. handshake.ts
 * runs both in one tab; clientAuthInterop.test.ts sends the same answer to other servers and holds other clients' answers
 * to the same checks (checklist row 4.4g.55).
 *
 * RFC 9846 leaves certificate validation to RFC 5280 (section 4.5.1, receiving a Certificate message). Of the extended key
 * usage it says only how a server asks for one, in an oid_filters extension (section 4.3.5), which this server does not
 * send. The purpose is therefore RFC 5280's rule (`allowsPurpose`), and the alert RFC 9846's default for a chain the
 * receiver does not accept, unsupported_certificate (section 4.5.1, certificate selection).
 */
import {
  checkChain, issueNow, KU, mlDsaParty, type MlDsaParty,
} from "../pki/build";
import { equalBytes } from "../pki/der";
import { ML_DSA, verifyMlDsa } from "../pki/mldsaKeys";
import { ID_KP_CLIENT_AUTH, ID_KP_SERVER_AUTH } from "../pki/oids";
import { extKeyUsageExt } from "../pki/tsp";
import { allowsPurpose, keyUsage, readCertificate, type Certificate } from "../pki/x509";
import { TlsAlert } from "./hybrid";
import { HANDSHAKE, handshakeMessage, transcriptHash, verifyData } from "./keySchedule";
import {
  certificateMessage, certificateVerifyContent, certificateVerifyMessage, readCertificateMessage, readCertificateRequest,
  readCertificateVerify, readFinished, SCHEME_OF,
} from "./messages";

/** What the client can answer with, and the alert the page's server refuses it with, if it does. */
export const CLIENT_CERTIFICATES = [
  { id: "client-auth", label: "for clientAuth", alert: undefined },
  { id: "no-purpose", label: "with no extended key usage", alert: undefined },
  { id: "server-auth", label: "for serverAuth alone", alert: "unsupported_certificate" },
  { id: "other-ca", label: "from a CA the server does not trust", alert: "unknown_ca" },
  { id: "none", label: "none, where the server lets that pass", alert: undefined },
  { id: "none-required", label: "none, where the server requires one", alert: "certificate_required" },
] as const;
export type ClientCertificateId = (typeof CLIENT_CERTIFICATES)[number]["id"];

const DAY_MS = 86_400_000;

export interface ClientCa {
  party: MlDsaParty;
  der: Uint8Array;
  cert: Certificate;
}

/** A client's key, the CA the server trusts for clients, and the certificate for each choice that sends one. */
export interface ClientPki {
  ca: ClientCa;
  client: MlDsaParty;
  madeAt: Date;
  certificates: Partial<Record<ClientCertificateId, Uint8Array>>;
}

function makeCa(commonName: string, at: Date, random: (n: number) => Uint8Array): ClientCa {
  const party = mlDsaParty("ML-DSA-65", commonName, random);
  const der = issueNow({ subject: party, issuer: party, notBefore: new Date(at.getTime() - 60_000),
    notAfter: new Date(at.getTime() + 365 * DAY_MS), ca: true, usages: [KU.keyCertSign, KU.cRLSign], random });
  return { party, der, cert: readCertificate(der) };
}

/** A certificate for `client` from `ca`, its extKeyUsage of `purposes`, or none without them. */
export function issueClientCertificate(ca: MlDsaParty, client: MlDsaParty, at: Date, random: (n: number) => Uint8Array,
  purposes?: readonly string[]): Uint8Array {
  return issueNow({ subject: client, issuer: ca, notBefore: new Date(at.getTime() - 60_000), notAfter: new Date(at.getTime() + 30 * DAY_MS),
    ca: false, usages: [KU.digitalSignature], random, extensions: purposes ? [extKeyUsageExt(purposes, false)] : [] });
}

export function makeClientPki(at: Date, random: (n: number) => Uint8Array): ClientPki {
  const madeAt = new Date(Math.floor(at.getTime() / 1000) * 1000);
  const ca = makeCa("Lab client CA (simulated)", madeAt, random);
  const client = mlDsaParty("ML-DSA-44", "Lab client (simulated)", random);
  const from = (issuer: MlDsaParty, purposes?: string[]) => issueClientCertificate(issuer, client, madeAt, random, purposes);
  return { ca, client, madeAt, certificates: {
    "client-auth": from(ca.party, [ID_KP_CLIENT_AUTH]),
    "no-purpose": from(ca.party),
    "server-auth": from(ca.party, [ID_KP_SERVER_AUTH]),
    "other-ca": from(mlDsaParty("ML-DSA-65", "Another client CA (simulated)", random), [ID_KP_CLIENT_AUTH]),
  } };
}

/**
 * The client's messages after the server's Finished: its Certificate, empty without a certificate, its CertificateVerify
 * if it sent one, and its Finished (RFC 9846 sections 4.5.1, 4.5.2 and 4.5.3). `before` holds the handshake's messages so far.
 */
export function clientAnswer(o: {
  request: Uint8Array;
  before: Uint8Array[];
  client: MlDsaParty;
  certificate?: Uint8Array;
  handshakeTrafficSecret: Uint8Array;
  /** The context string to sign under: the client's, unless a way of breaking the run says the server's. */
  signAs?: "server" | "client";
}): { name: string; bytes: Uint8Array }[] {
  const scheme = SCHEME_OF[o.client.alg.name];
  if (!readCertificateRequest(o.request).includes(scheme)) throw new Error(`the server does not take ${o.client.alg.name}`);
  const out = [{ name: "Certificate", bytes: certificateMessage(o.certificate ? [o.certificate] : []) }];
  const transcript = () => transcriptHash(...o.before, ...out.map((m) => m.bytes));
  if (o.certificate) {
    out.push({ name: "CertificateVerify",
      bytes: certificateVerifyMessage(scheme, o.client.signNow(certificateVerifyContent(transcript(), o.signAs ?? "client"))) });
  }
  out.push({ name: "Finished", bytes: handshakeMessage(HANDSHAKE.finished, verifyData(o.handshakeTrafficSecret, transcript())) });
  return out;
}

/** The names of the server's checks, each read after "the server checks that". */
export const CLIENT_CHECK = {
  empty: "an empty Certificate may pass",
  chain: "the client's certificate chains to the client CA it trusts",
  purpose: "the certificate may be used by a TLS client",
  verify: "the client's CertificateVerify verifies",
  finished: "the client's Finished is right",
} as const;

export interface ClientAuthentication {
  checks: { name: string; ok: boolean; detail: string }[];
  /** The certificate the client authenticated with; without one the handshake goes on without client authentication. */
  certificate?: Certificate;
  /** The alert the server stops with. */
  alert?: TlsAlert;
}

/**
 * The server's checks of `answer`, the client's messages after the server's Finished, in order, up to the first that
 * fails. An empty Certificate, or a certificate it does not accept, lets a server go on without client authentication or
 * stop (RFC 9846 section 4.5.1, receiving a Certificate message); this one stops on a certificate it does not accept, and
 * on an empty Certificate if `required`.
 */
export function checkClientAnswer(o: {
  answer: Uint8Array[];
  before: Uint8Array[];
  ca: Certificate;
  at: Date;
  required: boolean;
  handshakeTrafficSecret: Uint8Array;
}): ClientAuthentication {
  const checks: ClientAuthentication["checks"] = [];
  const check = (name: string, ok: boolean, detail: string) => { checks.push({ name, ok, detail }); return ok; };
  const refuse = (alert: TlsAlert["alert"], why: string): ClientAuthentication => ({ checks, alert: new TlsAlert(alert, why) });
  const finished = o.answer[o.answer.length - 1];
  const [der] = readCertificateMessage(o.answer[0]);
  let cert: Certificate | undefined;

  if (!der) {
    if (!check(CLIENT_CHECK.empty, !o.required, o.required ? "this server requires a client certificate"
      : "the server goes on without client authentication")) {
      return refuse("certificate_required", "the client's Certificate is empty, and the server requires a certificate (RFC 9846 section 4.5.1)");
    }
  } else {
    cert = readCertificate(der);
    const failed = checkChain(o.ca, cert, o.at).flatMap((r) => r.checks.filter((c) => !c.ok));
    if (!check(CLIENT_CHECK.chain, !failed.length, failed.length ? failed.map((c) => c.detail).join("; ")
      : `${cert.signature.length}-byte signature, every /pki check passes`)) {
      return equalBytes(cert.issuer.raw, o.ca.subject.raw)
        ? refuse("unsupported_certificate", "the client's certificate does not chain to the CA the server trusts, for which unsupported_certificate is the default (RFC 9846 section 4.5.1)")
        : refuse("unknown_ca", "the CA that issued the client's certificate is not one the server trusts (RFC 9846 section 6.2, error alerts)");
    }
    const purpose = allowsPurpose(cert, ID_KP_CLIENT_AUTH);
    // RFC 9846 section 4.5.1, on the end-entity Certificate: digitalSignature MUST be set if a Key Usage extension is present.
    const signs = keyUsage(cert)?.includes("digitalSignature") ?? true;
    if (!check(CLIENT_CHECK.purpose, purpose.ok && signs, purpose.detail + (signs ? "" : "; keyUsage without digitalSignature"))) {
      return refuse("unsupported_certificate", (purpose.ok ? "the certificate's keyUsage has no digitalSignature"
        : `${purpose.detail} (RFC 5280 section 4.2.1, extended key usage)`)
        + "; unsupported_certificate is the default for a certificate not accepted (RFC 9846 section 4.5.1)");
    }
    const { scheme, signature } = readCertificateVerify(o.answer[1]);
    const set = ML_DSA[cert.spkiOid];
    if (!check(CLIENT_CHECK.verify, !!set && scheme === SCHEME_OF[set.name]
      && verifyMlDsa(set, cert.publicKey, certificateVerifyContent(transcriptHash(...o.before, o.answer[0]), "client"), signature),
      `${set?.name ?? "?"} over the transcript hash under "TLS 1.3, client CertificateVerify"`)) {
      return refuse("decrypt_error", "the client's CertificateVerify does not verify under the client's context string (RFC 9846 section 4.5.2)");
    }
  }
  if (!check(CLIENT_CHECK.finished, equalBytes(readFinished(finished),
    verifyData(o.handshakeTrafficSecret, transcriptHash(...o.before, ...o.answer.slice(0, -1)))),
    "HMAC(finished_key, transcript hash) with the client's handshake traffic secret, as the server computed it")) {
    return refuse("decrypt_error", "the client's Finished is not the server's own (RFC 9846 section 4.5.3)");
  }
  return { checks, ...(cert ? { certificate: cert } : {}) };
}
