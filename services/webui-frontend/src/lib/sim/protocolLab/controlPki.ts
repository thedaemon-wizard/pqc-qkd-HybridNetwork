/**
 * The certificates under a QKD network's control layer, for /protocol-lab's section of that name: the reference points
 * ITU-T X.1716 (10/2024) lists, a certificate hierarchy made in the tab for one of the page's published networks, one
 * relay's certificate revoked, and the re-route that follows in the order of ITU-T Y.3805 (12/2021) clause 11.3.2.
 *
 * WHAT THE RECOMMENDATIONS SAY. X.1716 clause 8: the QKDN manager can be a root CA, and issues certificates for the next
 * CAs, which sit in QKDN controllers, key managers (KMs) and QKD modules. Y.3804 (04/2025) clause 8.4: the controller's
 * access control registers and deletes the identifiers of components, issues certificates to the registered ones and
 * authenticates them by those certificates; clause 9.1: the manager's root CA issues to the controller. X.1716 names no
 * algorithm and no certificate profile.
 *
 * WHAT IS THIS PAGE'S CHOICE. One issuing CA, the controller's, with every KM and QKD module an end entity below it;
 * ML-DSA-65 throughout; one KM per node and one QKD module per end of a link; and a revoked certificate read as an alarm
 * from the key management layer, which Y.3805's examples (a channel failure, a key rate under a threshold) do not
 * include. The certificates, the CRL and the checks are /ca's code (lib/pki), and the routes the page's own (routing.ts).
 */
import { issue, KU, mlDsaParty, type Party } from "../../pki/build";
import { CRL_LIFETIME_MS, KEY_COMPROMISE, readCrl, signedCrl, tbsCertList, type CertList, type RevokedEntry } from "../../pki/crl";
import { checkCertificatePath, VALIDITY_DAYS, type HeldCrl } from "../../pki/hierarchy";
import { readCertificate, type CertCheck, type Certificate } from "../../pki/x509";
import { routingGraph } from "./levelRouting";
import { quantityValue, type TopologyPreset } from "./publishedNetworks";
import { selectRoute, type LinkView, type Selection } from "./routing";

/** One pair of X.1716 Table 1, in this project's words. */
export interface ReferencePointRow {
  points: readonly string[];
  joins: readonly [string, string];
  /** Who verifies whose identity there; null where X.1716 leaves it out of scope, or this page only names the point. */
  checks: string | null;
  /** "cryptographic", or "either": explicit (cryptographic) or implicit (clause 9.2.1 and Appendix II). */
  scheme: "cryptographic" | "either" | null;
  note?: string;
  clause: string;
}

const EACH = "each verifies the other";
export const REFERENCE_POINTS: readonly ReferencePointRow[] = [
  { points: ["Mc"], joins: ["QKDN manager", "QKDN controller"], checks: EACH, scheme: "either", clause: "9.2.13" },
  { points: ["Mk"], joins: ["QKDN manager", "KM"], checks: EACH, scheme: "either", clause: "9.2.10" },
  { points: ["Mq"], joins: ["QKDN manager", "QKD module"], checks: "the manager verifies the module", scheme: "either", clause: "9.2.12" },
  { points: ["Ck"], joins: ["QKDN controller", "KM"], checks: EACH, scheme: "either", clause: "9.2.9" },
  { points: ["Cq"], joins: ["QKDN controller", "QKD module"], checks: "the controller verifies the module", scheme: "either", clause: "9.2.11" },
  { points: ["Cx"], joins: ["QKDN controller", "QKDN controller"], checks: EACH, scheme: "cryptographic", clause: "9.2.14" },
  { points: ["Kx-1"], joins: ["KMA", "KMA"], checks: EACH, scheme: "cryptographic", clause: "9.2.7",
    note: "recommended to be highly secure, for example with a pre-shared key (alone or in a hybrid) or an information-theoretically secure scheme" },
  { points: ["Kx-2"], joins: ["KSA", "KSA"], checks: EACH, scheme: "cryptographic", clause: "9.2.8" },
  { points: ["KMi"], joins: ["KMA", "KSA"], checks: EACH, scheme: "either", clause: "9.2.4", note: "inside one KM" },
  { points: ["Kq-1", "Kq-2"], joins: ["KM", "QKD module"], checks: "the KM verifies the module", scheme: "either", clause: "9.2.3" },
  { points: ["Qqc", "Qsync", "Qdist"], joins: ["QKD module", "QKD module"], checks: null, scheme: null, clause: "9.2.2",
    note: "outside the Recommendation's scope" },
  { points: ["Ak"], joins: ["KSA", "application"], checks: null, scheme: null, clause: "9.2.5",
    note: "named only: this page builds no key supply" },
  { points: ["Ax"], joins: ["application", "application"], checks: null, scheme: null, clause: "9.2.6",
    note: "outside the Recommendation's scope" },
];

/** The algorithm of every certificate here: this page's choice. */
export const CONTROL_PKI_ALG = "ML-DSA-65";

/** One end entity: a node's KM, or its QKD module on a link. */
export interface ControlElement {
  node: string;
  kind: "KM" | "QKD module";
  cert: Certificate;
  /** Its path's checks with the controller's CRL after the revocation, root first. */
  checks: CertCheck[][];
}

export interface ControlPkiRun {
  manager: Certificate;
  controller: Certificate;
  elements: ControlElement[];
  /** The controller's CRL before the revocation (empty) and after it. */
  crls: [CertList, CertList];
  at: Date;
  /** The revoked relay's KM: the same path checked with the CRL before. */
  relay: ControlElement;
  before: CertCheck[][];
}

export const accepted = (checks: readonly CertCheck[][]) => checks.every((c) => c.every((x) => x.ok));

const DAY_MS = 86_400_000;
const browserRandom = (n: number) => crypto.getRandomValues(new Uint8Array(n));

/** The checks of an element's certificate below the manager's root and the controller's CA, with the CRL held, if any. */
export function checkElement(pki: Pick<ControlPkiRun, "manager" | "controller">, cert: Certificate, at: Date, crl?: HeldCrl): CertCheck[][] {
  return checkCertificatePath([pki.manager, pki.controller, cert], at,
    { names: ["QKDN manager", "QKDN controller", "element"], crls: crl ? [crl] : [] });
}

/** The network's hierarchy, made now with fresh keys, and the KM of `relay` revoked on the controller's second CRL. */
export async function runControlPki(preset: TopologyPreset, relay: string, now = new Date(), random = browserRandom): Promise<ControlPkiRun> {
  const at = new Date(Math.floor(now.getTime() / 1000) * 1000);
  const notBefore = new Date(at.getTime() - 60_000);
  const manager = mlDsaParty(CONTROL_PKI_ALG, "QKDN manager root CA (simulated)", random);
  const controller = mlDsaParty(CONTROL_PKI_ALG, "QKDN controller CA (simulated)", random);
  const certify = async (subject: Party, issuer: Party, days: number, ca: boolean) => readCertificate(await issue({
    subject, issuer, notBefore, notAfter: new Date(at.getTime() + days * DAY_MS), ca,
    usages: ca ? [KU.keyCertSign, KU.cRLSign] : [KU.digitalSignature], random }));
  const cas = { manager: await certify(manager, manager, VALIDITY_DAYS.root, true),
    controller: await certify(controller, manager, VALIDITY_DAYS.issuing, true) };

  const label = Object.fromEntries(preset.nodes.map((n) => [n.id, n.label]));
  const wanted = preset.nodes.flatMap((n) => [
    { node: n.id, kind: "KM" as const, name: `${n.label} KM (simulated)` },
    ...routingGraph(preset).links.filter((l) => l.a === n.id || l.b === n.id).map((l) => ({ node: n.id, kind: "QKD module" as const,
      name: `${n.label} QKD module to ${label[l.a === n.id ? l.b : l.a]} (simulated)` })),
  ]);
  const issued = [];
  for (const { name, ...w } of wanted) {
    issued.push({ ...w, cert: await certify(mlDsaParty(CONTROL_PKI_ALG, name, random), controller, VALIDITY_DAYS["end entity"], false) });
  }
  const km = issued.find((e) => e.kind === "KM" && e.node === relay);
  if (!km) throw new Error(`${relay} is not a node of ${preset.meta.title}`);

  const crl = async (number: bigint, revoked: RevokedEntry[]) => {
    const tbs = tbsCertList({ algOid: controller.alg.oid, issuerName: controller.name, issuerKeyId: controller.keyId,
      thisUpdate: at, nextUpdate: new Date(at.getTime() + CRL_LIFETIME_MS), number, revoked });
    return readCrl(signedCrl(tbs, controller.alg.oid, await controller.sign(tbs)));
  };
  const first = await crl(1n, []);
  const second = await crl(2n, [{ serial: km.cert.serial, revocationDate: at, reason: KEY_COMPROMISE }]);
  const elements = issued.map((e) => ({ ...e, checks: checkElement(cas, e.cert, at, { list: second, lastSeen: first.number }) }));
  return { ...cas, elements, crls: [first, second], at, relay: elements[issued.indexOf(km)],
    before: checkElement(cas, km.cert, at, { list: first }) };
}

/**
 * The page's route between two nodes, by the rule its relay uses (routing.ts): every live-QKD link up, its rate the one
 * the source reports, no key counted. `without` is a node the controller no longer registers.
 */
export function controlRoute(preset: TopologyPreset, from: string, to: string, without?: string): Selection {
  const view = (id: string): LinkView => {
    const rate = preset.links.find((l) => l.id === id)!.rate;
    return { up: true, usable: true, availableBits: null, rateBps: rate ? quantityValue(rate) : null };
  };
  return selectRoute(routingGraph(preset), from, to, view, { downNodes: new Set(without ? [without] : []) });
}

/** The nodes between a route's ends: those whose KMs relay. */
export const relaysOf = (s: Selection) => s.chosen?.nodes.slice(1, -1) ?? [];

/** Over every pair of the network's nodes and every relay on the pair's route: how many there are, and how many leave another route. */
export function reroutable(preset: TopologyPreset): { relays: number; another: number } {
  const ids = preset.nodes.map((n) => n.id);
  let relays = 0;
  let another = 0;
  ids.forEach((from, i) => ids.slice(i + 1).forEach((to) => {
    for (const r of relaysOf(controlRoute(preset, from, to))) {
      relays += 1;
      if (controlRoute(preset, from, to, r).chosen) another += 1;
    }
  }));
  return { relays, another };
}

export interface RerouteStep { step: string; text: string }

/**
 * What the controller does once the relay's certificate is refused, in the order of Y.3805 clause 11.3.2, numbered as
 * there. The clause has no step for finding no route, so the list then ends at 5-1.
 */
export function rerouteSteps(preset: TopologyPreset, from: string, to: string, relay: string): RerouteStep[] {
  const label = (id: string) => preset.nodes.find((n) => n.id === id)!.label;
  const next = controlRoute(preset, from, to, relay).chosen;
  const steps = [
    { step: "1-2", text: `The controller takes the refused certificate as an alarm from the key management layer and deletes ${label(relay)} from its register (Y.3804 clause 8.4).` },
    { step: "2", text: `It decides whether a re-route is needed: yes, ${label(relay)} is on the route.` },
    { step: "3", text: "A route already held for this failure would go back to the KM at once: this page holds none." },
    { step: "4", text: "It checks whether the route would involve several sub-networks: no, this is one network." },
    { step: "5-1", text: next ? `It computes a route without ${label(relay)}: ${next.nodes.map(label).join(" > ")}.`
      : `It looks for a route without ${label(relay)}, and there is none: this network has no other route between ${label(from)} and ${label(to)}. `
        + "The clause gives no step for this case, so the order ends here, and the two nodes share no new key until a route is back." },
  ];
  return next ? [...steps,
    { step: "6-1", text: "It returns the route to the KM." },
    { step: "7", text: "The KMs relay key on the new route (not run here; the key relay at the top of the page shows it)." },
    { step: "8-1, 9-1", text: "The status is reported to the controller, then to the QKDN manager." },
  ] : steps;
}
