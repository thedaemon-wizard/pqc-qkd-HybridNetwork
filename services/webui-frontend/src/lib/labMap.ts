/**
 * Where each step of /e2e is explored in depth, and what kind of page each route
 * is, in one table.
 *
 * /e2e draws the four steps of the hybrid exchange with random stand-in keys. The
 * pages that go deeper into a step are of different kinds, and a reader should know
 * which before following a link: a page that reads the running stack, one that
 * simulates in the browser, a model, a fixed diagram, or a checklist. The kinds here
 * are the pages' own words, held to them by `labGuide.test.ts`: a page whose banner
 * says it is a simulation or a model is labelled so, and only a page that asks the
 * backend for something is labelled the running stack.
 *
 * The navigation reads the same table: the sidebar and the phone's menu draw the
 * routes under the headings of NAV_GROUPS, each link with its kind beside it.
 */
import { colors } from "./commonStyles.ts";

export type PageKind = "running stack" | "simulation" | "model" | "in the browser" | "diagram" | "checklist" | "record";

export interface PageInfo {
  /** The page's label in the sidebar. */
  title: string;
  kind: PageKind;
}

/** Every route of the app, with its sidebar label and its kind. */
export const PAGES: Record<string, PageInfo> = {
  "/": { title: "Overview", kind: "running stack" },
  "/e2e": { title: "Quantum-Secure E2E", kind: "simulation" },
  "/paper-flow": { title: "Paper Data Exchange", kind: "simulation" },
  "/bb84": { title: "BB84 Live", kind: "simulation" },
  "/physics": { title: "Physics Params", kind: "model" },
  "/pqc": { title: "PQC Validator", kind: "in the browser" },
  "/verify": { title: "Verification", kind: "running stack" },
  "/hil": { title: "Hardware-In-Loop", kind: "checklist" },
  "/vpn": { title: "VPN Protocols", kind: "running stack" },
  "/protocol-lab": { title: "Protocol Lab", kind: "simulation" },
  "/qkd-protocols": { title: "QKD Protocols", kind: "model" },
  "/pki": { title: "PKI Lab", kind: "simulation" },
  "/tls": { title: "TLS Lab", kind: "simulation" },
  "/ca": { title: "CA Lab", kind: "simulation" },
  "/pgp": { title: "OpenPGP Lab", kind: "simulation" },
  "/dnssec": { title: "DNSSEC Lab", kind: "model" },
  "/interop": { title: "Interop Matrix", kind: "record" },
  "/cv-qkd": { title: "CV-QKD Lab", kind: "simulation" },
};

/** One tab of a page whose open tab is in the address (components/TabList.tsx). */
export interface PageTab {
  /** The tab's name in the address: /?tab=topology. */
  id: string;
  title: string;
  /** Said on the tab where its page's badge in the navigation says another. */
  kind?: PageKind;
}

export interface StackTab extends PageTab {
  kind: PageKind;
  /** The tab's address while it was a page of its own, until 2026-12-26. App.tsx sends it to the tab. */
  was?: string;
}

/** The tabs of `/`, in the order they are drawn. The first is the one a bare `/` shows. */
export const STACK_TABS: readonly StackTab[] = [
  { id: "status", title: "Status", kind: "running stack" },
  { id: "topology", title: "Topology", kind: "running stack", was: "/topology" },
  { id: "keys", title: "Key flow", kind: "diagram", was: "/keyflow" },
  { id: "rounds", title: "KME rounds", kind: "running stack", was: "/benchmarks" },
  { id: "rotation", title: "Key rotation", kind: "record" },
  { id: "costs", title: "What it costs", kind: "record" },
  { id: "logs", title: "Logs", kind: "running stack", was: "/console" },
];

/** The tabs of /ca, in the order they are drawn. The first is the one a bare /ca shows. */
export const CA_TABS: readonly PageTab[] = [
  { id: "hierarchy", title: "Hierarchy and checks" },
  { id: "cmp", title: "CMP" },
  { id: "acme", title: "ACME" },
  { id: "token", title: "Key in a token" },
  { id: "mtc", title: "Merkle trees" },
  { id: "lists", title: "Lists and CBOM" },
];

/** The tabs of /tls, in the order they are drawn. The first is the one a bare /tls shows. */
export const TLS_TABS: readonly PageTab[] = [
  { id: "handshake", title: "Handshake" },
  { id: "retry", title: "Group choice and retry" },
  { id: "shipped", title: "Linux as shipped" },
  { id: "psk", title: "External PSK" },
  { id: "cbom", title: "CBOM and ML-KEM check" },
];

/** The tab a query names; the first for none, or for a value that names no tab. */
export function tabOf<T extends PageTab>(tabs: readonly T[], query: URLSearchParams): T {
  return tabs.find((t) => t.id === query.get("tab")) ?? tabs[0];
}

/** The query that opens a tab, the address's other parameters kept. The first tab needs none. */
export function queryForTab<T extends PageTab>(tabs: readonly T[], current: URLSearchParams, tab: T): URLSearchParams {
  const next = new URLSearchParams(current);
  if (tab === tabs[0]) next.delete("tab");
  else next.set("tab", tab.id);
  return next;
}

/** The page an address of the app opens, or the tab of `/` when it names one: `/?tab=keys` is Key flow, a diagram. */
export function pageOf(address: string): PageInfo | undefined {
  const [path, query] = address.split("?");
  const tab = tabOf(STACK_TABS, new URLSearchParams(query));
  return path === "/" && tab !== STACK_TABS[0] ? tab : PAGES[path];
}

/** What each kind means, as the guide says it. */
export const KIND_MEANS: Record<PageKind, string> = {
  "running stack": "reads the deployed services",
  simulation: "computed in your browser; nothing is read from the running stack",
  model: "a calculation in your browser, not a measurement",
  "in the browser": "real algorithms run in your browser, cross-checked against the stack when it answers",
  diagram: "a fixed drawing, not live data",
  checklist: "steps to follow, nothing computed",
  record: "the repository's record of what its CI checks, nothing computed here",
};

/** The colour each kind is drawn in: on /e2e's guide, and as the outline of the navigation's badges. */
export const KIND_COLOR: Record<PageKind, string> = {
  "running stack": colors.success,
  simulation: colors.accent,
  model: colors.warn,
  "in the browser": colors.vpn,
  diagram: colors.textSec,
  checklist: colors.textSec,
  record: colors.textSec,
};

/**
 * The word the navigation prints beside a link, one for each kind. Short, because
 * the sidebar is 220 px wide: "live" stands for the running stack and "in browser"
 * for in the browser, and the badge's tooltip gives the kind in full with what it
 * means (KIND_MEANS).
 */
export const KIND_BADGE: Record<PageKind, string> = {
  "running stack": "live",
  simulation: "simulation",
  model: "model",
  "in the browser": "in browser",
  diagram: "diagram",
  checklist: "checklist",
  record: "record",
};

export interface NavGroup {
  /** Names the heading's element, which labels the group for assistive technology. */
  id: string;
  /** The heading, which is text and not a link. */
  title: string;
  routes: readonly string[];
}

/**
 * The navigation: every route once, under a heading that says what its pages are
 * about. The headings are topics and the badges are kinds. Overview's badge says
 * "live", and its one tab that is not, a fixed drawing of the running stack's key
 * path, says "diagram" itself. /qkd-protocols has a discrete-variable view, a
 * continuous-variable view and a comparison of the two, so it has a heading of its
 * own above the pages that belong to one family. The first link is Overview, where
 * the phone's menu puts focus when it opens.
 */
export const NAV_GROUPS: readonly NavGroup[] = [
  { id: "stack", title: "Running stack", routes: ["/", "/vpn"] },
  { id: "e2e", title: "End to end (simulated)", routes: ["/e2e", "/paper-flow"] },
  { id: "qkd", title: "QKD: DV and CV", routes: ["/qkd-protocols"] },
  { id: "dv", title: "DV-QKD", routes: ["/bb84", "/physics"] },
  { id: "cv", title: "CV-QKD", routes: ["/cv-qkd"] },
  { id: "networks", title: "QKD networks", routes: ["/protocol-lab"] },
  { id: "labs", title: "PQC, PKI and TLS labs", routes: ["/pqc", "/pki", "/ca", "/tls", "/pgp", "/dnssec"] },
  { id: "verify", title: "Verification and interop", routes: ["/verify", "/interop", "/hil"] },
];

/** The routes in the order the navigation lists them. */
export const NAV_ORDER: readonly string[] = NAV_GROUPS.flatMap((g) => g.routes);

export interface GuideLink {
  to: string;
  what: string;
}

export interface GuideGroup {
  /** The anchor on /e2e, so a page can link to its own step. */
  id: string;
  title: string;
  links: GuideLink[];
}

/** The four steps of /e2e, and beside them authentication, each with the pages that go deeper. */
export const E2E_GUIDE: readonly GuideGroup[] = [
  { id: "step-1", title: "Step 1 · Quantum Plane", links: [
    { to: "/bb84", what: "a Monte-Carlo run of BB84 pulses, sifting and QBER, with the stack's parameters when it answers" },
    { to: "/qkd-protocols", what: "one idealised round of BB84, BBM92, MDI-QKD or GG02 at a time, and their key-rate curves, "
      + "asymptotic and, for the first three, for a finite number of signals: a discrete-variable view, a continuous-variable view, and both on the same axes" },
    { to: "/physics", what: "the decoy-state BB84 key rate (asymptotic) as the link's parameters change" },
    { to: "/cv-qkd", what: "a run of GG02 block by block, from drawn symbols to a finite-size key rate and a count of key bits, "
      + "and the GG02 key rate (asymptotic) when classical channels share the fibre, with the Raman noise they scatter "
      + "counted as the eavesdropper's" },
  ] },
  { id: "step-2", title: "Step 2 · QKD Key IDs (ETSI 014)", links: [
    { to: "/protocol-lab", what: "keys relayed hop by hop through trusted nodes over six published QKD networks, through ETSI 014 and 004" },
    { to: "/?tab=keys", what: "where each key goes, from QKD and the PQC key into the tunnels' preshared keys" },
    { to: "/hil", what: "what wiring a real ETSI 014 key manager would take" },
  ] },
  { id: "step-3", title: "Step 3 · PQC Handshake", links: [
    { to: "/pqc", what: "ML-KEM, ML-DSA and SLH-DSA in your browser, ML-KEM cross-checked against liboqs" },
    { to: "/vpn", what: "the running lanes: on IPsec, IKEv2 with ML-KEM-768 and a PPK. On WireGuard, Rosenpass (Classic McEliece "
      + "460896 + Kyber512) keys the data tunnel" },
    { to: "/?tab=rotation", what: "one key rotation of each running lane, step by step, with the times it took" },
    { to: "/?tab=costs", what: "what ML-KEM and a QKD key cost the IPsec lane: bytes, round trips, key and speed, measured" },
    { to: "/verify", what: "the crypto-agility matrix, run through liboqs" },
    { to: "/tls", what: "a TLS 1.3 handshake over one of RFC 10024's ML-KEM hybrids with an ML-DSA certificate, both ends in your browser, "
      + "its key schedule reproducing RFC 8448" },
  ] },
  { id: "step-4", title: "Step 4 · Data Exchange", links: [
    { to: "/vpn", what: "the WireGuard tunnels that carry the data, and their latest handshakes" },
    { to: "/paper-flow", what: "the same exchange over several trusted-node hops, and how a failure cascades" },
    { to: "/pgp", what: "one message rather than a tunnel: encrypted to an ML-KEM-768+X25519 key and signed with ML-DSA-65+Ed25519, "
      + "as RFC 9980 defines them for OpenPGP, both ends in your browser" },
  ] },
  { id: "authentication", title: "Authentication, beside the four steps", links: [
    { to: "/pki", what: "certificates signed with ML-DSA and composite ML-DSA, made and broken in your browser; the lanes here "
      + "authenticate with pre-shared keys instead" },
    { to: "/ca", what: "the same algorithms as an organisation's CA: three tiers, PKCS#10 requests and the path checked as RFC "
      + "5280 section 6.1 processes one" },
    { to: "/dnssec", what: "signed DNS data rather than certificates: a zone signed with RSA, ECDSA, Ed25519 or ML-DSA-44 and its "
      + "answers validated from its DS, a model in your browser that sends no query" },
  ] },
];

/** The group of E2E_GUIDE a page belongs to, for its link back to /e2e. */
export function guideGroupOf(route: string): GuideGroup | undefined {
  return E2E_GUIDE.find((g) => g.links.some((l) => l.to === route));
}
