/**
 * The steps of one `/ca` hierarchy and where its figure puts them (docs/lab-diagrams-design.md
 * section 4).
 *
 * The steps come from the hierarchy's own record and its path checks (`checkPath`): the root
 * signs itself; each tier below sends its issuer a PKCS #10 request, and the issuer issues
 * its certificate, or refuses the request and issues nothing; the issuing CA publishes its
 * CRL; then the relying party checks the path from the root down, tier by tier, the end
 * entity's revocation with it. A tier whose checks fail is red with the first failing
 * check's name; the replay does not stop there, because the page checks every tier.
 */
import type { FlowEdge, FlowNode, FlowSlot } from "./flow";
import { type Hierarchy, type Tier, type TierReport } from "../pki/hierarchy";
import type { ReplayStep } from "./replay";

const NAME: Record<Tier, string> = { root: "root CA", intermediate: "intermediate CA", issuing: "issuing CA", "end entity": "end entity" };
const TITLE: Record<Tier, string> = { root: "Root CA", intermediate: "Intermediate CA", issuing: "Issuing CA", "end entity": "End entity" };
const shownName = (n: string) => n.replace(/^id-/, "");

export const CA_FIGURE = { width: 760, height: 486 } as const;
const COLUMN_X = 140;
const BOX_W = 220;
const BOX_H = 46;
const ROW_Y = (k: number) => 50 + 100 * k;
const REQUEST_X = 205;
const CERT_X = 295;
const SLOT_X = 375;

/** The boxes: the four tiers in a column, and the issuing CA's CRL beside it. */
export function caNodes(h: Hierarchy): FlowNode[] {
  const nodes: FlowNode[] = h.tiers.map((t, k) => ({ id: t.tier, x: COLUMN_X, y: ROW_Y(k), w: BOX_W, h: BOX_H,
    title: TITLE[t.tier], sub: shownName(t.party.alg.name) }));
  const l = h.crl?.list;
  nodes.push({ id: "crl", x: 18, y: ROW_Y(2), w: 110, h: BOX_H, title: "CRL",
    sub: l ? `#${l.number} · ${l.revoked.length} revoked` : "none" });
  return nodes;
}

/** Requests go up on the left, certificates come down on the right. */
export function caEdges(h: Hierarchy): FlowEdge[] {
  return h.tiers.slice(1).flatMap((t, i): FlowEdge[] => {
    const k = i + 1;
    const top = ROW_Y(k - 1) + BOX_H;
    const bottom = ROW_Y(k);
    const mid = (top + bottom) / 2 + 4;
    return [
      { id: `request:${t.tier}`, x1: REQUEST_X, y1: bottom, x2: REQUEST_X, y2: top, label: "PKCS #10", labelX: REQUEST_X - 7, labelY: mid, anchor: "end" },
      { id: `certificate:${t.tier}`, x1: CERT_X, y1: top, x2: CERT_X, y2: bottom, label: "certificate", labelX: CERT_X + 7, labelY: mid, anchor: "start" },
    ];
  });
}

/** Where the relying party's result for each tier is written. */
export function caSlots(h: Hierarchy): FlowSlot[] {
  return h.tiers.map((t, k) => ({ id: t.tier, x: SLOT_X, y: ROW_Y(k) + 11, w: 365 }));
}

export const CA_HEADER = { x: SLOT_X, y: 34, text: "The relying party, from the root down (RFC 5280 section 6.1)" } as const;

/** The dashed box: what CI checks of this code, and on what. */
export const CA_CI = {
  x: 18, y: 418, w: 722, title: "Checked in CI, not on this run",
  lines: ["Hierarchies, requests and CRLs this code makes from fixed seeds: OpenSSL 3.5 in job tls-demo (rows 4.4h.4 and 4.4h.7)",
    "and Bouncy Castle 1.87, built from source, in job enterprise-pki (rows 4.4h.6 and 4.4h.7)."],
} as const;

export function caSteps(h: Hierarchy, reports: readonly TierReport[]): ReplayStep[] {
  const steps: ReplayStep[] = [];
  const root = h.tiers[0];
  steps.push({ label: "self-signed", lights: [`node:${root.tier}`],
    text: `The root CA makes its ${shownName(root.party.alg.name)} key and signs its own certificate.` });

  for (let k = 1; k < h.tiers.length; k++) {
    const t = h.tiers[k];
    const issuer = h.tiers[k - 1];
    steps.push({ label: "request", lights: [`node:${t.tier}`, `edge:request:${t.tier}`],
      text: `The ${NAME[t.tier]} makes its ${shownName(t.party.alg.name)} key and sends the ${NAME[issuer.tier]} a PKCS #10 request signed with it.` });
    const refused = (t.requestChecks ?? []).filter((c) => !c.ok);
    if (refused.length || !t.cert) {
      const why = refused.map((c) => c.name).join(" and ") || "the request";
      steps.push({ label: "request refused", lights: [`edge:request:${t.tier}`], check: { name: why, ok: false },
        text: `The ${NAME[issuer.tier]} checks the request and refuses it (${why} fails); it issues no certificate.` });
      continue;
    }
    steps.push({ label: "certificate", lights: [`edge:certificate:${t.tier}`],
      text: `The ${NAME[issuer.tier]} checks the request's signature and issues the ${NAME[t.tier]}'s certificate.` });
  }

  if (h.crl) {
    const l = h.crl.list;
    steps.push({ label: "CRL", lights: ["node:crl"],
      text: `The issuing CA signs its CRL: number ${l.number}, ${l.revoked.length} revoked, next update ${l.nextUpdate?.toISOString() ?? "none"}.` });
  }

  for (const r of reports) {
    if (!r.checks.length) {
      steps.push({ label: "✗ no certificate: its request was refused", actor: r.tier, lights: [],
        check: { name: "issued", ok: false }, text: `The relying party has no certificate of the ${NAME[r.tier]} to check: its request was refused.` });
      continue;
    }
    const failing = r.checks.filter((c) => !c.ok);
    const revocation = r.tier === "end entity" && !!h.crl;
    const label = failing.length
      ? `✗ ${failing[0].name}${failing.length > 1 ? ` (+${failing.length - 1})` : ""}`
      : `✓ ${r.checks.length} checks pass${revocation ? ", not revoked" : ""}`;
    const under = r.tier === "root" ? "under its own key" : `under the ${NAME[h.tiers[h.tiers.findIndex((t) => t.tier === r.tier) - 1].tier]}'s key`;
    steps.push({ label, actor: r.tier, lights: [], check: { name: failing.map((c) => c.name).join(" and ") || "all", ok: !failing.length },
      text: `The relying party checks the ${NAME[r.tier]}'s certificate ${under}${revocation ? ", and its revocation on the CRL" : ""}: `
        + (failing.length ? `${failing.map((c) => c.name).join(" and ")} ${failing.length > 1 ? "fail" : "fails"}.` : `all ${r.checks.length} checks pass.`) });
  }
  return steps;
}
