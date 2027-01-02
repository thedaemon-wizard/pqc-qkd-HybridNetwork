import record from "./trustStores.json";

/**
 * Whom the shipped software trusts: the root certificates of Linux systems, language runtimes and the browsers' makers, by kind of key. The record is
 * measured by tools/shipped-pairs/trust.py, which a scheduled job runs again every week (checklist row 4.4m.10).
 */
export interface TrustStores { measured: string; stores: Record<string, { version: string; keys: Record<string, number> }>; p256: Record<string, { name: string; owner: string; until: string; in: string[] }> }
export const TRUST = record as TrustStores;
export const STORES = Object.keys(TRUST.stores);
export const BROWSERS = ["Mozilla's list", "Chrome's list", "Microsoft's list"];
/** The authorities with a key of ECDSA P-256, on most lists first. One that has two certificates of the same name and day is one authority. */
export const WEAK = Object.values(TRUST.p256).reduce<TrustStores["p256"][string][]>((all, x) => {
  const same = all.find((y) => y.name === x.name && y.until === x.until);
  if (same) same.in = STORES.filter((n) => same.in.includes(n) || x.in.includes(n)); else all.push({ ...x });
  return all;
}, []);
/** The day from which Chrome, Edge, Firefox and Apple take P-256 in the keys of public authorities no more, as they announced in December 2026. */
export const STOP = "2027-03-15";

export const KINDS = { "P-256": ["ECDSA P-256"], "P-384 and P-521": ["ECDSA P-384", "ECDSA P-521"], RSA: ["RSA 2048", "RSA 3072", "RSA 4096"], "post-quantum": [] } as const;
export type Kind = keyof typeof KINDS;
/** How many certificates of a list have such a key. What no other kind names is post-quantum, or something that nobody here has thought of. */
export const count = (store: string, kind: Kind): number => {
  const keys = Object.entries(TRUST.stores[store].keys), known = Object.values(KINDS).flat() as string[];
  return keys.filter(([k]) => (kind === "post-quantum" ? !known.includes(k) : (KINDS[kind] as readonly string[]).includes(k))).reduce((n, [, m]) => n + m, 0);
};
export const countWord = (store: string, kind: Kind): { word: string; tone: "good" | "weak" | "none" } => {
  const n = count(store, kind);
  return { word: String(n), tone: kind === "P-256" ? (n ? "weak" : "good") : kind === "post-quantum" && n ? "good" : "none" };
};
