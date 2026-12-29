/**
 * What the controller writes to each node, over every pair of the published networks that needs a relay: the settings give
 * back the route, and each of the three faults is found by its own check and by no other. With NODE_SETTINGS_EXPORT
 * naming a folder, the same settings are written there as YANG data, for CI to hold to ETSI's module (row 4.4c.43).
 */
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { controlRoute, relaysOf } from "./controlPki";
import { FAULTS, bandwidth, breakSettings, checkSettings, writeSettings, yangDocuments } from "./nodeSettings";
import { PRESETS, presetById } from "./publishedNetworks";

const cases = PRESETS.flatMap((preset) => preset.nodes.flatMap((a, i) => preset.nodes.slice(i + 1).flatMap((b) => {
  const sel = controlRoute(preset, a.id, b.id);
  return relaysOf(sel).length ? [{ preset, route: sel.chosen!, settings: writeSettings(preset, sel.chosen!) }] : [];
})));

describe("the settings of each node on a route", () => {
  it("give a relay both hops and an end one, over interfaces the node has", () => {
    const tokyo = presetById("tokyo-2010"), route = controlRoute(tokyo, "K1", "O2").chosen!;
    expect(writeSettings(tokyo, route)).toEqual([
      { node: "K1", prev: undefined, next: "K2", interfaces: [1, 2], links: [{ id: "K1-K2", to: "K2", interface: 2 }] },
      { node: "K2", prev: "K1", next: "O2", interfaces: [1, 2, 3], links: [{ id: "K1-K2", to: "K1", interface: 1 }, { id: "K2-O2", to: "O2", interface: 3 }] },
      { node: "O2", prev: "K2", next: undefined, interfaces: [1, 2, 3], links: [{ id: "K2-O2", to: "K2", interface: 2 }] },
    ]);
  });

  it("pass this page's three checks for each of the 60 pairs, and each fault fails its own check alone", () => {
    expect(cases).toHaveLength(60);
    for (const { preset, settings } of cases) {
      const failed = (s: typeof settings) => checkSettings(s).filter((c) => c.broken).map((c) => c.id);
      const where = `${preset.meta.id} ${settings.map((s) => s.node)}`;
      expect(failed(settings), where).toEqual([]);
      for (const f of FAULTS) expect(failed(breakSettings(settings, f.id)), `${where} ${f.id}`).toEqual([f.id]);
    }
  });

  it("carry the bandwidth to the two ends only, and never a key", () => {
    for (const { preset, route, settings } of cases) {
      const docs = yangDocuments(preset, route, settings).map((d) => d["etsi-qkd-sdn-node:qkd_node"]);
      const widths = docs.map((d) => (d.qkd_links.qkd_link[0] as { virt_bandwidth?: number }).virt_bandwidth);
      expect(widths).toEqual(widths.map((_, i) => (i === 0 || i === widths.length - 1 ? bandwidth(route) ?? undefined : undefined)));
      expect(new Set(docs.map((d) => d.qkdn_id)).size).toBe(docs.length);
    }
  });
});

const OUT = process.env.NODE_SETTINGS_EXPORT;
it.skipIf(!OUT)("writes them out, as they are and with each fault", () => {
  mkdirSync(OUT!, { recursive: true });
  for (const [i, { preset, route, settings }] of cases.entries()) {
    for (const [name, s] of [["ok", settings] as const, ...FAULTS.map((f) => [f.id, breakSettings(settings, f.id)] as const)]) {
      yangDocuments(preset, route, s).forEach((d, k) => writeFileSync(join(OUT!, `${name}-${i}-${k}.json`), JSON.stringify(d)));
    }
  }
});
