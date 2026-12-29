/**
 * `/`, tab Topology: the figure of ETSI GS QKD 014 with the running stack's names in it. Until 2026-12-30 a force layout placed four circles, and the
 * captions lay on the lines. How far the figure is like the standard's is in lib/figures/figuresAreLikeTheirSources.test.ts.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import SiteFigure, { PART_OF, missingFrom } from "../components/SiteFigure";
import { SITE_FLOW } from "../lib/figures/flowFigures";
import { SITE_STEPS } from "../lib/figures/siteSteps";
import type { Topo } from "../api";

const HERE = new URL(".", import.meta.url).pathname;
/** The answer of `/api/topology`, read from its source, so that a new label or node there is seen here. */
const main = readFileSync(join(HERE, "../../../webui-backend/app/main.py"), "utf8").split('@app.get("/api/topology")')[1].split("return {")[0];
const topo: Topo = {
  nodes: [...main.matchAll(/\{"id": "([^"]+)",\s+"type": "([^"]+)",\s+"label": "([^"]+)"\}/g)].map((m) => ({ id: m[1], type: m[2], label: m[3] })),
  edges: [...main.matchAll(/\{"source": "([^"]+)",\s+"target": "([^"]+)",\s+"label": "([^"]+)"\}/g)].map((m) => ({ source: m[1], target: m[2], label: m[3] })),
};
const svg = (t: Topo) => renderToStaticMarkup(createElement(SiteFigure, { id: "t", topo: t, lights: [], playing: false }));

describe("the topology", () => {
  it("shows every node of the answer in its part, and every label of the edges the figure has words for", () => {
    expect([topo.nodes.length, topo.edges.length]).toEqual([4, 5]);
    for (const n of topo.nodes) expect(svg(topo).split(`data-part="${PART_OF[n.id].split(":")[1]}"`)[1].split("</g>")[0]).toContain(n.label);
    for (const e of topo.edges.filter((x) => x.label !== "ETSI 014")) expect(svg(topo)).toContain(e.label);
  });
  it("shows no name that the answer does not give", () => {
    expect(svg({ nodes: [], edges: [] })).not.toMatch(/Rosenpass|wg0|BB84/);
  });
  it("is not drawn on an answer without one of its four nodes", () => {
    expect(missingFrom(topo)).toEqual([]);
    expect(missingFrom({ ...topo, nodes: topo.nodes.filter((n) => n.id !== "kme-b") })).toEqual(["kme-b"]);
    expect(readFileSync(join(HERE, "Topology.tsx"), "utf8")).toMatch(/if \(gone\.length\) throw/);
  });
  it("replays the standard's three steps, and lights each of its calls once", () => {
    const calls = SITE_FLOW.links.filter((l) => l.kind === "message").map((l) => l.name);
    expect(SITE_STEPS.flatMap((s) => s.lights).sort()).toEqual([...calls].sort());
    expect(SITE_STEPS.map((s) => s.label)).toEqual(["Get key", "Key ID notification", "Get key with key IDs"]);
  });
});
