/**
 * /protocol-lab's two figures share one tab bar: the key-relay topology and the routing-on-levels model. The tab bar
 * is a real tablist (role, aria-selected, aria-controls, arrow keys), and each figure is rendered only in its own
 * tabpanel, so the replay below cannot sit unseen or run while hidden.
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const HERE = dirname(fileURLToPath(import.meta.url));
const PAGE = readFileSync(join(HERE, "ProtocolLab.tsx"), "utf8");

describe("the tab bar", () => {
  it("is a tablist with two tabs, selected state, controls and arrow keys", () => {
    expect(PAGE).toMatch(/role="tablist"/);
    expect(PAGE).toMatch(/aria-label="Which figure to show"/);
    expect(PAGE.match(/role="tab"/g)).toHaveLength(1); // one button built per tab in a map
    expect(PAGE).toMatch(/aria-selected=\{tab === t\}/);
    expect(PAGE).toMatch(/aria-controls=\{`protocol-lab-panel-\$\{t\}`\}/);
    expect(PAGE).toMatch(/ArrowLeft/);
    expect(PAGE).toMatch(/ArrowRight/);
    expect(PAGE).toMatch(/tabIndex=\{tab === t \? 0 : -1\}/);
  });

  it("renders each figure only in its own tabpanel, with the relay tab first", () => {
    expect(PAGE).toMatch(/tabParam === "levels" \? "levels" : "relay"/);
    expect(PAGE).toMatch(/q\.set\("figure", "levels"\)/);
    expect(PAGE).toMatch(/role="tabpanel" id="protocol-lab-panel-relay"/);
    expect(PAGE).toMatch(/role="tabpanel" id="protocol-lab-panel-levels"/);
    expect(PAGE).toMatch(/\{tab === "relay" && \(/);
    expect(PAGE).toMatch(/\{tab === "levels" && \(/);
    expect(PAGE.indexOf('role="tabpanel" id="protocol-lab-panel-relay"')).toBeLessThan(PAGE.indexOf('<LevelRoutingSection'));
  });
});
