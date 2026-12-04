/**
 * `/pki`'s figure (components/replay/ChainSvg.tsx, checklist row 4.4f.19) says the step it shows in its text
 * alternative, so that it changes with the step; makes each part when its step does; outlines what the step reads and
 * points at it; moves only when motion is allowed, its pointer gliding and its outlines fading, and with "reduce
 * motion" asked for shows each step at once; and draws a broken chain red where its checks stop, amber where it was
 * broken, and the checks it did not reach as not run.
 */
import { describe, expect, it } from "vitest";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { shake256 } from "@noble/hashes/sha3.js";
import ChainSvg from "./replay/ChainSvg";
import { checkBroken, checkChain, makeMlDsaChain, tamper } from "../lib/pki/build";
import { pkiFigure, pkiSteps, type PkiRun } from "../lib/replay/pkiSteps";
import { replayLine } from "../lib/replay/replay";

function seeded(label: string) {
  let n = 0;
  return (len: number) => shake256(new TextEncoder().encode(`${label}/${n++}`), { dkLen: len });
}
const AT = new Date(Date.UTC(2026, 11, 4, 12));
const chain = makeMlDsaChain("ML-DSA-65", "ML-DSA-44", AT, seeded("chain figure"));
const run: PkiRun = { chain, reports: checkChain(chain.root.cert, chain.leaf.cert, chain.madeAt), broken: null };
const steps = pkiSteps(run);
const TITLE = "The chain step by step";
const render = (r: PkiRun, cursor: number, o: { narrow?: boolean; reduced?: boolean } = {}) => renderToStaticMarkup(
  createElement(ChainSvg, { id: "pki-flow", title: TITLE, figure: pkiFigure(r, !!o.narrow), steps: pkiSteps(r), cursor,
    reducedMotion: !!o.reduced }));
const unescape = (s: string) => s.replace(/&#x27;/g, "'").replace(/&quot;/g, '"').replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&amp;/g, "&");
const label = (html: string) => unescape(html.match(/aria-label="([^"]*)"/)![1]);
const all = (html: string, re: RegExp) => [...html.matchAll(re)].map((m) => m[1]);
const state = (cursor: number) => ({ count: steps.length, cursor, playing: false });

describe("its text alternative", () => {
  it("is the figure's name and the step shown, in the words of the replay's line", () => {
    for (const cursor of [-1, 0, 3, 9, steps.length - 1]) {
      expect(label(render(run, cursor))).toBe(`${TITLE}. ${replayLine(steps, state(cursor))}`);
    }
    expect(label(render(run, -1))).toBe(`${TITLE}. Before the first step: press Play or Step.`);
  });

  it("changes with every step", () => {
    const labels = steps.map((_, i) => label(render(run, i)));
    expect(new Set(labels).size).toBe(steps.length);
  });
});

describe("what it draws at each step", () => {
  it("makes the root's key first, and every part by the end", () => {
    const first = render(run, 0);
    expect(all(first, /data-part="([^"]+)" data-made="true"/g)).toEqual(["root.key"]);
    const last = render(run, steps.length - 1);
    expect(all(last, /data-part="([^"]+)" data-made="false"/g)).toEqual([]);
    expect(all(last, /data-edge="([^"]+)" data-made="true"/g).sort()).toEqual(["edge.issue", "edge.pub", "edge.self"]);
  });

  it("outlines exactly what the step reads, and points at the first of it", () => {
    const at = steps.findIndex((s) => s.actor === "end entity" && s.check?.name === "authority key identifier is the issuer key's");
    const html = render(run, at);
    expect(all(html, /data-reads="([^"]+)" data-on="true"/g).sort()).toEqual(["leaf.aki", "root.ski"]);
    expect(html).toMatch(/data-moves="pointer" data-at="leaf.aki"/);
    const aki = pkiFigure(run, false).boxes.find((b) => b.id === "leaf.aki")!;
    expect(html).toContain(`transform:translate(${aki.pointer[0]}px, ${aki.pointer[1]}px)`);
  });

  it("fills a tick for each check made, and counts them under each certificate", () => {
    const html = render(run, 9);
    expect(all(html, /data-tick="root:\d+" data-state="([^"]+)"/g).filter((s) => s === "pass")).toHaveLength(6);
    expect(unescape(html)).toContain("6 of 14 checks");
    expect(unescape(html)).toContain("0 of 14 checks");
  });

  it("writes the step shown last, so that where the figure ends changes with the step", () => {
    const html = render(run, 9);
    expect(html.slice(html.lastIndexOf("<g "))).toMatch(/^<g data-slot="shown">/);
    expect(unescape(html)).toContain(steps[9].slot.label);
  });

  it("draws no NaN, undefined, Infinity or [object ...], at any step", () => {
    for (let i = -1; i < steps.length; i++) expect(render(run, i)).not.toMatch(/\bNaN\b|\bundefined\b|\bInfinity\b|\[object /);
  });
});

describe("its motion", () => {
  it("glides its pointer and fades its outlines when motion is allowed", () => {
    const html = render(run, 5);
    expect(html).toMatch(/data-moves="pointer"[^>]*style="[^"]*transition:transform 320ms ease-in-out, opacity 200ms ease-out/);
    expect(all(html, /data-moves="outline"[^>]*style="[^"]*transition:([^;"]+)/g).every((t) => t === "opacity 200ms ease-out")).toBe(true);
  });

  it("with reduce motion asked for, moves nothing: every step shows at once", () => {
    const html = render(run, 5, { reduced: true });
    const moving = all(html, /data-moves="[^"]+"[^>]*style="[^"]*transition:([^;"]+)/g);
    expect(moving.length).toBeGreaterThan(10);
    expect(moving.every((t) => t === "none")).toBe(true);
    // The same parts are shown either way: only the motion differs.
    expect(all(html, /data-reads="([^"]+)" data-on="true"/g)).toEqual(all(render(run, 5), /data-reads="([^"]+)" data-on="true"/g));
  });

  it("moves only by CSS transitions: no element but the pointer and the outlines has one, and nothing animates by itself", () => {
    const html = render(run, 5);
    expect(all(html, /<(\w+)[^>]*style="[^"]*transition:/g).every((tag) => tag === "g" || tag === "rect")).toBe(true);
    expect(html.match(/transition:/g)).toHaveLength(html.match(/data-moves=/g)!.length);
    expect(html).not.toMatch(/<animate|<set |animation:/);
  });
});

describe("a broken chain", () => {
  it("is red where its checks stop, amber where it was broken, and the checks it did not reach are not run", async () => {
    const t = await tamper(chain, "expired", seeded("chain figure/expired"));
    const broken: PkiRun = { chain, reports: checkBroken(chain, t), broken: { id: "expired", t } };
    const bsteps = pkiSteps(broken);
    const html = render(broken, bsteps.length - 1);
    expect(html).toMatch(/<g data-slot="failed">/);
    expect(unescape(html)).toContain("✗ valid at the time asked: the checks stop here");
    expect(all(html, /data-changed="([^"]+)"/g)).toEqual(["clock"]);
    const leaf = all(html, /data-tick="end entity:\d+" data-state="([^"]+)"/g);
    expect(leaf.slice(0, 4)).toEqual(["pass", "pass", "pass", "pass"]);
    expect(leaf[4]).toBe("fail");
    expect(leaf.slice(5).every((s) => s === "not run")).toBe(true);
    expect(all(html, /data-tick="root:\d+" data-state="([^"]+)"/g).every((s) => s === "pass")).toBe(true);
    // Before the breakage is replayed, nothing is marked as changed.
    expect(render(broken, 3)).not.toContain("data-changed=");
  });
});

describe("the narrow layout", () => {
  it("is 340 wide, drawn centred and no wider than 460 px", () => {
    const html = render(run, 5, { narrow: true });
    expect(html).toMatch(/viewBox="0 0 340 \d+"/);
    expect(html).toMatch(/data-layout="narrow"/);
    expect(html).toMatch(/max-width:460px/);
    expect(render(run, 5)).toMatch(/viewBox="0 0 760 \d+"[^>]*data-layout="wide"/);
  });
});
