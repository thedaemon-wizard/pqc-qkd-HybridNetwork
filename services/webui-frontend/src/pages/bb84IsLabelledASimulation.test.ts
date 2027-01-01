/**
 * /bb84 is in the frame of /cv-qkd's run, its continuous-variable counterpart: the same
 * header and banner, whose first words are the page's kind in lib/labMap.ts, Run, Pause,
 * Step and Reset in the same order, a figure of the run that is drawn before any round
 * with nothing lit, and every control and export the page had before.
 *
 * What the banner may say comes from what the page computes (lib/sim/bb84Channel.ts and
 * the engines): a round's pulses are drawn from a pseudo-random generator and sifted, and
 * its QBER is taken over every sifted bit; error correction and privacy amplification are
 * run on one block made at that QBER (lib/sim/bb84Distil.ts), not on the round's own bits,
 * and the key pool is a count that a fixed yield fills and a fixed draw empties.
 * So the page is a simulation, as the navigation and /e2e's guide call it, its key store
 * is a count, and nothing on it is a key rate.
 */
import { describe, expect, it, vi } from "vitest";

import { readFileSync } from "node:fs";
import { join } from "node:path";

import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router";

// Plotly reads the window as it loads, and a server render has no use for a chart.
vi.mock("react-plotly.js", () => ({ default: () => null }));

import BB84 from "./BB84";
import { BB84_RUN_SVG_ID } from "../components/Bb84RunSvg";
import { KIND_BADGE, KIND_MEANS, NAV_GROUPS, PAGES, guideGroupOf } from "../lib/labMap";
import { FIGURE_MIN_PX } from "../lib/layout";

const HERE = new URL(".", import.meta.url).pathname;
const read = (rel: string) => readFileSync(join(HERE, rel), "utf8");
const PAGE = read("BB84.tsx");
const CV = read("CvQkdLab.tsx");
/** The run's files: its panel and figure, what it keeps and what it says, and the engine that runs it. */
const RUN = {
  panel: read("../components/Bb84RunPanel.tsx"), svg: read("../components/Bb84RunSvg.tsx"),
  memory: read("../lib/sim/bb84Run.ts"), view: read("../lib/sim/bb84RunView.ts"),
  distil: read("../lib/sim/bb84Distil.ts"), distilWorker: read("../lib/sim/bb84Distil.worker.ts"),
  block: read("../components/useBb84Block.ts"), table: read("../components/Bb84BlockTable.tsx"),
};
const ENGINE = read("../lib/sim/bb84Sim.ts");
const WORKER = read("../lib/sim/bb84.worker.ts");

const html = renderToStaticMarkup(createElement(MemoryRouter, null, createElement(BB84)));
// The text a reader sees: tags dropped, the server render's character references undone.
const shown = html.replace(/<[^>]+>/g, " ").replace(/&#x27;/g, "'").replace(/&quot;/g, '"').replace(/&amp;/g, "&")
  .replace(/\s+/g, " ");

/** A page's banner: its opening tag, and its text as the source writes it. */
function bannerOf(src: string) {
  const start = src.indexOf('<div role="note"');
  const open = src.slice(start, src.indexOf(">", start) + 1).replace(/\s+/g, " ");
  const text = src.slice(start, src.indexOf("</div>", start)).replace(/\s+/g, " ");
  return { start, open, text };
}
/** The Run, Pause, Step and Reset buttons of a page, in the order its source draws them, each with its attributes. */
const runButtons = (src: string) => [...src.matchAll(/<Button([^>]*)>(▶ Run|⏸ Pause|⏭ Step|⏹ Reset)<\/Button>/g)]
  .map((m) => ({ label: m[2], variant: /variant="(\w+)"/.exec(m[1])?.[1] ?? "primary" }));

describe("the banner", () => {
  const banner = bannerOf(PAGE);

  it("begins with the page's kind in lib/labMap.ts, which the navigation's badge and /e2e's guide read", () => {
    expect(PAGES["/bb84"].kind).toBe("simulation");
    expect(KIND_BADGE[PAGES["/bb84"].kind]).toBe("simulation");
    // The kind, capitalised, is the banner's first word; a page of another kind would begin with another.
    const kind = PAGES["/bb84"].kind;
    const first = /<b>([A-Z][a-z]+)[.,]/.exec(banner.text)![1];
    expect(first.toLowerCase()).toBe(kind);
    expect(banner.text).toMatch(/<b>Simulation, not measurement\.<\/b>/);
    expect(banner.text).not.toMatch(/<b>Model/);
    // What the kind is said to mean holds of the page: its rounds are computed in the browser.
    expect(KIND_MEANS[kind]).toMatch(/^computed in your browser/);
    expect(banner.text).toMatch(/Everything here is a simulation in your browser of the channel model described below\./);
    expect(banner.text).toMatch(/Five sections are the exception, from “The same sphere, measured in laid fibre” to “On undersea lines the same setting lasts from an hour to a day”: they show three published sets of measurements and calculate with them; the swinging span among them is a model\./);
    // And they follow each other on the page, with nothing between.
    expect(read("BB84.tsx")).toMatch(/<PolarisationDrift [^>]*>\s*<PolarisationTracking [^>]*>\s*<PolarisationSway [^>]*>\s*<PolarisationLook [^>]*>\s*<PolarisationSea [^>]*>/);
    for (const section of ["<PolarisationDrift ", "<PolarisationTracking ", "<PolarisationSway ", "<PolarisationLook ", "<PolarisationSea "]) expect(read("BB84.tsx")).toContain(section);
  });

  it("is /cv-qkd's frame: the same box, the same opening words, rendered unconditionally above the run", () => {
    const cv = bannerOf(CV);
    expect(banner.open).toBe(cv.open);
    const opening = /<b>Simulation, not measurement\.<\/b> Everything here is a simulation in your browser of /;
    expect(banner.text).toMatch(opening);
    expect(cv.text).toMatch(opening);
    // The page component's own return, of which there is one: nothing conditional stands between it and the banner.
    const component = PAGE.slice(PAGE.indexOf("export default function BB84()"), PAGE.indexOf("\nfunction ChartCard("));
    expect(component.match(/\n  return \(\n/g)).toHaveLength(1);
    const before = component.slice(component.indexOf("\n  return (\n"), component.indexOf('<div role="note"'));
    expect(before).toContain("<PageHeader");
    expect(before).not.toMatch(/&&|\?/);
    expect(banner.start).toBeLessThan(PAGE.indexOf("<ExportToolbar"));
    expect(PAGE.indexOf("<ExportToolbar")).toBeLessThan(PAGE.indexOf("<Bb84RunPanel"));
    expect(html.indexOf('role="note"')).toBeLessThan(html.indexOf(`id="${BB84_RUN_SVG_ID}"`));
  });

  it("says what is run and what is only counted", () => {
    expect(banner.text).toMatch(/The run draws each round&apos;s pulses from a pseudo-random generator, sifts the clicks and computes the QBER of every sifted bit/);
    expect(banner.text).toMatch(/no light is sent, no sample is set aside for parameter estimation, error correction and privacy amplification are run on one block made at the round&apos;s QBER and not on the round&apos;s own bits, and the key store is a count of bits that an illustrative yield fills and a fixed draw empties/);
    expect(banner.text).toMatch(/None of it is a key rate, a security proof, a prediction for any product or network, or a statement of conformance to any standard\./);
    // The one thing on the page that is measured is said to be the browser's speed, not the link's.
    expect(banner.text).toMatch(/Nothing physical is measured: the pulses per second, and the rates of the accelerators tried, are the speed of this simulation in your browser\./);
    expect(PAGE).toContain("Accelerator selection (measured in your browser");
  });

  it("says where its parameters come from, and that no key leaves the page", () => {
    expect(banner.text).toMatch(/parameters are the running stack&apos;s configured ones when its backend answers and the bundled copies of them when it does not; nothing else is read from the stack, and no key from this page reaches it\./);
    // The one request the page makes, as before.
    expect(PAGE.match(/fetch\(/g)).toHaveLength(1);
    expect(PAGE).toContain('fetch("/api/sim/params")');
  });
});

describe("the header", () => {
  it("is the shared one, with the page's sidebar name first and a link back to its step of /e2e", () => {
    expect(PAGE).toMatch(/<PageHeader\s+title="BB84 Live \(/);
    expect(PAGE).not.toMatch(/<h2/);
    expect(html.match(/<h2/g)).toHaveLength(1);
    expect(html).toMatch(new RegExp(`<h2[^>]*>${PAGES["/bb84"].title} \\(`));
    expect(PAGE).toContain('<E2eStepLink route="/bb84" />');
    expect(html).toMatch(new RegExp(`<a [^>]*href="/e2e#${guideGroupOf("/bb84")!.id}"`));
  });

  it("names its continuous-variable counterpart and the pages beside it, and sits under DV-QKD in the navigation", () => {
    for (const to of ["/cv-qkd", "/qkd-protocols", "/physics"]) expect(html).toMatch(new RegExp(`<a [^>]*href="${to}"`));
    expect(shown).toMatch(/Its continuous-variable counterpart is the run on \/cv-qkd/);
    expect(NAV_GROUPS.find((g) => g.routes.includes("/bb84"))!.title).toBe("DV-QKD");
    expect(NAV_GROUPS.find((g) => g.routes.includes("/cv-qkd"))!.title).toBe("CV-QKD");
  });
});

describe("Run, Pause, Step and Reset", () => {
  it("are /cv-qkd's: the same four, in the same order, drawn the same", () => {
    const mine = runButtons(PAGE);
    expect(mine.map((b) => b.label)).toEqual(["▶ Run", "⏸ Pause", "⏭ Step", "⏹ Reset"]);
    expect(mine).toEqual(runButtons(CV));
  });

  it("are enabled as /cv-qkd's are: Run and Step while paused, Pause while running, Reset once there is a round", () => {
    const disabled = (src: string, label: string) => new RegExp(`disabled=\\{([^}]+)\\}[^>]*>${label}</Button>`).exec(src)![1];
    expect(disabled(PAGE, "▶ Run")).toBe("running");
    expect(disabled(PAGE, "⏸ Pause")).toBe("!running");
    expect(disabled(PAGE, "⏭ Step")).toBe("running");
    expect(disabled(PAGE, "⏹ Reset")).toBe("roundsTotal === 0 && !running");
    // /cv-qkd reads its three runs' one status (src/lib/runMotion.ts): running while any of them runs, stopped before
    // the first step and after Reset.
    expect(disabled(CV, "▶ Run")).toBe("anyRunning");
    expect(disabled(CV, "⏸ Pause")).toBe("!anyRunning");
    expect(disabled(CV, "⏭ Step")).toBe("anyRunning");
    expect(disabled(CV, "⏹ Reset")).toBe('status === "stopped"');
    expect(CV).toContain('const anyRunning = status === "running";');
    // As drawn before anything is pressed: Pause and Reset are the two that cannot be.
    const off = [...html.matchAll(/<button([^>]*)>(?:<!-- -->)?([^<]*)<\/button>/g)].filter((m) => / disabled=""/.test(m[1])).map((m) => m[2]);
    expect(off).toEqual(["⏸ Pause", "⏹ Reset"]);
  });

  it("call the engine's own start, pause, step and reset, and the page starts no round by itself", () => {
    expect(PAGE).toMatch(/function runIt\(\) \{ engineRef\.current\?\.start\(\); setRunning\(true\); \}/);
    expect(PAGE).toMatch(/function pauseIt\(\) \{ engineRef\.current\?\.pause\(\); setRunning\(false\); \}/);
    expect(PAGE).toMatch(/function stepIt\(\) \{ engineRef\.current\?\.step\(\); setRunning\(false\); \}/);
    expect(PAGE).toMatch(/function resetIt\(\) \{\s+engineRef\.current\?\.reset\(\);/);
    // The only start is Run's: until 2026-12-13 the page's first effect started the engine as it mounted.
    expect(PAGE.match(/\.start\(\)/g)).toHaveLength(1);
    expect(PAGE).not.toMatch(/eng\.start\(\)/);
    for (const method of ["async start()", "pause()", "step()", "reset()"]) expect(ENGINE).toContain(`\n  ${method} {`);
  });

  it("tell the toolbar there is a Run button, so the recordings' hint is the one that applies", () => {
    expect(PAGE).toMatch(/<ExportToolbar\s+name="bb84"\s+hasRunControl/);
    expect(PAGE.match(/<ExportToolbar/g)).toHaveLength(1);
  });

  it("Reset empties what the page shows of the run and keeps the record of the accelerators tried", () => {
    const reset = PAGE.slice(PAGE.indexOf("function resetIt()"), PAGE.indexOf("/**", PAGE.indexOf("function resetIt()")));
    for (const cleared of ["setQberHistory([])", "setPoolHistory([])", "setSeedHistory([])", "setRoundsTotal(0)", "setFrames([])", "setPps(null)",
                           "setLastQber(null)", "setPool(0)", "setRun(EMPTY_BB84_RUN)", "setRunning(false)"]) {
      expect(reset, cleared).toContain(cleared);
    }
    expect(reset).not.toMatch(/setTierTrials|setWorkerPps|setEngineName|setEveOn|setEveProb/);
  });
});

describe("the run, before any round", () => {
  it("is drawn waiting, with nothing lit and no number of a round invented", () => {
    expect(shown).toContain("The run: pulses to key, round by round (simulated)");
    expect(shown).toContain("No round yet: press Run or Step.");
    expect(html).toMatch(/id="bb84-run-svg"[^>]*data-round="0" data-reached="0"/);
    expect(html.match(/data-stage="[a-z]+" data-lit="false"/g)).toHaveLength(8);
    expect(html).not.toMatch(/data-stage="[a-z]+" data-lit="true"/);
    expect(html.match(/id="bb84-run-svg"/g)).toHaveLength(1);
    expect(shown).toMatch(/Rounds run, 0 of them under the abort ceiling 0/);
    expect(shown).toMatch(/QBER of the latest round, simulated no round yet/);
    expect(shown).toMatch(/Bits the key pool counts, of 4,096 \(a count: no key is held\) 0/);
    // No engine has run a round, and the badge and the stats say so, where they said "starting…" of a run that had started.
    expect(shown).toContain("⚡ not started · — pulses/s");
    expect(html).toMatch(/&quot;engine&quot;: &quot;not started&quot;/);
    expect(PAGE).not.toContain("starting…");
  });

  it("says on the page what a round runs and what it does not, and sends the reader on for what a key is used for", () => {
    expect(shown).toMatch(/What a round runs\. Its pulses, its clicks and its sifting, pulse by pulse/);
    expect(shown).toMatch(/Every sifted bit is compared, where a real exchange discloses a sample and keeps the rest\./);
    expect(shown).toMatch(/What is distilled\. One block of 16,384 bits for each round at or under the ceiling\. It is made for this: random bits, and a copy for Bob/);
    expect(shown).toMatch(/The round's own bits are not used: .* a round on a long link sifts too few to fill a block, about 4,900 at 50 km\./);
    expect(shown).toMatch(/A round above the ceiling, or with nothing sifted, has no block\./);
    expect(shown).toMatch(/This run sends no decoys and sets no sample aside, so it bounds neither, and the length illustrates the bookkeeping: it is not a secure length\./);
    expect(shown).toMatch(/with ε_sec = 1e-10 and ε_cor = 1e-15/);
    expect(shown).toMatch(/What is only counted\. The key pool, which does not use the block's length\./);
    expect(shown).toMatch(/an illustration and not a bound on any key/);
    expect(shown).toMatch(/No key is held or delivered, and the block's bits are dropped once they are compared: what a key manager and a tunnel do with keys is simulated on \/e2e/);
    expect(RUN.panel).toMatch(/<Link to="\/e2e">\/e2e<\/Link>/);
    expect(RUN.panel).toMatch(/<Link to="\/physics">\/physics<\/Link>/);
  });

  it("has the block's table, with a dash in every row and what to press", () => {
    const table = html.slice(html.indexOf("<table data-block-table"), html.indexOf("</table>", html.indexOf("<table data-block-table")));
    expect(table.replace(/<[^>]+>/g, "")).toContain("One block of 16,384 bits, distilled (simulated): no block yet: press Run or Step");
    expect(table.match(/<th scope="row"/g)).toHaveLength(7);
    expect(table.match(/<td[^>]*>—<\/td>/g)).toHaveLength(7);
  });

  it("draws no NaN, undefined, Infinity or [object ...]", () => {
    expect(shown).not.toMatch(/\bNaN\b|\bundefined\b|\bInfinity\b|\[object /);
  });
});

describe("what the page had before, it still has", () => {
  it("the Eve toggle and its probability, the engine badge and the record of the accelerators tried", () => {
    expect(shown).toContain("Enable Eve (intercept-resend)");
    expect(html).toMatch(/<input type="checkbox"/);
    expect(html).toMatch(/P\(intercept\) (?:<!-- -->)?1\.00(?:<!-- -->)? ?(?:<!-- -->)?<input type="range" min="0" max="1" step="0\.05" value="1"/);
    expect(PAGE).toContain("title={engineChoiceSummary(tierTrials, workerPps)}");
    expect(PAGE).toContain("Accelerator selection (measured in your browser");
    expect(shown).toMatch(/This Monte-Carlo samples the weak-coherent channel of docs\/keyrate\.md that \/physics computes/);
  });

  it("its two charts, its photon table and its engine's numbers, under the run", () => {
    for (const title of ["QBER (last 60 rounds; gaps are rounds that sifted nothing)", "Key pool (bits)", "Sample photon frames",
                         "Live engine stats (client-side)"]) {
      expect(shown, title).toContain(title);
      expect(html.indexOf(title)).toBeGreaterThan(html.indexOf('id="bb84-run-svg"'));
    }
    expect(PAGE.match(/<Plot\n/g)).toHaveLength(2);
  });

  it("its four exports: since 2026-12-30 with the channel and the Eve setting each round was run with", () => {
    for (const provider of ["logProvider={runLog}", "jsonProvider={() => ({", "csvProvider={() => bb84CsvRows({"]) {
      expect(PAGE, provider).toContain(provider);
    }
    const json = PAGE.slice(PAGE.indexOf("jsonProvider={() => ({"), PAGE.indexOf("csvProvider="));
    const keys = [...json.matchAll(/^\s{12}(\w+)(?=[:,])/gm)].map((m) => m[1]);
    expect(keys).toEqual(["simulation", "channel", "channel_from", "engine", "pulses_per_sec", "accelerator_trials", "worker_pulses_per_sec",
                          "eve_for_the_next_round", "eve_history", "qber_threshold_abort",
                          "last_qber", "pool_size", "rounds_total", "qber_history", "pool_history", "frames",
                          "seed", "seed_pinned", "reproducible", "round_seeds", "distilled_block"]);
    expect(PAGE).toContain('"# round\\tqber\\tpool_size\\tround_seed\\teve_intercept_probability"');
    expect(PAGE).toContain('"# BB84 live simulation run log"');
    // PNG, WebM and GIF take the page, as before: no target of their own is named.
    expect(PAGE).not.toContain("pngTargetSelector");
  });
});

describe("the run's seed", () => {
  it("without ?seed=, one is drawn for the visit and shown, with how to pin it, and the run is not called reproducible", () => {
    const m = /Seed (\d+), drawn for this visit: add \?seed=(\d+) to the address to run the same rounds again\./.exec(shown);
    expect(m, "the seed line").not.toBeNull();
    expect(m![1]).toBe(m![2]);
    // The stats card names the same seed, says the address did not pin it, and does not call the run reproducible.
    expect(shown).toContain(`"seed": ${m![1]}`);
    expect(shown).toContain('"seed_pinned": false');
    expect(shown).toContain('"reproducible": false');
  });

  it("with ?seed= in the address, that seed, pinned, and the run called reproducible", () => {
    vi.stubGlobal("window", { location: { search: "?seed=7" } });
    try {
      const pinned = renderToStaticMarkup(createElement(MemoryRouter, null, createElement(BB84)))
        .replace(/<[^>]+>/g, " ").replace(/&#x27;/g, "'").replace(/&quot;/g, '"').replace(/&amp;/g, "&").replace(/\s+/g, " ");
      expect(pinned).toContain("Seed 7, pinned by ?seed= in the address: the same rounds on every visit, from the same engine.");
      expect(pinned).toContain('"seed": 7');
      expect(pinned).toContain('"seed_pinned": true');
      expect(pinned).toContain('"reproducible": true');
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("is the seed the engine draws from: the page passes it, and every tier's rounds are drawn from it", () => {
    expect(PAGE).toMatch(/\}, \{ seed \}\);/);
    expect(PAGE).toMatch(/const \[seed\] = useState\(\(\) => pinnedSeed \?\? drawSeed\(\)\);/);
    expect(RUN.panel).toContain("{seedLine(seed, pinned)}");
    expect(shown).toMatch(/The seed\. Every engine draws a round's pulses from the run's seed and the round's place in the run, and from nothing else/);
    // No tier draws a round from the clock or from Math.random(), in its code as opposed to its comments, which say
    // that it did. The worker's own base seed, used only before the engine has told it the run's, is the one exception.
    const code = (src: string) => src.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "").replace(/\s\/\/ .*$/gm, "");
    for (const src of [WORKER, ENGINE, read("../lib/sim/bb84Gpu.ts"), read("../lib/sim/bb84Gl.ts")]) {
      expect(code(src)).not.toMatch(/Date\.now\(\)/);
    }
    for (const src of [ENGINE, read("../lib/sim/bb84Gpu.ts"), read("../lib/sim/bb84Gl.ts")]) {
      expect(code(src)).not.toMatch(/Math\.random\(\)/);
    }
    expect(code(WORKER).match(/Math\.random\(\)/g)).toHaveLength(1);
    expect(code(WORKER)).toMatch(/rngState = seed;/);
  });
});

describe("what it does not do", () => {
  it("starts no timer or frame of its own: the run's timers are the engine's and the worker's", () => {
    for (const [name, src] of Object.entries({ page: PAGE, ...RUN })) {
      expect(src, name).not.toMatch(/requestAnimationFrame|setInterval|setTimeout/);
    }
    // The engine sets its timers in six places (the three loops, the trial, and the two delays before it); the worker one interval.
    expect(ENGINE).not.toMatch(/requestAnimationFrame|setInterval/);
    expect(WORKER.match(/setInterval\(/g)).toHaveLength(1);
  });

  it("ends the run with the page: leaving it disposes of the engine, which ends its worker and clears its timers", () => {
    expect(PAGE).toMatch(/return \(\) => eng\.dispose\(\);/);
    const dispose = ENGINE.slice(ENGINE.indexOf("\n  dispose() {"));
    expect(dispose).toMatch(/this\.disposed = true;\s+this\.stop\(\);/);
    const stop = ENGINE.slice(ENGINE.indexOf("\n  stop() {"), ENGINE.indexOf("\n  dispose() {"));
    expect(stop).toMatch(/clearTimeout\(this\.gpuTimer\)/);
    expect(stop).toMatch(/clearTimeout\(this\.upgradeTimer\)/);
    expect(stop).toMatch(/this\.stopWorker\(\);/);
  });

  it("ends the block's worker with the page too", () => {
    expect(RUN.block).toMatch(/return \(\) => \{ w\.terminate\(\);/);
    expect(RUN.block.match(/new Worker\(/g)).toHaveLength(1);
  });

  it("delivers no key: no key identifier, no SAE, no key-delivery interface, in the run's files or in what a reader sees", () => {
    for (const [name, src] of Object.entries(RUN)) {
      expect(src, name).not.toMatch(/key_?ID|keyId|\bSAE\b|ETSI|enc_keys|dec_keys|\/api\/v1\/keys/i);
    }
    expect(shown).not.toMatch(/key ID|\bSAE\b|ETSI/);
  });

  it("claims nothing it does not compute: no key rate of its own, and none of compliant, certified, immune or unconditional", () => {
    expect(shown).not.toMatch(/\b(compliant|certified|immune|unconditional|guaranteed?)\b/i);
    // "key rate" appears only where the page says it is not one, or points at /physics for it.
    for (const m of shown.matchAll(/[^.]*\bkey rate\b[^.]*\./g)) {
      expect(m[0]).toMatch(/None of it is a key rate|decoy-state key rate of (the same|this) channel/);
    }
  });
});

describe("on a phone", () => {
  it("draws the wide figure no narrower than its text can be read at, in a box of its own that scrolls, and the narrow one as it fits", () => {
    expect(RUN.panel).toMatch(/<ScrollRegion aria-label="The run's figure">\s+<div style=\{\{ minWidth: narrow \? undefined : FIGURE_MIN_PX \}\}>\s+<Bb84RunSvg/);
    // 11 of the wide figure's 880 units is its smallest text: 8.8 px at 704 px, as /cv-qkd's.
    expect(FIGURE_MIN_PX).toBe(704);
    expect(RUN.svg).toMatch(/const W = 880;/);
    expect(RUN.svg).toMatch(/W, H: 332, font: 12,/);
    expect(RUN.svg).toMatch(/fontSize=\{v\.font - 1\}/);
  });

  it("stacks the run's cards in one column, and keeps the page's own two grids as they were", () => {
    expect(RUN.panel.match(/gridTemplateColumns: narrowColumns\(narrow, /g)).toHaveLength(1);
    expect(PAGE.match(/gridTemplateColumns: narrowColumns\(narrow, "1fr 1fr"\)/g)).toHaveLength(2);
    expect(PAGE).toMatch(/const reduced = usePrefersReducedMotion\(\);/);
    expect(PAGE).toMatch(/<Bb84RunPanel[\s\S]*?reducedMotion=\{reduced\}/);
  });

  it("gives every control a name: the buttons their text, the two inputs their labels", () => {
    const inputs = [...html.matchAll(/<label[^>]*>((?:(?!<\/label>)[\s\S])*)<\/label>/g)].map((m) => m[1]).filter((l) => /<input/.test(l));
    expect(inputs.filter((l) => /type="checkbox"/.test(l) && /Enable Eve/.test(l))).toHaveLength(1);
    expect(inputs.filter((l) => /type="range"/.test(l) && /P\(intercept\)/.test(l))).toHaveLength(1);
    for (const m of html.matchAll(/<button[^>]*>((?:(?!<\/button>)[\s\S])*)<\/button>/g)) expect(m[1].replace(/<[^>]+>/g, "").trim()).not.toBe("");
    expect(html).toMatch(/<svg id="bb84-run-svg"[^>]*role="img" aria-label="The run from the source to the key store\. No round yet: press Run or Step\."/);
  });
});
