import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import SettingsPairsPanel, { SettingsPairsFigure } from "../../components/SettingsPairsPanel";
import { agree, meaning, measured, modelled, offers, pairsFigure, pairSteps, SETTINGS, SETTINGS_RECORD, UPGRADE, type Setting, type Stage } from "./settingsPairs";

const pairs = SETTINGS.flatMap((a) => SETTINGS.map((b) => [a, b] as const)), STAGES: Stage[] = ["IKE", "tunnel"];
const [DEFAULT, OLD, REQUIRED, WITHOUT, THEN_DEFAULT, DEFAULT_FIRST, IKE_ALONE] = SETTINGS, ML = "X25519 + ML-KEM-768";
/** The one pair for which it matters who starts and who asks. */
const TURNS = [[THEN_DEFAULT, DEFAULT_FIRST], [DEFAULT_FIRST, THEN_DEFAULT]];

describe("the record of what two gateways agree on", () => {
  it("has every pair once, strongSwan's default without ML-KEM, and new keys asked for from both ends wherever there is a tunnel", () => {
    expect(new Set(SETTINGS_RECORD.pairs.map((p) => `${p.starts}|${p.answers}`)).size).toBe(49);
    expect([SETTINGS_RECORD.pairs.length, SETTINGS_RECORD.default_order.length, SETTINGS_RECORD.default_order[0]]).toEqual([49, 13, "P-256"]);
    expect(SETTINGS_RECORD.default_order.join()).not.toContain("ML-KEM");
    for (const p of SETTINGS_RECORD.pairs) expect([p.renewed?.length, p.ike_renewed?.length]).toEqual(p.ike ? [2, 2] : [undefined, undefined]);
  });
  it("agrees with the twenty-three pairs in the tables of the working group's example (pkic/cbom at 87c8aea, drafts/strongswan-lifecycle/README.md)", () => {
    const peers = [DEFAULT, REQUIRED, WITHOUT], cells: [Setting, (string | null)[]][] = [
      [DEFAULT, ["P-256", null, "X25519"]], [REQUIRED, [null, ML, ML]], [WITHOUT, ["X25519", ML, ML]], [THEN_DEFAULT, ["P-256", ML, ML]], [IKE_ALONE, [null, ML, ML]]];
    // "The result was the same whichever gateway started", but for one pair, which has a table of its own.
    const theirs = new Map<string, string | null>([[`${DEFAULT_FIRST}|${THEN_DEFAULT}`, ML], [`${THEN_DEFAULT}|${DEFAULT_FIRST}`, "P-256"]]);
    for (const [a, row] of cells) row.forEach((ike, i) => { theirs.set(`${a}|${peers[i]}`, ike); theirs.set(`${peers[i]}|${a}`, ike); });
    expect(theirs.size).toBe(23);
    for (const [k, ike] of theirs) { const [a, b] = k.split("|") as Setting[]; expect(measured(a, b).ike, k).toBe(ike); }
    expect([measured(IKE_ALONE, REQUIRED).renewed, measured(IKE_ALONE, WITHOUT).renewed]).toEqual([["refused", "refused"], ["X25519", "X25519"]]);
  });
  it("bears out what the page says of it", () => {
    const old = [DEFAULT, OLD], both = pairs.filter((p) => !p.some((s) => old.includes(s))), unused = both.filter(([a, b]) => !measured(a, b).ike?.includes("ML-KEM"));
    expect([both.length, unused.length]).toEqual([25, 4]);
    expect(unused.every((p) => p.includes(DEFAULT_FIRST))).toBe(true);
    // Her order counts where one of his proposals fits several of hers.
    expect([measured(THEN_DEFAULT, WITHOUT).ike, measured(DEFAULT_FIRST, WITHOUT).ike]).toEqual([ML, "X25519"]);
    // Who asks for new keys matters where who starts does, for the tunnel's and for IKE's.
    for (const what of ["renewed", "ike_renewed"] as const) expect(pairs.filter(([a, b]) => { const r = measured(a, b)[what]; return r && r[0] !== r[1]; }), what).toEqual(TURNS);
    expect(pairs.filter(([a, b]) => measured(a, b).ike !== measured(b, a).ike)).toEqual(TURNS);
    expect(pairs.filter(([a, b]) => measured(a, b).renewed?.[0] === "refused")).toEqual([[OLD, WITHOUT], [REQUIRED, IKE_ALONE], [WITHOUT, OLD], [IKE_ALONE, REQUIRED]]);
    // A gateway from before ML-KEM goes with the default after ML-KEM, and is refused by ML-KEM required.
    expect([measured(OLD, THEN_DEFAULT), measured(THEN_DEFAULT, OLD), measured(OLD, REQUIRED)].map((o) => [o.ike, o.renewed])).toEqual([["X25519", ["none", "none"]], ["X25519", ["none", "none"]], [null, null]]);
    // A tunnel that is up keeps the lines it was made with, at its new keys too.
    expect(SETTINGS_RECORD.running).toEqual({ made_with: "P-256", tunnel: "P-256", ike: "P-256", made_again: ML });
  });
});

describe("the way from the default to ML-KEM on both ends", () => {
  it("changes one gateway at a time, and has a tunnel that gets new keys at every step, whoever starts and whoever asks", () => {
    UPGRADE.forEach(([a, b], i) => {
      for (const o of [measured(a, b), measured(b, a)]) { expect(o.ike, `${a}, ${b}`).toBeTruthy(); expect(o.renewed).not.toContain("refused"); }
      if (i) expect([a, b].filter((x, k) => x !== UPGRADE[i - 1][k]).length).toBe(1);
    });
    expect([UPGRADE[0], UPGRADE.at(-1)]).toEqual([[DEFAULT, DEFAULT], [REQUIRED, REQUIRED]]);
    expect(UPGRADE.map(([a, b]) => meaning(measured(a, b)).word)).toEqual(["P-256", "P-256", "ML-KEM", "ML-KEM", "ML-KEM"]);
    // Required on one end at once is not such a way.
    expect([measured(REQUIRED, DEFAULT).ike, measured(DEFAULT, REQUIRED).ike]).toEqual([null, null]);
  });
});

describe("strongSwan's way of choosing", () => {
  it("gives the record from the two lines, for all 49 pairs and with either end asking for new keys", () => {
    for (const [a, b] of pairs) expect(modelled(a, b), `${a} -> ${b}`).toEqual(measured(a, b));
  });
  it("needs who answers, both orders and the second exchange: without any of them it misses the record", () => {
    const ike = (a: Setting, b: Setting, f = agree) => f(offers(a, "IKE"), offers(b, "IKE")).at(-1)!.chosen, misses = (f: (a: Setting, b: Setting) => string | null) => pairs.filter(([a, b]) => f(a, b) !== measured(a, b).ike).length;
    expect(misses(ike)).toBe(0);
    expect(misses((a, b) => ike(b, a))).toBeGreaterThan(0);
    expect(misses((a, b) => ike(a, b, (x, y) => agree(x, [...y].reverse())))).toBeGreaterThan(0);
    expect(misses((a, b) => ike(a, b, (x, y) => agree([...x].reverse(), y)))).toBeGreaterThan(0);
    expect(misses((a, b) => ike(a, b, (x, y) => agree(x.map((o) => ({ ...o, more: null })), y)))).toBeGreaterThan(0);
  });
});

describe("what the page says of a pair", () => {
  it("names the exchange that was measured, says when there is no ML-KEM, and says what Bob's asking changes", () => {
    for (const [a, b] of pairs) {
      const { ike, renewed } = measured(a, b), { word, tone, text } = meaning(measured(a, b)), at = `${a} -> ${b}`, first = ike?.includes("ML-KEM"), later = renewed?.[0].includes("ML-KEM");
      expect(word, at).toBe(!ike ? "refused" : renewed![0] === "refused" ? "ends" : !first ? ike : later ? "ML-KEM" : `ML-KEM, then ${renewed![0]}`);
      expect(tone, at).toBe(!ike || renewed![0] === "refused" ? "bad" : first ? "good" : "weak");
      if (renewed?.[0] === "refused") expect(text, at).toMatch(/^They connect (?:with ML-KEM|by X25519, without ML-KEM), and the tunnel works\. Its first new keys are refused, about an hour later, and when the old ones expire it is gone\./);
      if (word === ike) expect(text, at).toMatch(/swanctl reports success\. Whoever records what is sent under those keys can read it once that exchange is broken\./);
      expect([/do not connect/.test(text), /connect with ML-KEM/.test(text), text.includes(`by ${ike}, without ML-KEM`), /keys are refused/.test(text)], at).toEqual([!ike, !!first, !!ike && !first, renewed?.[0] === "refused"]);
      expect(/If Bob asks for the new keys, Alice chooses, and they come from (.+?)(?: and from IKE's own secret, so the first ML-KEM exchange still protects them)?\.$/.exec(text)?.[1], at).toBe(TURNS.some(([x, y]) => x === a && y === b) ? renewed![1] : undefined);
    }
  });
});

describe("the section as it opens", () => {
  const said = renderToStaticMarkup(createElement(SettingsPairsPanel)).replace(/<option.*?<\/option>/g, ""), plain = said.replace(/<svg.*?<\/svg>/gs, " ").replace(/<[^>]+>/g, "").replace(/&#x27;/g, "'").replace(/&quot;|\u201c|\u201d/g, '"');
  it("shows each end's own lines, draws the pair that is chosen, and frames its cell", () => {
    const lines = (s: Setting) => (["proposals", "esp_proposals"] as const).map((k) => `${k} = ${SETTINGS_RECORD.settings[s][k]}`).join("");
    expect(plain).toContain(`Alice, who starts:${lines(THEN_DEFAULT)}Bob, who answers:${lines(DEFAULT_FIRST)}`);
    expect(plain).toContain("IKE: P-256. New keys for the tunnel: P-256.");
    expect(said).toContain(renderToStaticMarkup(createElement(SettingsPairsFigure, { starts: THEN_DEFAULT, answers: DEFAULT_FIRST, step: pairSteps(THEN_DEFAULT, DEFAULT_FIRST).at(-1)!, playing: false })));
    expect([...said.matchAll(/<td aria-current="true"[^>]*>(.*?)<\/td>/g)].map((m) => m[1])).toEqual(["P-256"]);
  });
  it("names the gateway that is changed at each step of the way, and says what a running tunnel kept and what it had when it was made again", () => {
    expect([...said.matchAll(/<ol[^>]*>(.*?)<\/ol>/gs)][0][1].replace(/<[^>]+>/g, "|").split("|").filter(Boolean)).toEqual([
      `Alice: ${THEN_DEFAULT}. Between the two then: P-256.`, `Bob: ${THEN_DEFAULT}. Between the two then: ML-KEM.`, `Alice: ${REQUIRED}. Between the two then: ML-KEM.`, `Bob: ${REQUIRED}. Between the two then: ML-KEM.`]);
    expect(plain).toMatch(/One made with P-256 stayed on it after both ends had loaded "ML-KEM required": its new keys came from P-256, and IKE's too\. Ended and started again \(swanctl --terminate, then --initiate\) it had X25519 \+ ML-KEM-768\./);
  });
});

describe("the replay", () => {
  const draw = (a: Setting, b: Setting, k: number) => renderToStaticMarkup(createElement(SettingsPairsFigure, { starts: a, answers: b, step: k < 0 ? null : pairSteps(a, b)[k], playing: false }));
  it("goes on to the first proposal that fits, says why the others do not, and ends on what was measured", () => {
    for (const [a, b] of pairs) {
      const { ike, renewed } = measured(a, b), steps = pairSteps(a, b), last = steps.at(-1)!.tried;
      expect([last.IKE.at(-1)!.chosen, last.tunnel.at(-1)?.chosen ?? (ike && "refused")], `${a} -> ${b}`).toEqual([ike, renewed?.[0] ?? null]);
      // Each comparison is told with the places of its two proposals, and the exchange that IKE used is IKE's.
      const ordinal = (i: number, of: number, only: string) => (of < 2 ? only : i ? "second " : "first ");
      for (const stage of STAGES) for (const t of last[stage]) expect(steps.some((s) => s.tried[stage].at(-1) === t && s.text.startsWith(`Bob compares his ${ordinal(t.own, offers(b, stage).length, "")}proposal with her ${ordinal(t.theirs, offers(a, stage).length, "only ")}one: `)), `${a} -> ${b}`).toBe(true);
      expect(steps.find((s) => s.label === "The tunnel is new")?.text.startsWith(`IKE has used ${ike}, `), `${a} -> ${b}`).toBe(ike ? true : undefined);
      expect(steps.at(-1)!.label, `${a} -> ${b}`).toBe(ike && renewed![0] !== "refused" ? "It fits" : "Refused");
      for (const stage of STAGES) for (const [i, t] of last[stage].entries()) {
        if (i < last[stage].length - 1) expect(t.chosen).toBeNull();
        // All that ask for an exchange allow X25519, so what is missing is any exchange, or ML-KEM, on one side.
        const his = offers(b, stage)[t.own], hers = offers(a, stage)[t.theirs], alone = (x: boolean, y: boolean) => (x && !y ? "his" : y && !x ? "hers" : null);
        const exchange = alone(!his.ke.includes("none"), !hers.ke.includes("none")), kem = alone(!!his.more, !!hers.more), shared = his.ke.some((x) => hers.ke.includes(x));
        if (!t.chosen) expect(t.why).toBe(!shared ? `only ${exchange} asks for an exchange at all` : `only ${kem} asks for ML-KEM-768`);
      }
    }
  });
  it("draws both ends' proposals in their order and under their own line, and joins the two that are compared", () => {
    for (const [a, b] of pairs) pairSteps(a, b).forEach((s, k) => {
      const fig = pairsFigure(a, b, s), svg = draw(a, b, k), at = `${a} -> ${b}, ${s.label}`;
      const boxes = (who: "Alice" | "Bob", stage: Stage) => fig.parts.filter((p) => p.node === `${who}, ${stage}`);
      for (const stage of STAGES) {
        expect(boxes("Alice", stage)[0].x, at).toBeLessThan(boxes("Bob", stage)[0].x);
        for (const [who, x] of [["Alice", a], ["Bob", b]] as const) {
          const names = offers(x, stage).map((o) => o.name), mine = boxes(who, stage), frame = fig.frames.find((f) => f.label === `${who}'s ${stage === "IKE" ? "proposals" : "esp_proposals"}`)!;
          expect(mine.map((p) => p.name), at).toEqual(names);
          expect(mine.every((p, i) => (!i || mine[i - 1].y < p.y) && p.y > frame.y && p.y < frame.y + frame.h && Math.abs(p.x - (frame.x + frame.w / 2)) < 1), at).toBe(true);
          // Under each name the end of its own line.
          const line = SETTINGS_RECORD.settings[x][stage === "IKE" ? "proposals" : "esp_proposals"] ?? "default";
          line.split(", ").forEach((p, i) => { const g = new RegExp(`<g data-part="${names[i].replace("'", "&#x27;")}" data-node="${who}, ${stage}".*?</g>`).exec(svg)![0]; expect(g, at).toContain(p === "default" ? "first of 13" : p.replace(/^aes256gcm16-(prfsha384-)?/, "")); });
        }
        s.tried[stage].forEach((t) => {
          const link = fig.links.find((l) => l.name === `${stage} ${t.theirs}-${t.own}`)!, [from, to] = [boxes("Alice", stage)[t.theirs], boxes("Bob", stage)[t.own]];
          expect(link.ps, at).toEqual([[from.x + from.w / 2, from.y], [to.x - to.w / 2, to.y]]);
          expect(link.state, at).toBe(t.chosen ? "closed" : "open");
        });
        // The last comparison of each kind has a word beside its line, so the colour is not alone.
        expect(fig.links.filter((l) => l.name.startsWith(stage) && l.label).map((l) => l.label!.text), at).toEqual(s.tried[stage].slice(-1).map((t) => (t.chosen ? `fits: ${t.chosen === "none" ? "no exchange" : t.chosen}` : "does not fit")));
      }
      expect(fig.links.length).toBe(s.tried.IKE.length + s.tried.tunnel.length);
      expect([...svg.matchAll(/data-link="([^"]+)" data-lit/g)].map((m) => m[1])).toEqual(s.lights);
    });
    expect(draw(REQUIRED, REQUIRED, -1)).not.toContain("data-link=");
  });
});
