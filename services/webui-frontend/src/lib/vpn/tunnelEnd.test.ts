import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { TunnelEndFigure } from "../../components/TunnelEndPanel";
import { COVERS, PAIR_NAMES, seen, stopped, TUNNEL_END, tunnelEndSteps, WHENS, type Cover, type Pair, type Pinged } from "./tunnelEnd";

const covers = Object.keys(COVERS) as Cover[], pairs = Object.keys(PAIR_NAMES) as Pair[];
const all = (p: Pinged) => [p.encrypted, p.clear, p.answers];
const draw = (cover: Cover, k: number) => renderToStaticMarkup(createElement(TunnelEndFigure, { cover, step: k < 0 ? null : tunnelEndSteps(cover)[k], playing: false }));

describe("the record of a tunnel that cannot be renewed", () => {
  it("has every pair at every time, and the lifetimes between the times", () => {
    expect(Object.keys(TUNNEL_END.pairs).sort()).toEqual([...pairs].sort());
    const [fresh, failed, over] = WHENS.map((w) => TUNNEL_END.at_s[w]);
    expect([0, fresh, TUNNEL_END.rekey_s, failed, TUNNEL_END.life_s, over].every((x, i, a) => !i || a[i - 1] < x)).toBe(true);
  });
  it("lets nothing out in clear while the tunnel is there, and says who does once it is gone", () => {
    const gone: Record<Cover, [number[], number[], number[]]> = {
      nothing: [[0, 4, 2], [0, 4, 2], [0, 0]], trap: [[0, 0, 0], [0, 0, 0], [3, 3]], drop: [[0, 0, 0], [0, 0, 0], [3, 3]], "one side": [[0, 0, 0], [0, 2, 0], [3, 0]] };
    for (const p of pairs) for (const w of WHENS) {
      const s = seen(p, w), want = p !== "agree" && w === WHENS[2] ? gone[p] : [[4, 0, 2], [4, 0, 2], [3, 3]];
      expect([all(s.alice), all(s.bob), s.policies], `${p}, ${w}`).toEqual(want);
      expect([s.ike_up, s.refused], `${p}, ${w}`).toEqual([true, p !== "agree" && w !== WHENS[0]]);
    }
  });
  it("lets Alice's packets out in clear in every pair once charon has stopped there, answered where Bob has no policy left", () => {
    for (const p of pairs) expect(all(stopped(p)), p).toEqual(p === "trap" || p === "drop" ? [0, 2, 0] : [0, 4, 2]);
  });
});

describe("the replay says and draws what was counted", () => {
  it.each(covers)("%s: each step names the counts of whoever pings in it", (cover) => {
    const steps = tunnelEndSteps(cover), at = [0, 1, 2, 2, 2];
    steps.forEach((s, k) => {
      const said = s.text.match(/(\d+) packets encrypted, (\d+) in clear, (\d+) of 2/)?.slice(1).map(Number);
      expect(said, s.label).toEqual(s.from && all(seen(cover, WHENS[at[k]])[s.from]));
    });
    expect(steps.map((s) => s.from)).toEqual(["alice", "alice", undefined, "alice", "bob"]);
  });
  it.each(covers)("%s: the way that is lit is the way the packets took, and a cross stands where they were stopped", (cover) => {
    const lit = (k: number) => new Set([...draw(cover, k).matchAll(/data-link="([^"]+)" data-lit/g)].map((m) => m[1]));
    const crosses = (k: number) => [...draw(cover, k).matchAll(/data-mark="stopped at (\w+)"/g)].map((m) => m[1]);
    const end = seen(cover, WHENS[2]);
    expect([lit(0), lit(1), lit(2)]).toEqual([new Set(["encrypted"]), new Set(["encrypted"]), new Set()]);
    ([[3, "alice"], [4, "bob"]] as const).forEach(([k, who]) => {
      expect(lit(k)).toEqual(new Set(end[who].clear ? ["clear"] : []));
      expect(crosses(k)).toEqual(end[who].answers ? [] : [end[who].clear ? (who === "bob" ? "alice" : "bob") : who]);
    });
    expect([0, 1, 2].flatMap(crosses)).toEqual([]);
    // The policy that is left, in each gateway's box, and the keys that are not.
    const names = end.policies.map((n) => (!n ? "none left" : cover === "trap" ? "the trap" : "drop"));
    for (const n of new Set(names)) expect(draw(cover, 3).split(`>${n}<`).length - 1, n).toBe(names.filter((x) => x === n).length);
    expect(draw(cover, 3).split(">deleted<").length).toBe(3);
    expect(draw(cover, 0).split(">keys in use<").length).toBe(3);
  });
});
