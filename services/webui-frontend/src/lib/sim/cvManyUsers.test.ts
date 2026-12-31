/** One sender, many users: the formula against the curves its authors printed, with their settings (checklist row 4.4e.23). */
import { describe, expect, it } from "vitest";
import { denmark, FIG3, keyAfter, keyOfOneUser, keyWith, manyUsers, shortestRun } from "./cvManyUsers";
import { gg02Rate } from "./cvqkdWdm";

/** Hajomer et al., Light: Science & Applications 13, 291 (2024), Fig. 3a: [users, do they trust those before them, loss in dB, bits per pulse of all together], read between the printed ticks from the vector file of the preprint's Fig. 2(a) on 2026-12-30; the article's own figure gives the same within 0.7 % (2026-12-31). */
const FIG_2A = [[2, true, 1, 0.506], [2, true, 2, 0.3157], [2, true, 5, 0.09252], [2, true, 8, 0.01808], [4, true, 1, 0.4186], [4, true, 3, 0.1542], [4, true, 5, 0.04721], [8, true, 1, 0.3128], [8, true, 2, 0.1582],
  [8, true, 3, 0.06605], [16, true, 1, 0.1451], [16, true, 2, 0.02752], [2, false, 1, 0.3463], [2, false, 3, 0.1701], [2, false, 5, 0.08073], [2, false, 8, 0.0156], [4, false, 1, 0.236], [4, false, 3, 0.1049], [4, false, 5, 0.0309],
  [8, false, 1, 0.1251], [8, false, 2, 0.06127], [8, false, 3, 0.01253], [16, false, 0.05, 0.01993]] as const;

describe("one sender, many users", () => {
  it.each(FIG_2A)("gives the authors' curve: %i users, trust %s, %f dB", (users, trust, loss, bits) => {
    expect(Math.abs(manyUsers(loss, users, trust).total / bits - 1)).toBeLessThan(0.005);
  });

  it("is /cv-qkd's rate for one user who trusts nobody: the splitter is a loss like any other", () => {
    for (const share of [0.5, 0.3, 0.2, 0.15]) {
      // That formula refers the excess noise to the fibre's input, this one to its output.
      const other = gg02Rate(FIG3.modulation, share, FIG3.excess / share, FIG3.detectors, FIG3.electronic, FIG3.beta, "heterodyne");
      expect(other, `${share}`).toBeGreaterThan(0.001);
      expect(keyOfOneUser(share, 0, FIG3) / other, `${share}`).toBeCloseTo(1, 6);
    }
  });

  it("is the same with every trusted user's mode written out", () => {
    const link = { share: 0.08, excess: FIG3.excess, electronic: FIG3.electronic };
    for (const m of [0, 1, 4, 7]) expect(keyWith(link, Array.from({ length: m }, () => ({ ...link })), FIG3.modulation, FIG3.detectors, FIG3.beta)).toBeCloseTo(keyOfOneUser(link.share, m, FIG3), 10);
  });

  it("gives the sixteen key rates that the experiment reports for its eight users, with nothing fitted", () => {
    const users = denmark();
    for (const { user, reported, calculated } of users) for (const k of ["alone", "trusted"] as const) expect(Math.abs(calculated[k] / reported[k] - 1), `user ${user}, ${k}`).toBeLessThan(0.01);
    expect(users.reduce((s, u) => s + u.calculated.trusted, 0) / 1e3).toBeCloseTo(2.1, 1);
  });

  it("a run that ends leaves less key, more pulses leave more of it, and the shortest run is where key begins", () => {
    for (const [users, loss] of [[2, 4], [4, 2], [8, 2], [8, 0]]) {
      const share = 10 ** (-loss / 10) / users, fewest = shortestRun(share, FIG3)!;
      const runs = [1e9, 1e10, 1e12].map((n) => keyAfter(share, n, FIG3));
      expect(runs[0]).toBeLessThan(runs[1]); expect(runs[1]).toBeLessThan(runs[2]);
      // Half of the pulses make no key, so even a very long run stays below half of the endless one.
      expect(runs[2]).toBeLessThan(keyOfOneUser(share, 0, FIG3) / 2);
      expect(keyAfter(share, fewest, FIG3)).toBeGreaterThan(0);
      expect(keyAfter(share, fewest * 0.98, FIG3)).toBe(0);
    }
    // Eight users at 2 dB: no key from 10^8 pulses, some from 10^9. Sixteen at 1 dB: from no run.
    expect(shortestRun(10 ** -0.2 / 8, FIG3)!).toBeGreaterThan(1e8);
    expect(shortestRun(10 ** -0.2 / 8, FIG3)!).toBeLessThan(1e9);
    expect(shortestRun(10 ** -0.1 / 16, FIG3)).toBeNull();
  });

  it("each further user in the order of trust has more key, and nobody has less than without trust", () => {
    const { each } = manyUsers(2, 8, true), alone = manyUsers(2, 8, false).each[0];
    expect(each).toHaveLength(8);
    each.slice(1).forEach((k, i) => expect(k).toBeGreaterThan(each[i]));
    expect(each[0]).toBeCloseTo(alone, 12);
  });

  it("without trust all together make as many times one user's key as there are users, and past the end nobody has any", () => {
    const some = manyUsers(1, 4, false);
    expect(some.total).toBeCloseTo(4 * some.each[0], 12);
    expect(manyUsers(6, 8, false).total).toBe(0);
    expect(manyUsers(6, 8, true).each[0]).toBe(0);
  });
});
