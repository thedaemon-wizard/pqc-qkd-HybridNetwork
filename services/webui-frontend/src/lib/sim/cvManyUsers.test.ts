/** One sender, many users: the formula against the curves its authors printed, with their settings (checklist row 4.4e.23). */
import { describe, expect, it } from "vitest";
import { denmark, FIG2, keyOfOneUser, keyWith, manyUsers } from "./cvManyUsers";
import { gg02Rate } from "./cvqkdWdm";

/** Fig. 2(a) of arXiv:2402.16044v1: [users, do they trust those before them, loss in dB, bits per pulse of all together], read from the figure's vector file on 2026-12-30 between its printed ticks. */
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
      const other = gg02Rate(FIG2.modulation, share, FIG2.excess / share, FIG2.detectors, FIG2.electronic, FIG2.beta, "heterodyne");
      expect(other, `${share}`).toBeGreaterThan(0.001);
      expect(keyOfOneUser(share, 0, FIG2) / other, `${share}`).toBeCloseTo(1, 6);
    }
  });

  it("is the same with every trusted user's mode written out", () => {
    const link = { share: 0.08, excess: FIG2.excess, electronic: FIG2.electronic };
    for (const m of [0, 1, 4, 7]) expect(keyWith(link, Array.from({ length: m }, () => ({ ...link })), FIG2.modulation, FIG2.detectors, FIG2.beta)).toBeCloseTo(keyOfOneUser(link.share, m, FIG2), 10);
  });

  it("gives the sixteen key rates that the experiment reports for its eight users, with nothing fitted", () => {
    const users = denmark();
    for (const { user, reported, calculated } of users) for (const k of ["alone", "trusted"] as const) expect(Math.abs(calculated[k] / reported[k] - 1), `user ${user}, ${k}`).toBeLessThan(0.01);
    expect(users.reduce((s, u) => s + u.calculated.trusted, 0) / 1e3).toBeCloseTo(2.1, 1);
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
