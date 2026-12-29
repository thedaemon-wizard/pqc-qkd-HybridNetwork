import { skrBpsForLink, type LinkRateParams } from "./keyrate";

/** /physics's Optimize grid: the page's own, named so that the result can cite it. */
export const OPT_GRID = { muFrom: 0.20, muTo: 0.90, nuFrom: 0.02, nuBelowMu: 0.01, step: 0.02 } as const;

/**
 * The μ and ν₁ on OPT_GRID with the best finite-key rate, or the ones given where no point beats them.
 *
 * The finite-key rate, not the asymptotic one: there the bounds only tighten as ν₁ shrinks, so a search on it ends at the
 * grid's lower edge, where a finite block counts too few decoys. Until 2026-12-29 the page searched that way, and at the
 * shipped settings its answer took the finite-key rate from 1.86 to 0.87 Mbit/s at 10 km and from 388 kbit/s to 0 at 50 km.
 */
export function bestIntensities(p: LinkRateParams, km: number): { mu: number; nu1: number; bps: number } {
  let best = { mu: p.intensitySignalMu, nu1: p.intensityDecoy1Nu1, bps: skrBpsForLink(p, { km }) };
  const steps = (from: number, to: number) => Math.floor((to - from) / OPT_GRID.step + 1e-9);
  for (let i = 0; i <= steps(OPT_GRID.muFrom, OPT_GRID.muTo); i++) {
    const mu = +(OPT_GRID.muFrom + i * OPT_GRID.step).toFixed(3);
    for (let j = 0; j <= steps(OPT_GRID.nuFrom, mu - OPT_GRID.nuBelowMu); j++) {
      const nu1 = +(OPT_GRID.nuFrom + j * OPT_GRID.step).toFixed(3);
      const bps = skrBpsForLink({ ...p, intensitySignalMu: mu, intensityDecoy1Nu1: nu1 }, { km });
      if (bps > best.bps) best = { mu, nu1, bps };
    }
  }
  return best;
}
