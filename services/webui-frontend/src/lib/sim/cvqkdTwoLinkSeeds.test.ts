/** /cv-qkd's tab B runs two links that share nothing: no block of one may be a block of the other. */
import { expect, it } from "vitest";
import { blockSeed, checkSeed } from "./cvqkdRun";

it("gives the second link blocks of its own for every seed", () => {
  const blocks = Array.from({ length: 64 }, (_, i) => i);
  for (let seed = 0; seed < 2000; seed++) {
    const first = new Set(blocks.map((i) => blockSeed(seed, i)));
    expect(blocks.filter((i) => first.has(blockSeed(checkSeed(seed), i))), `seed ${seed}`).toEqual([]);
  }
});
