/**
 * The network simulation of /protocol-lab serves as many keys as the links make, and no more. Until 2026-12-29 a store took
 * at most its low watermark, 8 keys, in one tick of a second, so 10 requests a second failed on a link that makes 10,000.
 */
import { expect, it } from "vitest";
import { PRESETS } from "./protocolLab/publishedNetworks";
import { KEY_REQUESTS_MAX, ProtocolLabSim, type ProtocolLabState } from "./protocolLabSim";
import { RunSeeds } from "./runSeed";

function run(presetId: string, from: string, to: string, keysPerS: number, ticks = 30): ProtocolLabState {
  let state!: ProtocolLabState;
  const sim = new ProtocolLabSim((s) => { state = s; }, { seeds: new RunSeeds(1), presetId, newKsid: () => "x" });
  sim.setDemand(from, to, keysPerS);
  for (let i = 0; i < ticks; i++) sim.step();
  sim.dispose();
  return state;
}

it("serves every request that the slowest link of the route makes keys for", () => {
  const p = PRESETS.find((x) => x.meta.id === "cambridge-2019")!;
  for (const rate of [1, 8, 9, 10, 100, KEY_REQUESTS_MAX]) {
    const s = run(p.meta.id, p.defaultDemand.from, p.defaultDemand.to, rate, 10);
    expect([s.requests_ok, s.requests_failed], `${rate} a second`).toEqual([rate * 10, 0]);
    expect(s.delivered_bits, `${rate} a second`).toBe(rate * 10 * 256);
  }
});

it("does not serve more than the slowest link makes", () => {
  // SECOQC's links make 1 to 40 keys a second. Ask for far more than any route has.
  const p = PRESETS.find((x) => x.freePlay.accounting === "keys" && x.links.some((l) => l.rate !== undefined && x.meta.id.startsWith("tokyo")))!;
  const s = run(p.meta.id, p.defaultDemand.from, p.defaultDemand.to, KEY_REQUESTS_MAX, 60);
  const slowest = Math.min(...s.route!.linkIds.map((id) => s.links.find((l) => l.id === id)!.genBps!));
  expect(s.requests_failed).toBeGreaterThan(0);
  expect(s.delivered_bits / s.sim_time_s).toBeLessThanOrEqual(slowest * 1.001);
  expect(s.delivered_bits / s.sim_time_s).toBeGreaterThan(slowest * 0.8);
});
