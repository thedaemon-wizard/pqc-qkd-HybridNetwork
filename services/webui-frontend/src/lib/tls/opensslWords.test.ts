import { describe, expect, it } from "vitest";
import { SHIPPED } from "./shippedPairs";
import { WORDS, worth } from "./opensslWords";

describe("what the openssl of each system writes of one post-quantum server (checklist row 4.4m.13)", () => {
  const systems = Object.entries(WORDS.systems);
  it("is recorded for the systems of the pairs, and for LibreSSL", () => {
    expect(systems.map(([n]) => n)).toEqual([...Object.keys(SHIPPED.systems), "LibreSSL, Alpine"]);
    expect(WORDS.measured).toMatch(/^20\d\d-\d\d-\d\d$/);
  });
  it("blames no server: the one asked takes the hybrid, so a system that writes X25519 has an old version or its own settings", () => {
    for (const [n, s] of systems) {
      const w = worth(s.writes), before35 = /^OpenSSL (1|3\.[0-4]\.)/.test(s.openssl);
      expect(w.tone, n).not.toBe("bad");
      expect(w.says === "Post-quantum", n).toBe(s.writes.some((x) => x.includes("X25519MLKEM768")));
      expect(w.says.endsWith("none to offer"), n).toBe(before35);
      if (w.says.endsWith("leave it out")) expect(s.writes[0], n).toMatch(/^Peer Temp Key: X25519,/);
    }
    expect(new Set(systems.map(([, s]) => worth(s.writes).says)).size).toBe(4);
  });
});
