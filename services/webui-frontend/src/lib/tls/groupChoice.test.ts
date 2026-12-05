/**
 * The group choice of RFC 9846 (groupChoice.ts): what each server policy takes from the clients rustls 0.23.48's source
 * describes, when a HelloRetryRequest costs a round trip, and the checks either side makes.
 */
import { describe, expect, it } from "vitest";

import { CLIENTS, NAMED_GROUPS, choose, offerFault, type ClientOffer, type NamedGroupName, type ServerPolicy } from "./groupChoice";

const AWS = CLIENTS.find((c) => c.id === "rustls-aws-lc-rs")!;
const RING = CLIENTS.find((c) => c.id === "rustls-ring")!;
const POLICIES: ServerPolicy[] = ["client-order", "server-order", "share-first"];
const server = (groups: NamedGroupName[], policy: ServerPolicy) => ({ groups, policy });

describe("the code points", () => {
  it("are IANA's, the hybrids RFC 10024's", () => {
    expect(NAMED_GROUPS).toEqual({
      secp256r1: 0x0017, secp384r1: 0x0018, x25519: 0x001d,
      SecP256r1MLKEM768: 0x11eb, X25519MLKEM768: 0x11ec, SecP384r1MLKEM1024: 0x11ed,
    });
  });
});

describe("the clients as rustls 0.23.48's source has them", () => {
  it("keep the rules of supported_groups and key_share", () => {
    for (const c of CLIENTS) expect(offerFault(c), c.id).toBeNull();
  });

  it("aws-lc-rs: X25519MLKEM768 first, then P-384 ahead of X25519 and P-256; shares for the hybrid and its X25519 part", () => {
    expect(AWS.supportedGroups).toEqual(["X25519MLKEM768", "secp384r1", "x25519", "secp256r1"]);
    expect(AWS.keyShares).toEqual(["X25519MLKEM768", "x25519"]);
  });

  it("ring: no post-quantum group, P-384 first and its only share", () => {
    expect(RING.supportedGroups).toEqual(["secp384r1", "x25519", "secp256r1"]);
    expect(RING.keyShares).toEqual(["secp384r1"]);
  });
});

describe("a server with the hybrid takes it at once, whatever its policy", () => {
  for (const policy of POLICIES) {
    it(policy, () => {
      expect(choose(AWS, server(["X25519MLKEM768", "x25519", "secp256r1"], policy))).toMatchObject({
        kind: "server-hello", group: "X25519MLKEM768", flights: 1,
      });
    });
  }
});

describe("a server with P-384 and X25519 but no hybrid: the policy decides between a share and a round trip", () => {
  const groups: NamedGroupName[] = ["secp384r1", "x25519"];

  it("the client's order takes P-384, for which no share came: a HelloRetryRequest", () => {
    expect(choose(AWS, server(groups, "client-order"))).toMatchObject({ kind: "hello-retry", group: "secp384r1", flights: 2 });
  });

  it("a share first takes X25519, a less preferred group, and saves the round trip", () => {
    expect(choose(AWS, server(groups, "share-first"))).toMatchObject({ kind: "server-hello", group: "x25519", flights: 1 });
  });

  it("the server's order takes its first, P-384: a HelloRetryRequest", () => {
    expect(choose(AWS, server(groups, "server-order"))).toMatchObject({ kind: "hello-retry", group: "secp384r1" });
    expect(choose(AWS, server(["x25519", "secp384r1"], "server-order"))).toMatchObject({ kind: "server-hello", group: "x25519" });
  });

  it("the ring client, whose share is P-384, gets it at once from every policy but a server that puts X25519 first", () => {
    for (const policy of POLICIES) expect(choose(RING, server(groups, policy)), policy).toMatchObject({ kind: "server-hello", group: "secp384r1" });
    expect(choose(RING, server(["x25519", "secp384r1"], "server-order"))).toMatchObject({ kind: "hello-retry", group: "x25519" });
  });
});

describe("no overlap, and broken offers and retries", () => {
  it("a server with only SecP384r1MLKEM1024 has nothing in common with either client: handshake_failure", () => {
    for (const c of CLIENTS) {
      expect(choose(c, server(["SecP384r1MLKEM1024"], "client-order"))).toMatchObject({ kind: "abort", by: "server", alert: "handshake_failure" });
    }
  });

  it("a server only with P-256 asks every client again", () => {
    for (const c of CLIENTS) {
      for (const policy of POLICIES) {
        expect(choose(c, server(["secp256r1"], policy))).toMatchObject({ kind: "hello-retry", group: "secp256r1", flights: 2 });
      }
    }
  });

  it("an empty key_share is allowed, and costs the retry", () => {
    const offer: ClientOffer = { supportedGroups: ["X25519MLKEM768", "x25519"], keyShares: [] };
    expect(offerFault(offer)).toBeNull();
    expect(choose(offer, server(["X25519MLKEM768"], "share-first"))).toMatchObject({ kind: "hello-retry", group: "X25519MLKEM768" });
  });

  it("the server may refuse an offer that breaks the rules, with illegal_parameter", () => {
    const broken: [ClientOffer, RegExp][] = [
      [{ supportedGroups: ["x25519"], keyShares: ["secp384r1"] }, /does not list/],
      [{ supportedGroups: ["x25519", "secp384r1"], keyShares: ["secp384r1", "x25519"] }, /not in the order/],
      [{ supportedGroups: ["x25519"], keyShares: ["x25519", "x25519"] }, /two shares/],
      [{ supportedGroups: ["x25519", "x25519"], keyShares: [] }, /twice/],
      [{ supportedGroups: [], keyShares: [] }, /empty/],
    ];
    for (const [offer, why] of broken) {
      expect(offerFault(offer)).toMatch(why);
      expect(choose(offer, server(["x25519"], "client-order"))).toMatchObject({ kind: "abort", by: "server", alert: "illegal_parameter" });
    }
  });

  it("the client aborts a retry for a group it sent a share for, or one it did not list", () => {
    const s = server(["secp384r1", "x25519"], "client-order");
    expect(choose(AWS, s, "x25519")).toMatchObject({ kind: "abort", by: "client", alert: "illegal_parameter", why: expect.stringMatching(/already sent a share/) });
    expect(choose(AWS, s, "SecP384r1MLKEM1024")).toMatchObject({ kind: "abort", by: "client", alert: "illegal_parameter", why: expect.stringMatching(/did not list/) });
    expect(choose(AWS, s, "secp256r1")).toMatchObject({ kind: "hello-retry", group: "secp256r1" });
  });
});
