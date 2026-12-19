/**
 * The group choice of RFC 9846 (groupChoice.ts): what each server policy takes from the clients rustls 0.23.49's source
 * describes, when a HelloRetryRequest costs a round trip, and the checks either side makes.
 */
import { describe, expect, it } from "vitest";

import {
  CLIENTS, NAMED_GROUPS, NCSC_SERVER_GROUPS, choose, offerFault, parseOpenSslGroupList, type ClientOffer, type NamedGroupName, type ServerPolicy,
} from "./groupChoice";

const AWS = CLIENTS.find((c) => c.id === "rustls-aws-lc-rs")!;
const RUSTLS = CLIENTS.filter((c) => c.id.startsWith("rustls-"));
const S2N_CF = CLIENTS.find((c) => c.id === "s2n-tls-cloudfront-2019")!;
const S2N_PQ = CLIENTS.find((c) => c.id === "s2n-tls-default-pq")!;
const RING = CLIENTS.find((c) => c.id === "rustls-ring")!;
/** The aws-lc-rs provider with a key-share selector for X25519MLKEM768 and X25519: rustls 0.23.48's default shares. */
const SEL = CLIENTS.find((c) => c.id === "rustls-aws-lc-rs-hybrid-and-x25519")!;
/** Go 1.27.5's crypto/tls client with a default tls.Config (row 4.4g.43). */
const GO = CLIENTS.find((c) => c.id === "go-crypto-tls")!;
const POLICIES: ServerPolicy[] = ["client-order", "server-order", "share-first", "go-pq-share"];
const server = (groups: NamedGroupName[], policy: ServerPolicy) => ({ groups, policy });

describe("the code points", () => {
  it("are IANA's, the hybrids RFC 10024's, the pure ML-KEM groups draft-ietf-tls-mlkem's", () => {
    expect(NAMED_GROUPS).toEqual({
      secp256r1: 0x0017, secp384r1: 0x0018, secp521r1: 0x0019, x25519: 0x001d,
      SecP256r1MLKEM768: 0x11eb, X25519MLKEM768: 0x11ec, SecP384r1MLKEM1024: 0x11ed,
      MLKEM768: 0x0201, MLKEM1024: 0x0202,
    });
  });
});

describe("the clients as rustls 0.23.49's source has them", () => {
  it("keep the rules of supported_groups and key_share", () => {
    for (const c of CLIENTS) expect(offerFault(c), c.id).toBeNull();
  });

  it("aws-lc-rs: X25519MLKEM768 first, then P-384 ahead of X25519 and P-256; shares for the hybrid and P-384, the default selector's post-quantum and classical picks", () => {
    expect(AWS.supportedGroups).toEqual(["X25519MLKEM768", "secp384r1", "x25519", "secp256r1"]);
    expect(AWS.keyShares).toEqual(["X25519MLKEM768", "secp384r1"]);
    expect(AWS.reusesHybridClassicalKey).toBeUndefined();
  });

  it("aws-lc-rs with a selector for X25519MLKEM768 and X25519: the same groups, 0.23.48's two shares, the X25519 one the hybrid's", () => {
    expect(SEL.supportedGroups).toEqual(AWS.supportedGroups);
    expect(SEL.keyShares).toEqual(["X25519MLKEM768", "x25519"]);
    expect(SEL.reusesHybridClassicalKey).toBe(true);
  });

  it("ring: no post-quantum group, P-384 first and its only share", () => {
    expect(RING.supportedGroups).toEqual(["secp384r1", "x25519", "secp256r1"]);
    expect(RING.keyShares).toEqual(["secp384r1"]);
  });
});

describe("a server with the hybrid takes it at once, whatever its policy", () => {
  for (const policy of POLICIES) {
    it(policy, () => {
      for (const c of [AWS, SEL]) {
        expect(choose(c, server(["X25519MLKEM768", "x25519", "secp256r1"], policy)), c.id).toMatchObject({
          kind: "server-hello", group: "X25519MLKEM768", flights: 1,
        });
      }
    });
  }
});

describe("a server with P-384 and X25519 but no hybrid: the policy decides between a share and a round trip", () => {
  const groups: NamedGroupName[] = ["secp384r1", "x25519"];

  it("the client's order takes P-384: at once from the default selector's P-384 share, after a HelloRetryRequest from 0.23.48's shares", () => {
    expect(choose(AWS, server(groups, "client-order"))).toMatchObject({ kind: "server-hello", group: "secp384r1", flights: 1 });
    expect(choose(SEL, server(groups, "client-order"))).toMatchObject({ kind: "hello-retry", group: "secp384r1", flights: 2 });
  });

  it("a share first takes P-384 from the default selector, and X25519, a less preferred group, from 0.23.48's shares, each at once", () => {
    expect(choose(AWS, server(groups, "share-first"))).toMatchObject({ kind: "server-hello", group: "secp384r1", flights: 1 });
    expect(choose(SEL, server(groups, "share-first"))).toMatchObject({ kind: "server-hello", group: "x25519", flights: 1 });
  });

  it("the server's order takes its first: P-384 at once, or X25519, for which the default selector sent no share, after a HelloRetryRequest", () => {
    expect(choose(AWS, server(groups, "server-order"))).toMatchObject({ kind: "server-hello", group: "secp384r1" });
    expect(choose(AWS, server(["x25519", "secp384r1"], "server-order"))).toMatchObject({ kind: "hello-retry", group: "x25519", flights: 2 });
    expect(choose(SEL, server(groups, "server-order"))).toMatchObject({ kind: "hello-retry", group: "secp384r1" });
    expect(choose(SEL, server(["x25519", "secp384r1"], "server-order"))).toMatchObject({ kind: "server-hello", group: "x25519" });
  });

  it("the ring client, whose share is P-384, gets it at once from every policy but a server that puts X25519 first", () => {
    for (const policy of POLICIES) expect(choose(RING, server(groups, policy)), policy).toMatchObject({ kind: "server-hello", group: "secp384r1" });
    expect(choose(RING, server(["x25519", "secp384r1"], "server-order"))).toMatchObject({ kind: "hello-retry", group: "x25519" });
  });
});

describe("the Go client as Go 1.27.5's source has it (row 4.4g.43)", () => {
  it("lists the three hybrids, then P-384 and P-521 ahead of X25519 and P-256, and sends the X25519MLKEM768 and P-384 shares", () => {
    expect(GO.supportedGroups).toEqual(["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "secp384r1", "secp521r1", "x25519", "secp256r1"]);
    expect(GO.keyShares).toEqual(["X25519MLKEM768", "secp384r1"]);
    expect(GO.supportedGroups).not.toContain("MLKEM1024");
    expect(GO.reusesHybridClassicalKey).toBeUndefined();
  });

  it("gets the hybrid at once from a server with it, P-384 at once from one without it, and a retry where it listed a group but sent no share", () => {
    for (const policy of POLICIES) {
      expect(choose(GO, server(["X25519MLKEM768", "x25519", "secp256r1"], policy)), policy).toMatchObject({ kind: "server-hello", group: "X25519MLKEM768", flights: 1 });
      expect(choose(GO, server(["secp384r1", "x25519"], policy)), policy).toMatchObject({ kind: "server-hello", group: "secp384r1", flights: 1 });
      expect(choose(GO, server(["SecP384r1MLKEM1024"], policy)), policy).toMatchObject({ kind: "hello-retry", group: "SecP384r1MLKEM1024", flights: 2 });
    }
    expect(choose(GO, server(["x25519", "secp384r1"], "server-order"))).toMatchObject({ kind: "hello-retry", group: "x25519", flights: 2 });
    const { tuples } = parseOpenSslGroupList(NCSC_SERVER_GROUPS);
    expect(choose(GO, { groups: tuples.flat(), policy: "openssl-tuples", tuples })).toMatchObject({ kind: "server-hello", group: "X25519MLKEM768", flights: 1 });
  });
});

describe("Go 1.27.5's crypto/tls server, the go-pq-share policy (processClientHello; held to Traefik v3.8.3 in row 4.4g.48)", () => {
  const go = (groups: NamedGroupName[]) => server(groups, "go-pq-share");
  const DEFAULTS: NamedGroupName[] = ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "secp384r1", "secp521r1", "x25519", "secp256r1"];

  it("takes a share ahead of its own order within the post-quantum groups and within the classical ones, where the server's order asks again", () => {
    const pq: ClientOffer = { supportedGroups: ["SecP256r1MLKEM768", "X25519MLKEM768"], keyShares: ["SecP256r1MLKEM768"] };
    expect(choose(pq, go(DEFAULTS))).toMatchObject({ kind: "server-hello", group: "SecP256r1MLKEM768", flights: 1 });
    expect(choose(pq, server(DEFAULTS, "server-order"))).toMatchObject({ kind: "hello-retry", group: "X25519MLKEM768", flights: 2 });
    const classical: ClientOffer = { supportedGroups: ["x25519", "secp384r1"], keyShares: ["x25519"] };
    expect(choose(classical, go(DEFAULTS))).toMatchObject({ kind: "server-hello", group: "x25519" });
    expect(choose(classical, server(DEFAULTS, "server-order"))).toMatchObject({ kind: "hello-retry", group: "secp384r1" });
  });

  it("takes a post-quantum group the client sent no share for ahead of a classical one it did, at the cost of a retry", () => {
    const offer: ClientOffer = { supportedGroups: ["x25519", "X25519MLKEM768"], keyShares: ["x25519"] };
    expect(choose(offer, go(DEFAULTS))).toMatchObject({ kind: "hello-retry", group: "X25519MLKEM768", flights: 2 });
    expect(choose(offer, server(DEFAULTS, "share-first"))).toMatchObject({ kind: "server-hello", group: "x25519" });
  });

  it("ranks the server's groups in Go's order whatever the order they are listed in, and leaves out MLKEM768, which Go does not have", () => {
    const offer: ClientOffer = { supportedGroups: ["secp256r1", "x25519"], keyShares: ["secp256r1", "x25519"] };
    expect(choose(offer, go(["secp256r1", "x25519", "X25519MLKEM768"]))).toMatchObject({ kind: "server-hello", group: "x25519" });
    expect(choose(offer, server(["secp256r1", "x25519", "X25519MLKEM768"], "server-order"))).toMatchObject({ kind: "server-hello", group: "secp256r1" });
    const mlkem: ClientOffer = { supportedGroups: ["MLKEM768", "x25519"], keyShares: ["MLKEM768"] };
    expect(choose(mlkem, go(["MLKEM768", "x25519"]))).toMatchObject({ kind: "hello-retry", group: "x25519" });
    expect(choose(mlkem, go(["MLKEM768"]))).toMatchObject({ kind: "abort", by: "server", alert: "handshake_failure" });
  });

  it("gives each client of the model a ServerHello at once from Go's default groups: its post-quantum share where it sent one, else ring's P-384", () => {
    for (const c of CLIENTS) {
      expect(choose(c, go(DEFAULTS)), c.id).toMatchObject({ kind: "server-hello", group: c === RING ? "secp384r1" : "X25519MLKEM768", flights: 1 });
    }
  });
});

describe("no overlap, and broken offers and retries", () => {
  it("a server with only SecP384r1MLKEM1024 has nothing in common with any rustls client: handshake_failure", () => {
    for (const c of RUSTLS) {
      expect(choose(c, server(["SecP384r1MLKEM1024"], "client-order"))).toMatchObject({ kind: "abort", by: "server", alert: "handshake_failure" });
    }
    // s2n-tls's default_pq lists it with no share for it, so that server asks again; CloudFront-TLS-1-2-2019-no-sha1 does not list it.
    expect(choose(S2N_PQ, server(["SecP384r1MLKEM1024"], "client-order"))).toMatchObject({ kind: "hello-retry", group: "SecP384r1MLKEM1024", flights: 2 });
    expect(choose(S2N_CF, server(["SecP384r1MLKEM1024"], "client-order"))).toMatchObject({ kind: "abort", by: "server", alert: "handshake_failure" });
  });

  it("a server only with P-256 asks every client again but s2n-tls's default_pq, which sent a P-256 share", () => {
    for (const c of CLIENTS.filter((x) => x !== S2N_PQ)) {
      for (const policy of POLICIES) {
        expect(choose(c, server(["secp256r1"], policy)), c.id).toMatchObject({ kind: "hello-retry", group: "secp256r1", flights: 2 });
      }
    }
    for (const policy of POLICIES) expect(choose(S2N_PQ, server(["secp256r1"], policy))).toMatchObject({ kind: "server-hello", group: "secp256r1" });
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
    expect(choose(AWS, s, "secp384r1")).toMatchObject({ kind: "abort", by: "client", alert: "illegal_parameter", why: expect.stringMatching(/already sent a share/) });
    expect(choose(SEL, s, "x25519")).toMatchObject({ kind: "abort", by: "client", alert: "illegal_parameter", why: expect.stringMatching(/already sent a share/) });
    expect(choose(AWS, s, "SecP384r1MLKEM1024")).toMatchObject({ kind: "abort", by: "client", alert: "illegal_parameter", why: expect.stringMatching(/did not list/) });
    expect(choose(AWS, s, "x25519")).toMatchObject({ kind: "hello-retry", group: "x25519" });
    expect(choose(AWS, s, "secp256r1")).toMatchObject({ kind: "hello-retry", group: "secp256r1" });
  });
});

describe("OpenSSL 3.5's group tuples (SSL_CTX_set1_groups_list, client preference; checklist row 4.4g.21)", () => {
  // OpenSSL's manual (doc/man3/SSL_CTX_set1_curves.pod, openssl-3.5) works examples on a server list "A:B/C:D/E:F";
  // here the letters stand for six groups of this model. A client list's "*" marks a predicted key share, and a
  // client with none marked sends a share for its first group, as the manual's "F" example says.
  const L: Record<string, NamedGroupName> = { A: "SecP384r1MLKEM1024", B: "X25519MLKEM768", C: "SecP256r1MLKEM768", D: "secp384r1", E: "x25519", F: "secp256r1" };
  const tuples = [["A", "B"], ["C", "D"], ["E", "F"]].map((t) => t.map((x) => L[x]));
  const server = { groups: tuples.flat(), policy: "openssl-tuples" as const, tuples };
  const client = (list: string): ClientOffer => {
    const items = list.split(":");
    const marked = items.filter((x) => x.startsWith("*")).map((x) => L[x.slice(1)]);
    const supportedGroups = items.map((x) => L[x.replace("*", "")]);
    return { supportedGroups, keyShares: marked.length ? marked : [supportedGroups[0]] };
  };
  it.each([
    ["A:D:*F", "hello-retry", "A"],
    ["B:*C", "hello-retry", "B"],
    ["C:*F", "hello-retry", "C"],
    ["C:*D", "server-hello", "D"],
    ["*C:*D", "server-hello", "C"],
    ["F", "server-hello", "F"],
    ["*E:C:A", "hello-retry", "A"],
  ])("the manual's client %s: %s for %s", (list, kind, letter) => {
    expect(choose(client(list), server)).toMatchObject({ kind, group: L[letter] });
  });

  it("reads NCSC's server list into three tuples, two predicted shares, and refuses what it does not model", () => {
    const { tuples: t, predicted } = parseOpenSslGroupList(NCSC_SERVER_GROUPS);
    expect(t).toEqual([["X25519MLKEM768", "SecP256r1MLKEM768", "MLKEM768"], ["SecP384r1MLKEM1024", "MLKEM1024"], ["secp256r1", "secp384r1"]]);
    expect(predicted).toEqual(["X25519MLKEM768", "secp256r1"]);
    for (const bad of ["DEFAULT", "X25519MLKEM768:-x25519", "?X25519MLKEM768", "X25519MLKEM768//x25519", "brainpoolP256r1"]) {
      expect(() => parseOpenSslGroupList(bad), bad).toThrow();
    }
  });

  it("with NCSC's list: rustls's aws-lc-rs client gets X25519MLKEM768 at once, its ring client P-384 at once", () => {
    const t = parseOpenSslGroupList(NCSC_SERVER_GROUPS).tuples;
    const ncsc = { groups: t.flat(), policy: "openssl-tuples" as const, tuples: t };
    expect(choose(AWS, ncsc)).toMatchObject({ kind: "server-hello", group: "X25519MLKEM768" });
    expect(choose(RING, ncsc)).toMatchObject({ kind: "server-hello", group: "secp384r1" });
  });
});
