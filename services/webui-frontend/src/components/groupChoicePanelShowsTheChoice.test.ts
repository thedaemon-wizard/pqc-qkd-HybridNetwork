/**
 * /tls's group choice panel (GroupChoicePanel.tsx) shows, on its first render, the rustls 0.23.48 client with its lists
 * and their source, a server without the hybrid, and the round trip the client's order costs there, beside the other
 * two policies; and it names Firefox only as Mozilla's post does, without modelling it.
 */
import { describe, expect, it } from "vitest";

import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

import GroupChoicePanel, { SERVERS, describeOutcome } from "./GroupChoicePanel";
import { CLIENTS, choose } from "../lib/tls/groupChoice";

const shown = () => renderToStaticMarkup(createElement(GroupChoicePanel)).replace(/<[^>]+>/g, " ")
  .replace(/&#x27;/g, "'").replace(/&quot;/g, '"').replace(/&amp;/g, "&").replace(/\s+/g, " ");

describe("the first render", () => {
  it("shows the aws-lc-rs client's lists, their source, and a HelloRetryRequest for P-384 from a server without the hybrid", () => {
    const text = shown();
    expect(text).toContain("supported_groups: X25519MLKEM768 (0x11ec), secp384r1 (0x0018), x25519 (0x001d), secp256r1 (0x0017)");
    const shares = ["X25519MLKEM768 (0x11ec)", "x25519 (0x001d)"].join(", ");
    expect(text).toContain(`key_share: ${shares}`);
    expect(text).toContain("rustls v/0.23.48: rustls/src/crypto/aws_lc_rs/mod.rs (DEFAULT_KX_GROUPS)");
    expect(text).toContain("HelloRetryRequest for secp384r1, then a second ClientHello");
  });

  it("puts the policies side by side: only a share first saves the round trip there", () => {
    const text = shown();
    expect(text).toMatch(/A share first: [^|]*? x25519 1 the client sent a share for x25519/);
    // The client's order, the server's order, and OpenSSL 3.5's tuples with each group a tuple of its own.
    expect(text.match(/secp384r1 2 the client sent no share for secp384r1/g)).toHaveLength(3);
  });

  it("says the aws-lc-rs client's x25519 share reuses its hybrid's X25519 key, and what the two RFCs say of that (row 4.4g.22)", () => {
    const text = shown();
    expect(text).toContain("Its x25519 share is the X25519 part of its X25519MLKEM768 share, the same key");
    expect(text).toContain("RFC 9846 section 4.3.8 still says each key share MUST be generated independently");
    expect(CLIENTS.filter((c) => c.reusesHybridClassicalKey).map((c) => c.id)).toEqual(["rustls-aws-lc-rs", "s2n-tls-cloudfront-2019"]);
  });

  it("names Firefox as Mozilla's post does, and does not model it", () => {
    expect(shown()).toContain("it did not list the key shares Firefox will send, so Firefox is not one of the clients here");
    expect(CLIENTS.map((c) => c.label).join(" ")).not.toMatch(/Firefox/);
  });
});

describe("every server and client gives an outcome a reader can follow", () => {
  it("has a sentence for each pair and policy", () => {
    for (const c of CLIENTS) for (const s of SERVERS) for (const policy of ["client-order", "server-order", "share-first", "openssl-tuples"] as const) {
      expect(describeOutcome(choose(c, { groups: s.groups, policy, tuples: s.tuples }))).toMatch(/^(ServerHello with|HelloRetryRequest for|The server aborts)/);
    }
  });
});
