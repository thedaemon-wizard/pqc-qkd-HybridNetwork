/**
 * /tls's group choice panel (GroupChoicePanel.tsx) shows, on its first render, the rustls 0.23.49 client with its lists
 * and their source, a server without the hybrid, and that the client's P-384 share saves the round trip there under
 * every policy; for a client whose x25519 share is its hybrid's, what RFC 9954 and RFC 9846 say of that; every client a
 * short name in the select; and it names Firefox only as Mozilla's post does, without modelling it.
 */
import { describe, expect, it } from "vitest";

import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

import GroupChoicePanel, { ReuseNote, SERVERS, SHORT_CLIENT, describeOutcome } from "./GroupChoicePanel";
import { CLIENTS, choose } from "../lib/tls/groupChoice";

const text = (html: string) => html.replace(/<[^>]+>/g, " ")
  .replace(/&#x27;/g, "'").replace(/&quot;/g, '"').replace(/&amp;/g, "&").replace(/\s+/g, " ");
const shown = () => text(renderToStaticMarkup(createElement(GroupChoicePanel)));

describe("the first render", () => {
  it("shows the aws-lc-rs client's lists, their source, and a ServerHello with P-384 at once from a server without the hybrid", () => {
    const t = shown();
    expect(t).toContain("supported_groups: X25519MLKEM768 (0x11ec), secp384r1 (0x0018), x25519 (0x001d), secp256r1 (0x0017)");
    const shares = ["X25519MLKEM768 (0x11ec)", "secp384r1 (0x0018)"].join(", ");
    expect(t).toContain(`key_share: ${shares}`);
    expect(t).toContain("rustls v/0.23.49: rustls/src/crypto/aws_lc_rs/mod.rs (DEFAULT_KX_GROUPS)");
    expect(t).toContain("ServerHello with secp384r1: one flight from the client, the client sent a share for secp384r1");
  });

  it("puts the policies side by side: the P-384 share saves the round trip under each of them there", () => {
    const t = shown();
    // The client's order, the server's order, a share first, and OpenSSL 3.5's tuples with each group a tuple of its own.
    expect(t.match(/secp384r1 1 the client sent a share for secp384r1/g)).toHaveLength(4);
    expect(t).not.toMatch(/ 2 the client sent no share/);
  });

  it("says nothing of reuse for the default client, and for the selector's client that its x25519 share is the hybrid's, what the two RFCs say of that and how the selector is set (row 4.4g.22)", () => {
    expect(shown()).not.toContain("Its x25519 share is the X25519 part");
    expect(CLIENTS.filter((c) => c.reusesHybridClassicalKey).map((c) => c.id))
      .toEqual(["rustls-aws-lc-rs-hybrid-and-x25519", "s2n-tls-cloudfront-2019"]);
    const note = (id: string) => text(renderToStaticMarkup(createElement(ReuseNote, { client: CLIENTS.find((c) => c.id === id)! })));
    const rustls = note("rustls-aws-lc-rs-hybrid-and-x25519");
    expect(rustls).toContain("Its x25519 share is the X25519 part of its X25519MLKEM768 share, the same key");
    expect(rustls).toContain("RFC 9846 section 4.3.8 still says each key share MUST be generated independently");
    expect(rustls).toContain("(rustls, row 4.4g.22)");
    expect(rustls).toContain("From 0.23.49 its default key-share selector sends P-384 beside the hybrid instead");
    expect(rustls).toContain("ClientConfig::kx_selector");
    const s2n = note("s2n-tls-cloudfront-2019");
    expect(s2n).toContain("(s2n-tls, row 4.4g.25)");
    expect(s2n).not.toContain("kx_selector");
    expect(note("rustls-aws-lc-rs")).toBe("");
  });

  it("gives every client a short name in the select", () => {
    for (const c of CLIENTS) expect(SHORT_CLIENT[c.id], c.id).toMatch(/\S/);
    const options = renderToStaticMarkup(createElement(GroupChoicePanel)).match(/<option value="[^"]*"[^>]*>[^<]*<\/option>/g) ?? [];
    expect(options.length).toBeGreaterThan(CLIENTS.length);
    for (const o of options) expect(o, o).not.toMatch(/><\/option>$/);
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
