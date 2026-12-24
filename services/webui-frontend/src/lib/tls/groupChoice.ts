/**
 * Which key exchange group a TLS 1.3 server takes from a ClientHello, and whether it has to ask again.
 *
 * The rules are RFC 9846's. The client lists the groups it supports in "supported_groups", most preferred first
 * (section 4.3.7), and sends key shares for some of them in "key_share", in the same order, with no group twice and
 * none it did not list (section 4.3.8). A server whose groups do not overlap the client's aborts with a
 * "handshake_failure" alert (section 4.2.1). A server that takes a group the client sent no share for answers with a
 * HelloRetryRequest naming it (sections 4.2.1 and 4.2.4), at the cost of a round trip, and the client checks that the
 * group it is asked for is one it listed and one it sent no share for, or aborts with "illegal_parameter" (section
 * 4.3.8). How a server picks is its own choice: section 4.3.8 says one that respects the client's preferences SHOULD pick
 * from "supported_groups" first, and that picking by the shares sent may give a less preferred group while saving the
 * round trip. The first three policies below are those readings, named for what they do, not for any product; the
 * other two are what two servers do, read from their source and held to them in CI: OpenSSL 3.5's group tuples and Go
 * 1.27.5's crypto/tls.
 *
 * The clients are what a library's source says it sends, at a version, and what that version writes: in CI rustls
 * 0.23.49 writes a ClientHello with each provider's defaults, and one with a key-share selector of the checker's, and
 * the page's own reader reads them back (checklist rows 4.4g.20 and 4.4g.22, groupChoiceMatchesRustls.test.ts), and
 * s2n-tls 1.7.17's s2nc sends one under each of two policies (row 4.4g.25, groupChoiceMatchesS2n.test.ts), and Go
 * 1.27.5's crypto/tls client sends one with a default tls.Config (row 4.4g.43, groupChoiceMatchesGo.test.ts). The
 * "openssl-tuples" policy, with NCSC's list, gives what a running OpenSSL 3.5.10 server answers to the clients here and to
 * offers for each of its outcomes (row 4.4g.42, groupChoiceMatchesOpenssl.test.ts), and the "go-pq-share" policy what
 * Traefik v3.8.3, whose TLS is Go 1.27.5's crypto/tls, answers as a server to the clients here and to offers for each of
 * its outcomes, with Go's default groups and with three (row 4.4g.48, groupChoiceMatchesTraefik.test.ts). Nothing here
 * is measured from a browser.
 * The page's model only: no ClientHello leaves the browser.
 */

/**
 * The NamedGroup code points of the groups here (IANA's TLS Supported Groups registry; RFC 10024 for the hybrids; the
 * pure ML-KEM groups are draft-ietf-tls-mlkem's, an Internet-Draft, registered before any RFC).
 */
export const NAMED_GROUPS = {
  secp256r1: 0x0017,
  secp384r1: 0x0018,
  secp521r1: 0x0019,
  x25519: 0x001d,
  SecP256r1MLKEM768: 0x11eb,
  X25519MLKEM768: 0x11ec,
  SecP384r1MLKEM1024: 0x11ed,
  MLKEM768: 0x0201,
  MLKEM1024: 0x0202,
} as const;
export type NamedGroupName = keyof typeof NAMED_GROUPS;
export const NAMED_GROUP_NAMES = Object.keys(NAMED_GROUPS) as NamedGroupName[];

/** What a ClientHello offers: "supported_groups", most preferred first, and the groups "key_share" carries shares for. */
export interface ClientOffer {
  supportedGroups: readonly NamedGroupName[];
  keyShares: readonly NamedGroupName[];
}

/**
 * A client as its library's source has it. `source` names the file and version the lists were read from.
 */
export interface ClientProfile extends ClientOffer {
  id: string;
  label: string;
  source: string;
  /**
   * The client's standalone classical share is the classical part of its hybrid share, the same key. RFC 9954 (the
   * hybrid design) allows a component's share to be reused within one ClientHello; RFC 9846 section 4.3.8 still says
   * each key share's key_exchange MUST be generated independently and that a server MAY check for violations and
   * abort. In CI, the client's own ClientHello shows it (rustls with a selector that picks both groups, checklist row
   * 4.4g.22; s2n-tls, row 4.4g.25).
   */
  reusesHybridClassicalKey?: true;
}

/**
 * rustls 0.23.49 (2026-12-11): the aws-lc-rs provider's DEFAULT_KX_GROUPS lists X25519MLKEM768, then P-384 ahead of
 * X25519 and P-256, as in 0.23.48 (`rustls/src/crypto/aws_lc_rs/mod.rs` at `v/0.23.49`). The key shares are chosen by
 * `ClientConfig::kx_selector`, new in 0.23.49, whose default, `PostQuantumAndClassical`, takes the most preferred group
 * `NamedGroup::post_quantum_secure()` counts as post-quantum and the most preferred one it does not
 * (`rustls/src/client/client_conn.rs`): here X25519MLKEM768 and P-384, sent in the order of the provider's list
 * (`KeyShares`, `rustls/src/client/tls13.rs`). 0.23.48 sent a share for the first group and, for a hybrid, one for its
 * classical part, X25519, taken from the hybrid's own key; 0.23.49 takes a component's share from the hybrid's only when
 * the selector picks both and the hybrid comes first, which the default no longer does with these groups. The third
 * rustls client is the aws-lc-rs provider with a selector that picks X25519MLKEM768 and X25519, 0.23.48's two shares
 * (tools/rustls-hello), and its X25519 share is the hybrid's X25519 part again. The ring provider has no post-quantum
 * group and lists P-384, X25519, P-256 (`rustls/src/crypto/ring/mod.rs`), so the default selector sends P-384 alone;
 * rustls marks that provider deprecated from 0.23.48, for having no post-quantum group. All without a resumption hint,
 * which would replace the shares with one for the group the server took before.
 */
export const CLIENTS: readonly ClientProfile[] = [
  {
    id: "rustls-aws-lc-rs",
    label: "rustls 0.23.49, aws-lc-rs provider (default groups and key-share selector)",
    supportedGroups: ["X25519MLKEM768", "secp384r1", "x25519", "secp256r1"],
    keyShares: ["X25519MLKEM768", "secp384r1"],
    source: "rustls v/0.23.49: rustls/src/crypto/aws_lc_rs/mod.rs (DEFAULT_KX_GROUPS), rustls/src/client/client_conn.rs (PostQuantumAndClassical) and rustls/src/client/tls13.rs",
  },
  {
    id: "rustls-ring",
    label: "rustls 0.23.49, ring provider (default groups and key-share selector)",
    supportedGroups: ["secp384r1", "x25519", "secp256r1"],
    keyShares: ["secp384r1"],
    source: "rustls v/0.23.49: rustls/src/crypto/ring/mod.rs (DEFAULT_KX_GROUPS), rustls/src/client/client_conn.rs (PostQuantumAndClassical) and rustls/src/client/tls13.rs",
  },
  {
    id: "rustls-aws-lc-rs-hybrid-and-x25519",
    label: "rustls 0.23.49, aws-lc-rs provider (default groups), a key-share selector for X25519MLKEM768 and X25519",
    supportedGroups: ["X25519MLKEM768", "secp384r1", "x25519", "secp256r1"],
    keyShares: ["X25519MLKEM768", "x25519"],
    source: "rustls v/0.23.49: rustls/src/crypto/aws_lc_rs/mod.rs (DEFAULT_KX_GROUPS), rustls/src/client/client_conn.rs (KeyShareSelector) and rustls/src/client/tls13.rs (KeyShares::initial), with tools/rustls-hello's selector",
    reusesHybridClassicalKey: true,
  },
  /*
   * s2n-tls 1.7.17 (2026-12-23): a client sends one share for its most preferred hybrid and one for its most preferred
   * elliptic curve (`tls/extensions/s2n_client_key_share.c` at v1.7.17), unless the application gives it a key exchange
   * hint, new in 1.7.17, which s2nc does not. Since 1.7.14, when that curve
   * is the hybrid's classical curve it reuses the hybrid's key for it, which here happens only where x25519 is the
   * policy's first curve (25 of the 69 selectable policies that offer X25519MLKEM768, as its `policy` tool prints them
   * at v1.7.17; in CI the ClientHellos of the two policies below, row 4.4g.25). 1.7.17 makes default_pq an alias of
   * default (20251014): the same groups as before, without the ML-DSA signature schemes it offered until 1.7.16.
   */
  {
    id: "s2n-tls-cloudfront-2019",
    label: "s2n-tls 1.7.17, policy CloudFront-TLS-1-2-2019-no-sha1",
    supportedGroups: ["X25519MLKEM768", "SecP256r1MLKEM768", "x25519", "secp256r1", "secp384r1"],
    keyShares: ["X25519MLKEM768", "x25519"],
    source: "s2n-tls v1.7.17: tls/s2n_security_policies.c (CloudFront-TLS-1-2-2019-no-sha1) and tls/extensions/s2n_client_key_share.c",
    reusesHybridClassicalKey: true,
  },
  {
    id: "s2n-tls-default-pq",
    label: "s2n-tls 1.7.17, policy default_pq",
    supportedGroups: ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "secp256r1", "x25519", "secp384r1", "secp521r1"],
    keyShares: ["X25519MLKEM768", "secp256r1"],
    source: "s2n-tls v1.7.17: tls/s2n_security_policies.c (default_pq) and tls/extensions/s2n_client_key_share.c",
  },
  /*
   * Go 1.27.5 (2026-12-08): crypto/tls's default groups are curvePreferenceOrder() less what defaultCurveEnabled()
   * leaves out, X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024, then P-384, P-521, X25519 and P-256
   * (MLKEM1024 is in the order but not enabled by default; `src/crypto/tls/defaults.go` at go1.27.5). With no
   * CurvePreferences set, clientKeyShares sends X25519MLKEM768 and P-384 shares and drops the hybrid's standalone
   * X25519 share (`src/crypto/tls/handshake_client.go`), as the Go blog's "Go, 256-bit ECC, and Post-Quantum
   * Cryptography" (2026-12-17) says of TLS 1.3 clients from Go 1.26.12 and 1.27.5. GODEBUG=tlsdemote256ecc=0 restores
   * the earlier order, X25519 and P-256 ahead of P-384 and P-521, and the hybrid's share with its X25519 part; that
   * client is not modelled, and CI reads its ClientHello only as the other half of row 4.4g.43. The two SecP hybrids
   * are enabled by default only for a main module whose go line is 1.26 or later (tlssecpmlkem).
   */
  {
    id: "go-crypto-tls",
    label: "Go 1.27.5 crypto/tls, a default tls.Config",
    supportedGroups: ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "secp384r1", "secp521r1", "x25519", "secp256r1"],
    keyShares: ["X25519MLKEM768", "secp384r1"],
    source: "Go go1.27.5: src/crypto/tls/defaults.go (curvePreferenceOrder, defaultCurveEnabled) and src/crypto/tls/handshake_client.go (clientKeyShares); the Go blog, \"Go, 256-bit ECC, and Post-Quantum Cryptography\" (2026-12-17)",
  },
];

/**
 * How the server picks among the key shares and supported_groups; each is a reading of RFC 9846 section 4.3.8. The first
 * three are no product's behaviour; "openssl-tuples" is OpenSSL 3.5's and "go-pq-share" Go 1.27.5's crypto/tls's.
 */
export type ServerPolicy = "client-order" | "server-order" | "share-first" | "openssl-tuples" | "go-pq-share";
export const SERVER_POLICIES: Record<ServerPolicy, string> = {
  "client-order": "The client's order: the first group in supported_groups the server has, then a share or a retry",
  "server-order": "The server's order: the first of its own groups the client listed, then a share or a retry",
  "share-first": "A share first: the first share the client sent for a group the server has; if none, the client's order",
  "openssl-tuples": "OpenSSL 3.5's group tuples: the server's first tuple the client supports; in it, the first share the client sent, else a retry for the client's first group in it",
  "go-pq-share": "Go 1.27.5's crypto/tls: of the server's groups the client listed, in Go's own order, a post-quantum one first, then one the client sent a share for; a retry if no share came for the one taken",
};

/**
 * Go 1.27.5's curvePreferenceOrder() (src/crypto/tls/defaults.go at go1.27.5), with tlsdemote256ecc at its default: the
 * order Go's server ranks the groups it enables in, whatever the order of tls.Config.CurvePreferences, which from Go 1.24
 * says only which groups are enabled (Config.curvePreferences in common.go, which also drops an entry Go does not
 * implement). Go has no MLKEM768, so a server under "go-pq-share" leaves it out. GODEBUG=tlsdemote256ecc=0 puts X25519
 * and P-256 ahead of P-384 and P-521; that server is not modelled.
 */
export const GO_CURVE_PREFERENCE_ORDER: readonly NamedGroupName[] = [
  "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM1024", "secp384r1", "secp521r1", "x25519", "secp256r1",
];
/** isPQKeyExchange() (src/crypto/tls/common.go at go1.27.5): the groups Go's server ranks first. */
export const GO_POST_QUANTUM: ReadonlySet<NamedGroupName> = new Set<NamedGroupName>(["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM1024"]);

export interface ServerConfig {
  groups: readonly NamedGroupName[];
  policy: ServerPolicy;
  /**
   * For "openssl-tuples": the server's tuples of comparable groups, most preferred first. Without them each of `groups`
   * is a tuple of its own.
   */
  tuples?: readonly (readonly NamedGroupName[])[];
}

/**
 * OpenSSL's names for the groups here, as SSL_CTX_set1_groups_list() reads them (with P-256 and P-384 as aliases).
 */
const OPENSSL_NAMES: Record<string, NamedGroupName> = {
  secp256r1: "secp256r1", "P-256": "secp256r1", prime256v1: "secp256r1",
  secp384r1: "secp384r1", "P-384": "secp384r1",
  X25519: "x25519", x25519: "x25519",
  SecP256r1MLKEM768: "SecP256r1MLKEM768", X25519MLKEM768: "X25519MLKEM768", SecP384r1MLKEM1024: "SecP384r1MLKEM1024",
  MLKEM768: "MLKEM768", MLKEM1024: "MLKEM1024",
};

/**
 * An OpenSSL 3.5 group list (SSL_CTX_set1_groups_list): tuples separated by "/", groups within a tuple by ":", and a
 * "*" before a group a client sends a predicted key share for (a server reads the list's tuples and ignores the "*").
 * Names outside the groups here, "DEFAULT", and the "?" and "-" prefixes are refused rather than guessed at.
 */
export function parseOpenSslGroupList(list: string): { tuples: NamedGroupName[][]; predicted: NamedGroupName[] } {
  const predicted: NamedGroupName[] = [];
  const tuples = list.split("/").map((tuple) => tuple.split(":").map((raw) => {
    const name = raw.startsWith("*") ? raw.slice(1) : raw;
    const group = OPENSSL_NAMES[name];
    if (!group) throw new RangeError(`"${raw}" is not a group this model has`);
    if (raw.startsWith("*")) predicted.push(group);
    return group;
  }));
  if (tuples.some((t) => t.length === 0) || list.trim() !== list) throw new RangeError("an empty tuple or stray whitespace");
  return { tuples, predicted };
}

/**
 * The server's list in NCSC's "Using TLS to protect data" (version 1.2, a page read on 2026-12-06): an OpenSSL group
 * list whose first tuple is the two RFC 10024 hybrids with P-256 and X25519 and pure ML-KEM-768, the second
 * SecP384r1MLKEM1024 and pure ML-KEM-1024, and the third P-256 and P-384.
 */
export const NCSC_SERVER_GROUPS = "*X25519MLKEM768:SecP256r1MLKEM768:MLKEM768/SecP384r1MLKEM1024:MLKEM1024/*secp256r1:secp384r1";

export type Alert = "handshake_failure" | "illegal_parameter";

export type Outcome =
  | { kind: "server-hello"; group: NamedGroupName; flights: 1; why: string }
  | { kind: "hello-retry"; group: NamedGroupName; flights: 2; why: string }
  | { kind: "abort"; by: "server" | "client"; alert: Alert; why: string };

/**
 * What a server may refuse in an offer (RFC 9846 sections 4.3.7 and 4.3.8), or null if supported_groups and key_share
 * keep the rules: a share for a group not listed, two shares for one group, shares out of the list's order, a group
 * listed twice.
 */
export function offerFault(offer: ClientOffer): string | null {
  const listed = offer.supportedGroups;
  if (new Set(listed).size !== listed.length) return "supported_groups names a group twice (RFC 9846 section 4.3.7)";
  if (listed.length === 0) return "supported_groups is empty (RFC 9846 section 4.3.7: at least one group)";
  if (new Set(offer.keyShares).size !== offer.keyShares.length) {
    return "key_share carries two shares for one group (RFC 9846 section 4.3.8)";
  }
  let last = -1;
  for (const g of offer.keyShares) {
    const at = listed.indexOf(g);
    if (at < 0) return `key_share carries a share for ${g}, which supported_groups does not list (RFC 9846 section 4.3.8)`;
    if (at < last) return "key_share is not in the order of supported_groups (RFC 9846 section 4.3.8)";
    last = at;
  }
  return null;
}

/** The group the server takes, before it looks at whether a share came with it. */
function pick(offer: ClientOffer, server: ServerConfig): NamedGroupName | undefined {
  const has = (g: NamedGroupName) => server.groups.includes(g);
  if (server.policy === "openssl-tuples") {
    // SSL_CTX_set1_groups_list(3), OpenSSL 3.5, client preference (the default): for each tuple, the first of the
    // client's key shares in it (a ServerHello), else the first of its supported_groups in it (a HelloRetryRequest).
    for (const tuple of server.tuples ?? server.groups.map((g) => [g])) {
      const share = offer.keyShares.find((g) => tuple.includes(g));
      if (share) return share;
      const listed = offer.supportedGroups.find((g) => tuple.includes(g));
      if (listed) return listed;
    }
    return undefined;
  }
  if (server.policy === "go-pq-share") {
    // processClientHello (src/crypto/tls/handshake_server_tls13.go at go1.27.5): the server's groups in Go's order, less
    // those the client did not list; a stable sort puts those it sent a key share for first, and a second stable sort
    // the post-quantum ones first. So a post-quantum group without a share comes ahead of a classical one with a share,
    // and within each kind a share comes ahead of the server's order. The first is taken, with a HelloRetryRequest if no
    // share came for it. The source's comment cites draft-ietf-tls-key-share-prediction-01 section 4 for putting the
    // post-quantum groups first.
    const shared = (g: NamedGroupName) => offer.keyShares.includes(g);
    return GO_CURVE_PREFERENCE_ORDER.filter((g) => has(g) && offer.supportedGroups.includes(g))
      .sort((a, b) => Number(shared(b)) - Number(shared(a)))
      .sort((a, b) => Number(GO_POST_QUANTUM.has(b)) - Number(GO_POST_QUANTUM.has(a)))[0];
  }
  if (server.policy === "server-order") return server.groups.find((g) => offer.supportedGroups.includes(g));
  if (server.policy === "share-first") {
    const shared = offer.keyShares.find(has);
    if (shared) return shared;
  }
  return offer.supportedGroups.find(has);
}

/**
 * The server's answer to an offer, and the client's check of a HelloRetryRequest (RFC 9846 sections 4.2.1, 4.2.4 and
 * 4.3.8). `askFor`, when given, replaces the group a HelloRetryRequest names, as a broken server would.
 */
export function choose(offer: ClientOffer, server: ServerConfig, askFor?: NamedGroupName): Outcome {
  const fault = offerFault(offer);
  if (fault) return { kind: "abort", by: "server", alert: "illegal_parameter", why: fault };
  const group = pick(offer, server);
  if (!group) {
    return {
      kind: "abort", by: "server", alert: "handshake_failure",
      why: "no group of supported_groups is one the server has (RFC 9846 section 4.2.1)",
    };
  }
  if (offer.keyShares.includes(group) && askFor === undefined) {
    return { kind: "server-hello", group, flights: 1, why: `the client sent a share for ${group}` };
  }
  const asked = askFor ?? group;
  // The client's check of the HelloRetryRequest (RFC 9846 section 4.3.8).
  if (!offer.supportedGroups.includes(asked)) {
    return {
      kind: "abort", by: "client", alert: "illegal_parameter",
      why: `the HelloRetryRequest asks for ${asked}, which the client did not list in supported_groups (RFC 9846 section 4.3.8)`,
    };
  }
  if (offer.keyShares.includes(asked)) {
    return {
      kind: "abort", by: "client", alert: "illegal_parameter",
      why: `the HelloRetryRequest asks for ${asked}, which the client already sent a share for (RFC 9846 section 4.3.8)`,
    };
  }
  return {
    kind: "hello-retry", group: asked, flights: 2,
    why: `the client sent no share for ${asked}: a HelloRetryRequest names it, and the second ClientHello carries only that share (RFC 9846 section 4.2.4)`,
  };
}
