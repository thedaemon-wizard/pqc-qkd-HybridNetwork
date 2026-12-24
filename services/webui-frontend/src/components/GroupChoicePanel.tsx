import { useState } from "react";
import { colors } from "../lib/commonStyles";
import { useNarrowLayout } from "../lib/layout";
import {
  CLIENTS, NAMED_GROUPS, NCSC_SERVER_GROUPS, SERVER_POLICIES, choose, parseOpenSslGroupList, type ClientOffer, type NamedGroupName,
  type Outcome, type ServerPolicy,
} from "../lib/tls/groupChoice";
import { retryCannotRun, type ListedGroupName, type RetryOffer } from "../lib/tls/helloRetryHandshake";
import Button from "./Button";
import Panel from "./Panel";
import ScrollRegion from "./ScrollRegion";

/**
 * /tls: which key exchange group a TLS 1.3 server takes from a ClientHello, and whether it has to send a
 * HelloRetryRequest (src/lib/tls/groupChoice.ts, RFC 9846). The clients are rustls 0.23.49's defaults, and its aws-lc-rs
 * provider with a key-share selector for 0.23.48's two shares, as its source has them and as it writes them (rows
 * 4.4g.20 and 4.4g.22), s2n-tls 1.7.17 under two policies (row 4.4g.25), Go 1.27.5's crypto/tls with a default
 * tls.Config (row 4.4g.43), and one that sends no share; the servers are a
 * few lists of groups; the policies are readings of RFC 9846, three of them no product's and two what OpenSSL 3.5's and
 * Go 1.27.5's servers do (rows 4.4g.42 and 4.4g.48). Nothing is sent: this is the page's model of
 * the choice, apart from the handshake above. Where the outcome is a HelloRetryRequest for a group the page runs, a
 * button hands the client's two lists and that group to the section below (`onRetry`), which runs the retried
 * handshake with the lab's own keys (row 4.4g.37).
 */

const NARROW_TABLE_MIN_PX = 520;

const NO_SHARE_CLIENT = {
  id: "no-share",
  label: "A client with an empty key_share",
  supportedGroups: ["X25519MLKEM768", "secp384r1", "x25519", "secp256r1"] as NamedGroupName[],
  keyShares: [] as NamedGroupName[],
  source: "RFC 9846 section 4.3.8: an empty key_share, at the cost of a HelloRetryRequest",
};
const CLIENT_CHOICES = [...CLIENTS, NO_SHARE_CLIENT];
/** The short names the selects show; the table and the list beside them give the whole of each. */
export const SHORT_CLIENT: Record<string, string> = {
  "rustls-aws-lc-rs": "rustls 0.23.49, aws-lc-rs", "rustls-ring": "rustls 0.23.49, ring",
  "rustls-aws-lc-rs-hybrid-and-x25519": "rustls 0.23.49, aws-lc-rs, X25519 share",
  "s2n-tls-cloudfront-2019": "s2n-tls 1.7.17, CloudFront 2019", "s2n-tls-default-pq": "s2n-tls 1.7.17, default_pq",
  "go-crypto-tls": "Go 1.27.5, default tls.Config",
  "no-share": "An empty key_share",
};
const SHORT_POLICY: Record<ServerPolicy, string> = {
  "client-order": "The client's order", "server-order": "The server's order", "share-first": "A share first",
  "openssl-tuples": "OpenSSL 3.5's tuples", "go-pq-share": "Go 1.27.5's crypto/tls",
};
const SELECT_STYLE = { maxWidth: "100%" } as const;

/** Server group lists, most preferred first: the order is what the server's own order policy follows. */
const NCSC = parseOpenSslGroupList(NCSC_SERVER_GROUPS).tuples;
export const SERVERS: readonly { id: string; label: string; groups: NamedGroupName[]; tuples?: NamedGroupName[][] }[] = [
  { id: "hybrid", label: "X25519MLKEM768, then x25519 and P-256", groups: ["X25519MLKEM768", "x25519", "secp256r1"] },
  { id: "p384-x25519", label: "P-384, then x25519 (no hybrid)", groups: ["secp384r1", "x25519"] },
  { id: "x25519-p384", label: "x25519, then P-384 (no hybrid)", groups: ["x25519", "secp384r1"] },
  { id: "p256", label: "P-256 only", groups: ["secp256r1"] },
  { id: "mlkem1024", label: "SecP384r1MLKEM1024 only", groups: ["SecP384r1MLKEM1024"] },
  { id: "ncsc", label: "NCSC's OpenSSL list: three tuples (choose OpenSSL 3.5's tuples)", groups: NCSC.flat(), tuples: NCSC },
];

/** What the HelloRetryRequest names: the group the server took, or a broken server's other choice. */
const RETRY = {
  chosen: "the group the server took",
  "sent-share": "an already shared group (broken)",
  unlisted: "an unlisted group (broken)",
} as const;
type Retry = keyof typeof RETRY;

function retryGroup(offer: ClientOffer, retry: Retry): NamedGroupName | undefined {
  if (retry === "sent-share") return offer.keyShares[0];
  if (retry === "unlisted") return (Object.keys(NAMED_GROUPS) as NamedGroupName[]).find((g) => !offer.supportedGroups.includes(g));
  return undefined;
}

export function describeOutcome(o: Outcome): string {
  if (o.kind === "server-hello") return `ServerHello with ${o.group}: one flight from the client, ${o.why}`;
  if (o.kind === "hello-retry") return `HelloRetryRequest for ${o.group}, then a second ClientHello: ${o.why}`;
  return `The ${o.by} aborts with ${o.alert}: ${o.why}`;
}

const groupsText = (gs: readonly NamedGroupName[]) =>
  gs.length ? gs.map((g) => `${g} (0x${NAMED_GROUPS[g].toString(16).padStart(4, "0")})`).join(", ") : "none";

/**
 * The note on a client whose x25519 share is the X25519 part of its X25519MLKEM768 share (rows 4.4g.22 and 4.4g.25), and
 * what RFC 9954 and RFC 9846 each say of that; nothing for another client.
 */
export function ReuseNote({ client }: { client: { id: string; reusesHybridClassicalKey?: true } }) {
  if (!client.reusesHybridClassicalKey) return null;
  return (
    <li>
      Its x25519 share is the X25519 part of its X25519MLKEM768 share, the same key. RFC 9954 allows a component&apos;s
      share to be reused within one ClientHello; RFC 9846 section 4.3.8 still says each key share MUST be generated
      independently, and lets a server check that and abort. CI reads it from the client&apos;s own ClientHello
      ({client.id.startsWith("s2n") ? "s2n-tls, row 4.4g.25" : "rustls, row 4.4g.22"}).
      {client.id.startsWith("rustls") && (
        <> rustls 0.23.48 sent these two shares by default. From 0.23.49 its default key-share selector sends P-384
          beside the hybrid instead, so the X25519 share comes from the hybrid only with a selector that picks
          X25519MLKEM768 and X25519, set as <code>ClientConfig::kx_selector</code>.</>
      )}
    </li>
  );
}

/** What the button hands on: the client's lists, the group the HelloRetryRequest names, and both parties' names. */
export interface ChosenRetry { offer: RetryOffer; group: ListedGroupName; label: string }

/** Why the outcome cannot be run as a retried handshake, or null when it can. */
export function retryUnavailable(offer: ClientOffer, o: Outcome): string | null {
  if (o.kind !== "hello-retry") return "The outcome above is not a HelloRetryRequest";
  const cannot = retryCannotRun(offer, o.group);
  return cannot ? `The handshake cannot be run here: ${cannot}` : null;
}

export default function GroupChoicePanel({ onRetry }: { onRetry?: (r: ChosenRetry) => void }) {
  const narrow = useNarrowLayout();
  const [clientId, setClientId] = useState(CLIENT_CHOICES[0].id);
  const [serverId, setServerId] = useState("p384-x25519");
  const [policy, setPolicy] = useState<ServerPolicy>("client-order");
  const [retry, setRetry] = useState<Retry>("chosen");
  const client = CLIENT_CHOICES.find((c) => c.id === clientId)!;
  const server = SERVERS.find((s) => s.id === serverId)!;
  const askFor = retryGroup(client, retry);
  const outcome = choose(client, { groups: server.groups, policy, tuples: server.tuples }, askFor);
  // A label may shrink below its select's widest option (minWidth 0), so a narrow screen cuts the select, not the page.
  const label = { fontSize: 12, color: colors.textSec, display: "flex", gap: 4, alignItems: "center", flexWrap: "wrap",
    minWidth: 0, maxWidth: "100%" } as const;
  const cell = { padding: "4px 8px", borderBottom: `1px solid ${colors.border}`, fontSize: 12, color: colors.textSec,
    verticalAlign: "top" } as const;
  const head = { ...cell, color: colors.textPri, textAlign: "left" } as const;
  const color = outcome.kind === "server-hello" ? colors.success : outcome.kind === "hello-retry" ? colors.warn : colors.danger;

  return (
    <Panel title="Which group, and whether to ask again" style={{ marginBottom: 12 }}>
      <p style={{ fontSize: 12, color: colors.textSec, marginTop: 0 }}>
        A client lists the groups it supports in supported_groups, most preferred first (RFC 9846 section 4.3.7), and
        sends key shares for some of them (section 4.3.8). The server takes one group: if the client sent no share for
        it, the server answers with a HelloRetryRequest and the handshake costs another flight, and if no group overlaps
        it aborts (RFC 9846 sections 4.2.1 and 4.2.4). How a server picks is up to it: RFC 9846 section 4.3.8 says one that
        respects the client&apos;s preferences SHOULD pick from supported_groups first, and that picking by the key shares
        sent can give a less preferred group but saves the round trip. The clients are rustls 0.23.49&apos;s defaults, its
        aws-lc-rs provider with a key-share selector for the two shares 0.23.48 sent by default, s2n-tls 1.7.17 under
        two of its policies, and Go 1.27.5&apos;s crypto/tls with a default configuration, as their source lists them and
        as they write them (checklist rows 4.4g.20, 4.4g.22, 4.4g.25 and 4.4g.43); the servers are examples, and of
        the policies two are what servers do, OpenSSL 3.5&apos;s group tuples and Go 1.27.5&apos;s crypto/tls, each
        held in CI to a running server (rows 4.4g.42 and 4.4g.48). Nothing is sent.
      </p>
      <div style={{ display: "flex", gap: 12, flexWrap: "wrap", alignItems: "center" }}>
        <label style={label}>
          Client
          <select aria-label="Client" style={SELECT_STYLE} value={clientId} onChange={(e) => setClientId(e.target.value)}>
            {CLIENT_CHOICES.map((c) => <option key={c.id} value={c.id}>{SHORT_CLIENT[c.id]}</option>)}
          </select>
        </label>
        <label style={label}>
          Server&apos;s groups
          <select aria-label="Server's groups" style={SELECT_STYLE} value={serverId} onChange={(e) => setServerId(e.target.value)}>
            {SERVERS.map((s) => <option key={s.id} value={s.id}>{s.label}</option>)}
          </select>
        </label>
        <label style={label}>
          Server&apos;s policy
          <select aria-label="Server's policy" style={SELECT_STYLE} value={policy} onChange={(e) => setPolicy(e.target.value as ServerPolicy)}>
            {(Object.keys(SERVER_POLICIES) as ServerPolicy[]).map((p) => <option key={p} value={p}>{SHORT_POLICY[p]}</option>)}
          </select>
        </label>
        <label style={label}>
          A retry names
          <select aria-label="A retry names" style={SELECT_STYLE} value={retry} onChange={(e) => setRetry(e.target.value as Retry)}>
            {(Object.keys(RETRY) as Retry[]).map((r) => <option key={r} value={r}>{RETRY[r]}</option>)}
          </select>
        </label>
      </div>

      <ul style={{ fontSize: 12, color: colors.textSec, paddingLeft: 18 }}>
        <li>supported_groups: {groupsText(client.supportedGroups)}</li>
        <li>key_share: {groupsText(client.keyShares)}</li>
        <li>The server has: {groupsText(server.groups)}</li>
        <li>The client: {client.label}. Its lists come from {client.source}</li>
        <ReuseNote client={client} />
        <li>The server&apos;s policy: {SERVER_POLICIES[policy]}</li>
        {policy === "go-pq-share" && (
          <li>
            As processClientHello in Go 1.27.5&apos;s src/crypto/tls/handshake_server_tls13.go sorts them: Go ranks the
            groups it enables in its own order, X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM1024, then
            P-384, P-521, X25519 and P-256, whatever the order a configuration lists them in, and leaves out MLKEM768,
            which it does not have. So a post-quantum group the client sent no share for comes ahead of a classical one
            it did. CI holds this to Traefik v3.8.3, whose TLS is Go 1.27.5&apos;s (row 4.4g.48).
          </li>
        )}
      </ul>

      <p role="status" data-group-choice={outcome.kind} style={{ fontSize: 13, color: colors.textPri,
        borderLeft: `3px solid ${color}`, paddingLeft: 8 }}>
        {describeOutcome(outcome)}.
      </p>
      {onRetry && (() => {
        const unavailable = retryUnavailable(client, outcome);
        return (
          <p style={{ fontSize: 12, color: colors.textMute, display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
            <Button disabled={!!unavailable} title={unavailable ?? undefined}
                    onClick={() => outcome.kind === "hello-retry" && onRetry({ offer: { supportedGroups: client.supportedGroups, keyShares: client.keyShares },
                      group: outcome.group, label: `${SHORT_CLIENT[client.id]}, and a server with ${server.label}` })}>
              Run this retry with the lab&apos;s own keys
            </Button>
            <span>{unavailable ? `${unavailable}.` : "It runs in the section below: both ClientHellos, the HelloRetryRequest between them, and what changes in the transcript."}</span>
          </p>
        );
      })()}

      <ScrollRegion aria-label="Each policy, for this client and server">
        <table style={{ borderCollapse: "collapse", width: "100%", minWidth: narrow ? NARROW_TABLE_MIN_PX : undefined }}>
          <thead><tr>{["Server's policy", "Group", "Flights from the client", "Why"].map((h) => <th key={h} style={head}>{h}</th>)}</tr></thead>
          <tbody>
            {(Object.keys(SERVER_POLICIES) as ServerPolicy[]).map((p) => {
              const o = choose(client, { groups: server.groups, policy: p, tuples: server.tuples }, askFor);
              return (
                <tr key={p}>
                  <td style={cell}>{SERVER_POLICIES[p]}</td>
                  <td style={cell}>{o.kind === "abort" ? "—" : o.group}</td>
                  <td style={cell}>{o.kind === "abort" ? `aborted (${o.alert})` : o.flights}</td>
                  <td style={{ ...cell, wordBreak: "break-word" }}>{o.why}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </ScrollRegion>
      <p style={{ fontSize: 12, color: colors.textMute, marginBottom: 0 }}>
        Mozilla wrote on 2026-12-03 that Firefox will keep preferring X25519MLKEM768 and put P-384 ahead of X25519 and
        P-256 where the hybrid is not available; it did not list the key shares Firefox will send, so Firefox is not one of
        the clients here. rustls 0.23.48 (2026-12-03) made the same change to its default groups, and from 0.23.49
        (2026-12-11) its client also sends a P-384 share beside the hybrid, where it sent the hybrid&apos;s X25519 part: a
        server without the hybrid that takes P-384 then answers at once. The ClientHellos it writes carry both lists.
        Go&apos;s crypto/tls did the same in 1.26.12 and 1.27.5 (the Go blog, 2026-12-17): P-384 and P-521 ahead of
        X25519 and P-256, and only X25519MLKEM768 and P-384 shares from a TLS 1.3 client.
      </p>
    </Panel>
  );
}
