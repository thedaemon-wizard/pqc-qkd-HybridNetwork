import { useMemo, useState } from "react";
import { Link } from "react-router";
import Panel from "./Panel";
import ScrollRegion from "./ScrollRegion";
import { cell, colors } from "../lib/commonStyles";
import type { TopologyPreset } from "../lib/sim/protocolLab/publishedNetworks";
import {
  RELAY_SCHEMES, chainOf, combine, fewestReaders, held, readsAlone, relayOf, relayedPairs, type RelayScheme,
} from "../lib/sim/protocolLab/relayKnowledge";

/**
 * /protocol-lab's "Who can read a relayed key?": on the network shown above, which relays can compute the key two
 * distant nodes share, for each relay scheme, and for the nodes the reader says are taken over. The answers are
 * lib/sim/protocolLab/relayKnowledge.ts's; checklist rows 4.4c.33 to 4.4c.35. Nothing is fetched.
 */
const text = { fontSize: 12, color: colors.textSec, lineHeight: 1.5 };
const head = { ...cell, textAlign: "left" as const, color: colors.textPri };
const row = { ...text, display: "flex", gap: 6, alignItems: "center", flexWrap: "wrap" as const, marginBottom: 8 };
const CHAINS = [4, 5, 6];
const list = (names: string[]) => (names.length ? names.join(", ") : "none");

export default function RelayTrustSection({ preset, narrow }: { preset: TopologyPreset; narrow: boolean }) {
  const pairs = useMemo(() => relayedPairs({
    nodes: preset.nodes.map((n) => n.id), links: preset.links.filter((l) => l.kind === "qkd"),
  }), [preset]);
  // Start on a pair whose key can be split, where there is one: only there do all the schemes apply.
  const [at, setAt] = useState(() => Math.max(0, pairs.findIndex((p) => p.routes.length > 1)));
  const [scheme, setScheme] = useState<RelayScheme>("random-hop");
  const [taken, setTaken] = useState<string[]>([]);
  const [ciphertexts, setCiphertexts] = useState(false);
  const [broken, setBroken] = useState(false);
  const split = pairs.filter((p) => p.routes.length > 1).length;
  const pair = pairs[at] ?? (pairs.length ? chainOf(CHAINS[at - pairs.length]) : undefined);

  const answer = () => {
    const relay = relayOf(scheme, pair.routes);
    const nodes = [...relay.knows.keys()], chosen = taken.filter((n) => nodes.includes(n));
    const way = combine(held(relay, chosen, ciphertexts, broken), relay.key);
    const who = [...chosen, ...(ciphertexts ? ["the ciphertexts"] : []), ...(broken && relay.mlkem.length ? ["a broken ML-KEM"] : [])].join(" + ");
    return { nodes, way, who, key: relay.variables.filter((_, i) => relay.key & (1 << i)).join(" \u2295 ") };
  };
  const now = pair ? answer() : null;

  return (
    <Panel title="Who can read a relayed key? (a simulation in your browser)" style={{ marginBottom: 12 }}>
      <div role="note" style={{ border: `1px solid ${colors.warn}`, background: colors.panelDark, color: colors.textPri,
                                 borderRadius: 8, padding: "10px 12px", fontSize: 13, marginBottom: 10, lineHeight: 1.5 }}>
        <b>Simulation in your browser.</b> Two nodes with no quantum link of their own get a shared key by relay, and the
        relays have to be trusted. How far depends on how the key is relayed. Choose two nodes of the network above, a
        relay scheme and the nodes an attacker has taken over: the page works out whether what they hold is enough to
        compute the key. It models reading only, on this network&apos;s published layout; it says nothing about the
        operators&apos; own systems.
      </div>
      {!pair || !now ? (
        <p style={text}>Every two nodes of this network have a link of their own, so no key needs a relay. Choose another network above.</p>
      ) : (
        <>
          <p style={text}>
            {pairs.length} {pairs.length === 1 ? "pair" : "pairs"} of this network&apos;s nodes {pairs.length === 1 ? "has" : "have"} no
            link of {pairs.length === 1 ? "its" : "their"} own. {split === 0
              ? "None has two routes that share no relay, so no key here can be split over separate routes."
              : `${split} of them ${split === 1 ? "has" : "have"} two routes that share no relay; only there can a key be split over separate routes.`}{" "}
            The last two ways in the table need only one route. Three longer chains, which are not part of the network, are at the end of the list.
          </p>
          <label style={row}>
            Two nodes that need a relay
            <select aria-label="Two nodes that need a relay" value={at} onChange={(e) => { setAt(Number(e.target.value)); setTaken([]); }} style={narrow ? { width: "100%", minWidth: 0 } : undefined}>
              {pairs.map((p, i) => (
                <option key={`${p.from}|${p.to}`} value={i}>{p.from} and {p.to} ({p.routes.length} separate {p.routes.length === 1 ? "route" : "routes"})</option>
              ))}
              <optgroup label="Not part of this network">{CHAINS.map((n, i) => <option key={n} value={pairs.length + i}>the ends of a chain of {n} relays</option>)}</optgroup>
            </select>
          </label>
          <ul style={{ ...text, margin: "0 0 8px 0", paddingLeft: 16 }}>
            {pair.routes.map((r) => <li key={r.join()} style={{ overflowWrap: "anywhere" }}>{r.join(" \u2013 ")}</li>)}
          </ul>
          <ScrollRegion aria-label="Which relays can compute the key, by relay scheme">
            <table data-relay-trust style={{ borderCollapse: "collapse", ...text, width: "100%", minWidth: narrow ? 560 : undefined }}>
              <thead>
                <tr>{["How the key is relayed", "Relays that can compute it alone", "The fewest that can, with the ciphertexts between key managers", "Source"]
                  .map((h) => <th key={h} style={head}>{h}</th>)}</tr>
              </thead>
              <tbody>
                {RELAY_SCHEMES.map((s) => {
                  const none = s.id === "split" && pair.routes.length < 2, relay = relayOf(s.id, pair.routes);
                  return (
                    <tr key={s.id} data-row={s.id}>
                      <td style={cell}>{s.name}</td>
                      {none ? <td style={cell} colSpan={2}>not possible: these two nodes have no second separate route</td> : (
                        <><td style={cell}>{list(readsAlone(relay, false, broken))}</td>
                          <td style={cell}>{fewestReaders(relay, broken).map((set) => set.join(" + ")).join(" or ") || "none, even all together"}</td></>
                      )}
                      <td style={cell}>{s.source}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </ScrollRegion>
          <label style={{ ...row, marginTop: 10 }}>
            How the key is relayed
            <select aria-label="How the key is relayed" value={scheme} onChange={(e) => setScheme(e.target.value as RelayScheme)} style={narrow ? { width: "100%", minWidth: 0 } : undefined}>
              {RELAY_SCHEMES.map((s) => <option key={s.id} value={s.id} disabled={s.id === "split" && pair.routes.length < 2}>{s.name}</option>)}
            </select>
          </label>
          <fieldset style={{ ...row, border: `1px solid ${colors.border}`, borderRadius: 6, padding: "6px 10px", minWidth: 0, gap: 14 }}>
            <legend style={{ color: colors.textPri }}>What the attacker has</legend>
            {now.nodes.map((n) => (
              <label key={n} style={{ display: "inline-flex", gap: 6, alignItems: "center", minHeight: 24 }}>
                <input type="checkbox" checked={taken.includes(n)}
                       onChange={(e) => setTaken((t) => (e.target.checked ? [...t, n] : t.filter((x) => x !== n)))} />
                {n}
              </label>
            ))}
            <label style={{ display: "inline-flex", gap: 6, alignItems: "center", minHeight: 24 }}>
              <input type="checkbox" checked={ciphertexts} onChange={(e) => setCiphertexts(e.target.checked)} />
              the ciphertexts between key managers
            </label>
            <label style={{ display: "inline-flex", gap: 6, alignItems: "center", minHeight: 24 }}>
              <input type="checkbox" checked={broken} onChange={(e) => setBroken(e.target.checked)} />
              ML-KEM is broken later
            </label>
          </fieldset>
          <p role="status" data-relay-answer={now.way ? "readable" : "unknown"}
             style={{ ...text, fontSize: 13, color: now.way ? colors.danger : colors.success, overflowWrap: "anywhere" }}>
            {now.way
              ? <>{now.who} can compute the key {now.key}{now.way.length > 1 || now.way[0].text !== now.key ? <>: {now.way.map((t) => (t.text.includes("\u2295") ? `(${t.text})` : t.text)).join(" \u2295 ")}</> : " and holds it as it is"}.</>
              : now.who ? <>{now.who} cannot compute the key {now.key}: no combination of what is held gives it, so it is as unknown as before.</>
                : <>With nothing taken over, only the two ends can compute the key {now.key}. Tick what the attacker has.</>}
          </p>
          <ul style={{ ...text, margin: "6px 0 0 0", paddingLeft: 16 }}>
            <li>Hop by hop, every relay has the key in the clear. The two XOR schemes keep it out of the later relays, but the
              first relay still holds the first link&apos;s key, which is the key, and any relay can compute it from the
              ciphertexts. They reduce where the key appears; they do not remove the trust in the relays.</li>
            <li>Split over separate routes, one node on every route is needed. That holds only if the operator really uses
              separate routes, and the two ends are still trusted.</li>
            <li>Under a post-quantum layer, the two ends also agree a secret P with ML-KEM and the relays carry R &oplus; P. If
              ML-KEM is broken later, one relay that recorded all of it can read R.</li>
            <li>Past the neighbouring relay, each node also shares a key with the node after the next, by twin-field or
              measurement-device-independent (MDI) QKD; the relay between only measures and does not learn that key. Even with
              every message between the nodes overheard, no relay can read the key alone. Two that work together can when they are
              neighbours, and where a route has four relays or more also when they stand an odd number of places apart, as the
              first and the fourth do. The paper&apos;s condition names neighbours alone. That would hold if each message were
              also encrypted with a key of its own link (both worked out here, for every two of up to ten relays).</li>
            <li>The papers on the six networks describe neither of these two ways of relaying a key. The second needs a
              measuring station between the two ends of each such key, which they do not describe either. Thuringia&apos;s
              authors put end-to-end post-quantum cryptography over hop-by-hop QKD for the data itself (arXiv:2608.18869).</li>
            <li>If such a key is the external PSK of a TLS 1.3 connection with a hybrid key exchange (<Link to="/tls?tab=psk">/tls</Link>
              {" "}models one), a relay that read it cannot decrypt a recorded session: the session&apos;s keys also need the
              ML-KEM and X25519 secrets. But the PSK is what authenticates the two ends there, so the relay can pretend to be
              one of them (RFC 9257 section 4).</li>
          </ul>
          <div style={{ ...text, color: colors.textMute, marginTop: 6 }}>
            Sources: ITU-T Y.3803 (12/2020) clause 9, Figures 5 to 8, for the four relay schemes; Salvail et al.,
            arXiv:0904.4072, for the split over separate routes; ITU-T Technical Report XSTR.hyb-qsafe (06/2026) clauses 7.2 and
            8.3, which is informative, for the post-quantum layer; Chaudhary et al., arXiv:2411.17547v4 (27 March 2026, a
            preprint), its first scheme, for the keys shared past a relay; ANSSI, BSI, NLNCSA and the Swedish NCSA, Position Paper on
            Quantum Key Distribution (January 2024), for why this matters: over long distances fibre QKD needs trusted nodes,
            so end-to-end security &quot;cannot be achieved&quot;. The link keys are taken as independent and perfect, and a
            node that changes what it relays is not modelled. Nothing here claims to follow a Recommendation.
          </div>
        </>
      )}
    </Panel>
  );
}
