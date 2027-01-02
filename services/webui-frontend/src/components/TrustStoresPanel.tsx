import ExportToolbar from "./ExportToolbar";
import PairsTable, { TONE } from "./PairsTable";
import Panel from "./Panel";
import ScrollRegion from "./ScrollRegion";
import { colors } from "../lib/commonStyles";
import { BROWSERS, count, countWord, KINDS, STOP, STORES, TRUST, WEAK, type Kind } from "../lib/tls/trustStores";

const SVG_ID = "tls-trust-stores";
const text = { fontSize: 12, color: colors.textSec, lineHeight: 1.6, margin: "0 0 8px" } as const, link = { color: colors.accent } as const;
const day = (d: string) => new Date(d).toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "UTC" });
const columns = Object.keys(KINDS) as Kind[], held = STORES.map((n) => WEAK.filter((w) => w.in.includes(n)).length), few = Math.min(...held), most = Math.max(...held), WORDS = ["no", "one", "two", "three", "four"];
const LEFT = 20, W = 860, ROW = 44, TOP = 34, H = TOP + WEAK.length * ROW + 44, from = Date.parse("2027-01-01"), to = Date.parse("2043-06-01");
const at = (d: string) => LEFT + ((Date.parse(d) - from) / (to - from)) * (W - LEFT - 20), stop = at(STOP);
/** The authorities that not every browser's maker lists, each with who does. */
const partly = WEAK.filter((w) => !BROWSERS.every((n) => w.in.includes(n))).map((w) => `${w.name} is on ${BROWSERS.filter((n) => w.in.includes(n)).join(" and ") || "none"} alone`);
const said = (w: (typeof WEAK)[number]) => `${w.name} (${w.owner}): on ${w.in.length} of ${STORES.length} lists, ends on ${day(w.until)}`;
const row = (n: string) => (TRUST.stores[n].version ? `${n}: ${TRUST.stores[n].version}` : n), storeOf = (r: string) => STORES.find((n) => row(n) === r)!;

/** `/tls`, tab "Linux as shipped": how many authorities with a key of ECDSA P-256 the shipped lists still trust, and until when (checklist row 4.4m.10). */
export default function TrustStoresPanel() {
  return (
    <Panel title="Whom do they trust? Authorities with P-256" style={{ marginBottom: 12 }}>
      <p style={text}>
        A client takes a server&apos;s certificate if its chain ends at an authority on the client&apos;s own list. In December 2026 the makers of Chrome, Edge and Firefox announced that from {day(STOP)} they take ECDSA P-256 in the keys of public authorities no more
        (<a href="https://blog.google/security/keeping-https-connections-safe-in-chrome/" target="_blank" rel="noreferrer" style={link}>Google</a>). Apple blocks such authorities on the same day, and Windows is to drop them on 23 February
        (<a href="https://github.com/TrustedRootProgram/Program-Requirements/blob/main/Announcements.md" target="_blank" rel="noreferrer" style={link}>Microsoft</a>). The lists that Linux systems and language runtimes ship have a pace of their own.
        A record of the lists, not a simulation: read on {day(TRUST.measured)}. A job reads them again every week, so that this project hears when such an authority goes.
      </p>
      <p data-testid="trust-stores" style={{ ...text, fontSize: 13, color: colors.textPri, borderLeft: `4px solid ${TONE[most ? "weak" : "good"]}`, paddingLeft: 10 }}>
        <b>{few ? "Every list" : `${held.filter((n) => n).length} of ${STORES.length} lists`} had {few === most || !few ? WORDS[most] : `${WORDS[few]} or ${WORDS[most]}`} authorities with P-256.</b> The first of them ends in {WEAK.map((w) => w.until.slice(0, 4)).sort()[0]}.
        {STORES.some((n) => count(n, "post-quantum")) ? "" : " No list had an authority with a post-quantum key."}
      </p>
      <ScrollRegion aria-label="Until when the authorities with P-256 are valid">
        <svg id={SVG_ID} viewBox={`0 0 ${W} ${H}`} role="img" aria-label={`Authorities with a key of ECDSA P-256. ${WEAK.map(said).join(". ")}. The browsers announced the end for ${day(STOP)}.`} style={{ width: "100%", minWidth: 640, display: "block" }}>
          <rect width={W} height={H} fill={colors.panelBg} />
          {WEAK.map((w, i) => { const y = TOP + i * ROW; return (
            <g key={w.name} data-authority={w.name}>
              <text x={stop + 6} y={y + 11} fontSize={12} fill={colors.textPri}>{said(w)}</text>
              <rect x={LEFT} y={y + 18} width={stop - LEFT} height={12} fill={colors.success} />
              <rect x={stop} y={y + 18} width={at(w.until) - stop} height={12} fill={colors.warn} />
            </g>); })}
          <line x1={stop} x2={stop} y1={18} y2={H - 40} stroke={colors.danger} strokeWidth={2} strokeDasharray="5 4" />
          <text x={stop + 6} y={16} fontSize={12} fill={colors.textPri}>{day(STOP)}: the announced end in Chrome, Edge and Firefox</text>
          {[2027, 2030, 2035, 2040].map((x) => <text key={x} x={at(`${x}-01-01`)} y={H - 25} fontSize={12} fill={colors.textSec}>{x}</text>)}
          <text x={LEFT} y={H - 7} fontSize={12} fill={colors.textSec}>Read from the lists as shipped on {day(TRUST.measured)}, not a simulation. A bar ends where the authority&apos;s certificate does.</text>
        </svg>
      </ScrollRegion>
      <p style={{ ...text, margin: "6px 0 8px" }}>{([["trusted by a browser and by the shipped software", colors.success], ["trusted by the shipped software alone, until an update removes the authority", colors.warn]] as const).map(([name, colour]) => <span key={name} style={{ marginRight: 14, display: "inline-block" }}><span aria-hidden style={{ display: "inline-block", width: 18, height: 8, background: colour, marginRight: 6 }} />{name}</span>)}{partly.length ? ` Of the browsers' lists, ${partly.join("; ")}.` : ""}</p>
      <PairsTable label="Every list of trusted authorities" caption="How many certificates of authorities each list has, by the kind of their key. Mozilla, Chrome's makers and Microsoft publish theirs; Microsoft's is for Windows and Edge, and has one authority of the figure twice." corner="List, and its version" rows={STORES.map(row)} columns={columns} word={(r, k) => countWord(storeOf(r), k)} minCell={76} />
      <ul style={{ ...text, paddingLeft: 18 }}>
        <li><b>What can happen.</b> If a public authority in a site&apos;s chain has P-256, the site can from then on open with curl, Java or Node.js and not in a browser. A test with curl then says nothing about the browser. Certificates below such an authority should soon run out, as Apple&apos;s rules forbid new ones from 15 January 2027;
          the trust in the authority stays on the lists.</li>
        <li><b>Not the roots alone.</b> Chrome looks at every authority of the chain. One with P-256 below a root with P-384 or RSA is to be refused too. No list here shows it, and a program that trusts the root goes on taking it. Of the 13,116 sites that answered a study on 14 December 2026, 3,307 had an
          authority with P-256 in their chain (<a href="https://arxiv.org/abs/2612.25886" target="_blank" rel="noreferrer" style={link}>arXiv:2612.25886</a>, a preprint).</li>
        <li><b>Your own chain.</b> This prints who signed each certificate that a server sends, and its key: <code>openssl s_client -connect NAME:443 -servername NAME -showcerts &lt;/dev/null 2&gt;/dev/null | openssl storeutl -noout -text -certs /dev/stdin 2&gt;/dev/null | grep -E &quot;Issuer:|Subject:|ASN1 OID|Public-Key&quot;</code>
          {" "}The first certificate is the server&apos;s own, and prime256v1 is P-256. The root is often not sent: compare the last issuer with the names above. Nothing printed means no connection.</li>
        <li><b>The server&apos;s own key.</b> It is not part of this change. Microsoft advises to move it off P-256 too.</li>
        <li><b>Whose list.</b> Java here is Eclipse Temurin&apos;s, and Node.js, Bun and Deno are their makers&apos;. Bun adds the system&apos;s list to its own. Go, Erlang/OTP, curl and Python&apos;s own ssl take the system&apos;s, and so do the Node.js of Debian 13 and the OpenJDK of RHEL 10. The package certifi, which requests uses, brings one along.
          An authority of your own is on none of them; Google says that Chrome goes on taking P-256 from such.</li>
        <li><b>Limits.</b> Official container images, with the system&apos;s package of authorities where the image has none. A browser may hold more rules than its list: Chrome 153 and later take e-Szigno Root CA 2017 only for certificates that were logged by 30 September 2026. The lists of macOS and phones are not here.</li>
      </ul>
      <ExportToolbar name="tls-trust-stores" animated={false} pngTargetSelector={`#${SVG_ID}`} jsonProvider={() => ({ model: "read from the lists, not a simulation", browsers_announced_end: STOP, ...TRUST })}
                     csvProvider={() => STORES.map((n) => ({ list: n, version: TRUST.stores[n].version, ...Object.fromEntries(columns.map((k) => [k, count(n, k)])), "with P-256": WEAK.filter((w) => w.in.includes(n)).map((w) => w.name).join("; ") }))} />
    </Panel>
  );
}
