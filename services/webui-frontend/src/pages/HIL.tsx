import { useState } from "react";
import Button from "../components/Button";
import FlowFigureSvg from "../components/FlowFigureSvg";
import ScrollRegion from "../components/ScrollRegion";
import { T } from "../components/archParts";
import { colors } from "../lib/commonStyles";
import { hilFlow } from "../lib/figures/flowFigures";
import { FIGURE_MIN_PX } from "../lib/layout";

/**
 * For a token with no break point in it. At a 320px viewport the KMS_URL
 * template below (one 293px run of characters) stuck out of its list item and
 * scrolled the page sideways by 29px (measured 2026-09-26). `anywhere` lets
 * it break only when it cannot fit on a line of its own, so wherever it fits,
 * which is every width from 375px up, it renders exactly as before.
 */
const UNBREAKABLE_TOKEN: React.CSSProperties = { overflowWrap: "anywhere" };

const HIL_LINES = {
  stack: { "Site A:Key management Entity (KME)": "bb84-kme-a, simulates BB84", "Site B:Key management Entity (KME)": "bb84-kme-b, simulates BB84" },
  devices: { "Site A:Key management Entity (KME)": "the vendor's key management", "Site B:Key management Entity (KME)": "the vendor's key management", "Site A:QKDE #1": "the vendor's device", "Site B:QKDE #1": "the vendor's device" },
} as const;

/** What stands where: ETSI GS QKD 014, Fig. 1, for the stack as it ships and with devices in it. */
function Wiring() {
  const [devices, setDevices] = useState(false);
  const sae = { "Site A:Secure Application Entity (SAE)": "Alice: arnika and WireGuard", "Site B:Secure Application Entity (SAE)": "Bob: arnika and WireGuard" };
  return (
    <>
      <div role="group" aria-label="What the figure shows" style={{ display: "flex", gap: 8, flexWrap: "wrap", margin: "12px 0 8px" }}>
        <Button size="sm" variant={devices ? "secondary" : "primary"} aria-pressed={!devices} onClick={() => setDevices(false)}>The stack as it ships</Button>
        <Button size="sm" variant={devices ? "primary" : "secondary"} aria-pressed={devices} onClick={() => setDevices(true)}>With a vendor&apos;s devices</Button>
      </div>
      <ScrollRegion aria-label="The wiring, drawn">
        <div style={{ maxWidth: 940, minWidth: FIGURE_MIN_PX }}>
          <FlowFigureSvg id="hil-wiring-svg" figure={hilFlow(devices)} lights={[]} playing={false} lines={{ ...sae, ...HIL_LINES[devices ? "devices" : "stack"] }}
                         caption={devices ? "The wiring with devices: described here, not tested" : "The stack as it ships: BB84 is simulated, there is no QKD device"}
                         label={`Two sites, each with an application above its key management entity${devices ? " and a vendor's QKD device below it, joined by a QKD link" : "; no QKD device"}. A third site, a trusted node's far side, is not used.`}
                         over={<>{[135, 470, 805].map((x) => <g key={x}><T x={x} y={148} size={12} colour={colors.textPri}>Key delivery API</T><T x={x} y={422} size={12}>Trusted Node (TN)</T></g>)}
                           {[135, 470].map((x) => <T key={x} x={x} y={164} size={11.5}>{devices ? "HTTPS, both sides authenticated" : "plain HTTP"}</T>)}<T x={805} y={164} size={11.5}>not used here</T>{!devices && <><T x={302.5} y={246} size={11.5}>new keys,</T><T x={302.5} y={260} size={11.5}>over HTTP</T></>}
                           {[135, 470, 805].map((x) => <g key={x} data-mark="more"><T x={x} y={331} size={14}>…</T></g>)}</>}>
            {[5, 340, 675].map((x) => <rect key={x} data-mark="Trusted Node (TN)" x={x + 6} y={196} width={248} height={232} rx={5} fill="none" stroke={colors.borderLt} strokeWidth={1.2} />)}
          </FlowFigureSvg>
        </div>
      </ScrollRegion>
      <p style={{ color: "#9aa9d8", maxWidth: 760, fontSize: 13 }}>
        Fig. 1 of <a href="https://www.etsi.org/deliver/etsi_gs/QKD/001_099/014/01.01.01_60/gs_qkd014v010101p.pdf" target="_blank" rel="noreferrer" style={{ color: colors.accent }}>ETSI GS QKD 014</a>, redrawn. Dashed
        parts are in the standard&apos;s figure and not in the stack. QKDE is a QKD entity, the device at one end of a QKD link.
      </p>
    </>
  );
}

/**
 * Hardware-In-The-Loop bridge — documents how to wire a real ETSI 014 KMS
 * into the same arnika pipeline by pointing `KMS_URL` at its KME endpoint.
 *
 * No live UI control here because real-hardware connection requires per-site
 * mTLS material and physical access; this page acts as the operator's checklist.
 *
 * Every vendor name below was checked against the vendor's own product page on
 * 2026-08-22. The list previously read "Reported interoperable devices" and
 * named "Toshiba MUSE Q-KMS" and "Thinkquantum TQ-KME" -- neither product
 * exists under those names -- and credited ThinkQuantum with ETSI 020, which is
 * ID Quantique's profile, not theirs. Nothing here has been tested against this
 * PoC, so the heading no longer claims it was.
 */
export default function HIL() {
  return (
    <div>
      <h2 style={{ marginTop: 0 }}>Hardware-In-The-Loop (HIL) Bridge</h2>
      <p style={{ color: "#9aa9d8", maxWidth: 760 }}>
        <code>arnika</code> reads its keys over the REST API of ETSI GS QKD 014, so it can read them from a real device&apos;s
        key management instead of the simulated KMEs. No device has been attached to this stack: these are the steps, not a report.
      </p>
      <Wiring />

      <ol style={{ color: "#cbd6f5", lineHeight: 1.7, maxWidth: 760 }}>
        <li>Expose the key-management endpoint on a management network reachable
            from the <code>alice</code> node. On most platforms this is a
            separate KMS rather than the QKD appliance itself — see the table
            below.</li>
        <li>Set <code style={UNBREAKABLE_TOKEN}>KMS_URL=https://&lt;device&gt;/api/v1/keys/&lt;the other site&apos;s SAE ID&gt;</code>{" "}
            for <code>alice</code>, and the same for <code>bob</code> with his device, in{" "}
            <code>docker-compose.yml</code>. The file names the simulated KMEs there, so the variable in{" "}
            <code>.env</code> has no effect.</li>
        <li>Give <code>arnika</code> its certificates. The standard (clause 5.1) has the application and the KME authenticate each
            other over HTTPS. arnika reads the paths from <code>CERTIFICATE</code>, <code>PRIVATE_KEY</code> and{" "}
            <code>CA_CERTIFICATE</code>, all three or none. <b>mTLS is not implemented in this stack</b>: it sets none of
            them, it mounts no certificates, and its simulated KMEs speak plain HTTP. So add the three variables and a volume
            for both nodes in <code>docker-compose.yml</code>.</li>
        <li>Run <code>docker compose up -d alice bob</code> so{" "}
            <code>arnika</code> picks up the new endpoint; <code>restart</code> keeps the old one.</li>
        <li>Confirm success with <code>docker logs alice 2&gt;&amp;1 | grep "PSK configured"</code> —
            you should see hardware-sourced PSK rotations.</li>
      </ol>

      <h3 style={{ marginTop: 24 }}>Platforms documenting an ETSI GS QKD 014 interface</h3>
      <p style={{ color: "#9aa9d8", maxWidth: 760, marginTop: 0 }}>
        Taken from each vendor's own product documentation, checked 2026-08-22.
        <b> None of these has been tested against this PoC</b> — they are listed
        because they publish an ETSI 014 REST interface, which the steps above need.
      </p>
      <ul style={{ color: "#cbd6f5", lineHeight: 1.7, maxWidth: 760 }}>
        <li><b>ID Quantique</b> XG series (Cerberis XG / XGR, Clavis XG / XGR).
            The ETSI interface is exposed by the <b>Clarion KX</b> key-management
            layer, not by the QKD appliance, so <code>KMS_URL</code> points at
            Clarion KX. IDQ lists ETSI 014 and 020 there. Note that the Cerberis
            XG and XGR product pages currently carry a "no longer available for
            purchase" banner.</li>
        <li><b>Toshiba</b> Quantum Key Management System (Q-KMS) — "REST-based
            key delivery API, compliant with ETSI GS QKD 014". It is the default
            interface; there is no compatibility mode to enable.</li>
        <li><b>ThinkQuantum</b> QUKY (QUKY-TX / QUKY-RX) — the integrated key
            management system documents <b>ETSI 014 and ETSI 004</b>.</li>
      </ul>

      <h3 style={{ marginTop: 24 }}>Out of scope / caveats</h3>
      <ul style={{ color: "#cbd6f5", lineHeight: 1.7 }}>
        <li>Vendor-specific drivers (USB / serial) are not implemented in this PoC.</li>
        <li>Xanadu's photonic quantum cloud was <b>decommissioned on
            2026-01-16</b> and the Strawberry Fields SDK archived the same day —
            that is the commit this repository pins the submodule to. It was a
            continuous-variable <i>quantum computing</i> service (X8, Borealis);
            this line previously called it a "CV-QKD backend", but Xanadu never
            offered QKD, and the string "QKD" does not occur anywhere in the
            Strawberry Fields tree. Local CV-QKD simulation (GG02) is unaffected
            and remains available.</li>
        <li>Proprietary key-management APIs (HSM-backed, etc.) need bespoke adapters.</li>
      </ul>
    </div>
  );
}
