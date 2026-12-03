import { useNarrowLayout } from "../lib/layout";
import { colors } from "../lib/commonStyles";
import { MEDIA_TYPE, inventoryRows, stamped, type Cbom } from "../lib/cbom/cbom";
import { downloadTextAs } from "../lib/exporters";
import Button from "./Button";
import Panel from "./Panel";
import ScrollRegion from "./ScrollRegion";

/**
 * What a lab page made, as a CycloneDX 1.7 CBOM (src/lib/cbom/cbom.ts): its
 * algorithms as an inventory lists them, and a button that saves the BOM as JSON,
 * with a new serial number and the time it was saved.
 *
 * `bom` is undefined when there is nothing to describe (a handshake that stopped);
 * `why` then says so, and the button is disabled.
 */
export interface CbomPanelProps {
  /** "the chain" or "the handshake": what the button saves. */
  what: string;
  /** The file name's stem. */
  file: string;
  bom: Cbom | undefined;
  why?: string;
}

const NARROW_TABLE_MIN_PX = 560;

export default function CbomPanel({ what, file, bom, why }: CbomPanelProps) {
  const narrow = useNarrowLayout();
  const rows = bom ? inventoryRows(bom) : [];
  const count = (t: string) => bom?.components.filter((c) => c.cryptoProperties?.assetType === t).length ?? 0;
  const protocols = bom?.components.filter((c) => c.cryptoProperties?.assetType === "protocol").map((c) => c.name) ?? [];
  const cell = { padding: "3px 8px", borderBottom: `1px solid ${colors.border}`, verticalAlign: "top" as const };
  const head = { ...cell, textAlign: "left" as const, color: colors.textPri };
  const save = () => {
    if (bom) downloadTextAs(file, "cdx.json", `${JSON.stringify(stamped(bom), null, 2)}\n`, MEDIA_TYPE);
  };
  return (
    <Panel title={`${what[0].toUpperCase()}${what.slice(1)} as a CBOM (CycloneDX 1.7)`} style={{ marginBottom: 12 }}>
      <p style={{ fontSize: 12, color: colors.textSec, marginTop: 0 }}>
        A Cryptography Bill of Materials of {what}: each algorithm, named as the CycloneDX Cryptography Registry
        names it{count("certificate") ? `, the ${count("certificate")} certificates and their public keys` : ""}
        {protocols.length ? `, ${protocols.includes("TLS 1.3") ? "the TLS 1.3 protocol with its cipher suite"
          : `the ${protocols.join(" and ")} exchange${protocols.length > 1 ? "s as protocols" : " as a protocol"}`}` : ""}, and the libraries that
        implement each one in this tab. No private key, seed or secret is in it: a public key appears as its
        identifier and SHA-256 fingerprint.
        {count("certificate") ? <> A certificate is identified by its issuer and serial number and carries
          no fingerprint: CycloneDX 1.7 defines one over the certificate without its signature, which is not what{" "}
          <code>openssl x509 -fingerprint</code> computes, and which bytes it covers is still open for CycloneDX 2.0.</> : null}
        {" "}The NIST category is the one FIPS 204 or FIPS 203 gives the parameter set; CycloneDX&apos;s 0, for
        none of the categories met, is given to RSA, ECDSA, EdDSA and X25519, and the rest carry none. The
        CBOMs these pages make are checked against the CycloneDX 1.7.2 JSON schema and its registry by this
        repository&apos;s tests, not on this page.
      </p>
      {bom ? (
        <ScrollRegion aria-label="Algorithms in the CBOM" style={{ marginBottom: 8 }}>
          <table style={{ borderCollapse: "collapse", fontSize: 12, color: colors.textSec, width: "100%",
                          minWidth: narrow ? NARROW_TABLE_MIN_PX : undefined }}>
            <caption style={{ textAlign: "left", color: colors.textPri, padding: "4px 8px" }}>
              {rows.length} algorithms
            </caption>
            <thead>
              <tr>{["Algorithm", "Primitive", "NIST category", "Done in this tab", "Implemented by"].map((h) => <th key={h} style={head}>{h}</th>)}</tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.name}>
                  <td style={{ ...cell, wordBreak: "break-word" }}>{r.name}</td>
                  <td style={cell}>{r.primitive}</td>
                  <td style={cell}>{r.category ?? "—"}</td>
                  <td style={cell}>{r.functions.length ? r.functions.join(", ") : "nothing"}</td>
                  <td style={cell}>{r.implementedBy.length ? r.implementedBy.join("; ") : "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </ScrollRegion>
      ) : (
        <p style={{ fontSize: 12, color: colors.warn }}>{why}</p>
      )}
      <Button variant="ghost" onClick={save} disabled={!bom} title={bom ? undefined : why}>
        Save {what} as a CycloneDX CBOM
      </Button>
    </Panel>
  );
}
