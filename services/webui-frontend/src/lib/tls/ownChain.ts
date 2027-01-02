import { basicConstraints, nameText, readCertificate, subjectAltNames, type Certificate } from "../pki/x509";
import { EC_OID, OID, TRAD_OID } from "../pki/oids";
import { decode, equalBytes, expect, readInteger, readOid, TAG } from "../pki/der";
import { WEAK } from "./trustStores";

/**
 * The certificates that somebody's own server sends, read in the browser: whether an authority in the chain has a key of ECDSA P-256, which Chrome, Edge,
 * Firefox and Apple are to take no more from 15 March 2027 (checklist row 4.4m.11). Names are compared and no signature is checked: who has the chain wants
 * to know whom it names, and not whether it is genuine.
 */
export interface Link { name: string; signedBy: string; key: string; p256: boolean; authority: boolean; selfSigned: boolean; ends: string }
export interface Reading {
  links: Link[];
  /** Why nothing is read, or what stands in the way of a clear answer. */
  refused?: string;
  tone: "good" | "weak" | "bad" | "none";
  says: string[];
}

const CURVES: Record<string, string> = { [EC_OID["P-256"]]: "ECDSA P-256", [EC_OID["P-384"]]: "ECDSA P-384", [EC_OID["P-521"]]: "ECDSA P-521" };
const KEYS: Record<string, string> = { "2.16.840.1.101.3.4.3.17": "ML-DSA-44", "2.16.840.1.101.3.4.3.18": "ML-DSA-65", "2.16.840.1.101.3.4.3.19": "ML-DSA-87", [TRAD_OID.ed25519]: "Ed25519", [TRAD_OID.rsassaPss]: "RSA for PSS alone" };
const MOST = 20;
/**
 * A private key in the forms in which one is copied: the lines of PEM, what OpenSSL prints of it, PuTTY's and WireGuard's files, the private part of a JSON Web
 * Key (RFC 7517), PEM in base64 as Kubernetes keeps it, and the first bytes of a key without its lines. The words alone are no sign: a certificate can have
 * a "Private Key Usage Period". PKCS #12 cannot be told from its text.
 */
const PRIVATE = new RegExp([/(?:BEGIN|END)[A-Z0-9 ]{0,40}PRIVATE\s+KEY/, /Private-Key:/, /PuTTY-User-Key-File/, /PrivateKey\s*=/, /["']d\\?["']\s*:/, /UFJJVkFURSBLRV|BSSVZBVEUgS0V|QUklWQVRFIEtFW/,
  /^\s*(?:MII[\w+/]{2}[\w+/]IBA(?:AKC|DAN)|MIGHAgEA|MHcCAQEE)/].map((x) => x.source).join("|"), "im");
export const HAS_PRIVATE_KEY = "There was a private key in this text. Nothing was read, and the box is empty again: a private key belongs in no web page.";
const OTHER_FORMS = "Other forms can be turned into that: openssl x509 -in FILE for one certificate, openssl pkcs7 -print_certs -in FILE for a PKCS #7 file, with -inform DER if that is binary.";

function keyOf(c: Certificate): string {
  if (c.spkiOid === TRAD_OID.rsaEncryption) { // RSAPublicKey ::= SEQUENCE { modulus, publicExponent } (RFC 8017 appendix A.1.1)
    return `RSA ${readInteger(expect(decode(c.publicKey), TAG.SEQUENCE, "RSAPublicKey").children[0]).toString(2).length}`;
  }
  if (c.spkiOid === EC_OID.ecPublicKey) {
    if (c.spkiAlgorithm.children[1]?.tag !== TAG.OID) throw new Error("its ECDSA key does not name its curve, as RFC 5480 section 2.1.1 wants it");
    const curve = readOid(c.spkiAlgorithm.children[1]);
    return CURVES[curve] ?? `ECDSA on ${curve}`;
  }
  return KEYS[c.spkiOid] ?? c.spkiOid;
}
/** What a name consists of: [attribute, value], the value of a BMPString and of a TeletexString too. */
const partsOf = (dn: Certificate["subject"]) => dn.children.flatMap((rdn) => rdn.children).map((a) => [readOid(a.children[0]), new TextDecoder({ 0x1e: "utf-16be", 0x14: "latin1" }[a.children[1].tag] ?? "utf-8").decode(a.children[1].value)]);
/** An authority's common name, or its unit, as GlobalSign's R4 has it. */
const short = (dn: Certificate["subject"]) => { const parts = partsOf(dn); return parts.find((x) => / - R\d+$/.test(x[1]))?.[1] ?? parts.find((x) => x[0] === OID.commonName)?.[1] ?? nameText(dn); };
const list = (names: string[]) => (names.length < 2 ? names.join() : `${names.slice(0, -1).join(", ")} and ${names.at(-1)}`);

export function readOwnChain(text: string): Reading {
  const none = (refused: string, tone: Reading["tone"] = "none"): Reading => ({ links: [], refused, tone, says: [] });
  if (!text.trim()) return none("Nothing pasted yet.");
  if (PRIVATE.test(text)) return none(HAS_PRIVATE_KEY, "bad");
  const begun = text.match(/-----BEGIN [A-Z0-9 ]{0,40}CERTIFICATE-----/g)?.length ?? 0, ended = text.match(/-----END [A-Z0-9 ]{0,40}CERTIFICATE-----/g)?.length ?? 0;
  const blocks = begun === ended ? text.match(/-----BEGIN (?:X509 )?CERTIFICATE-----[\s\S]*?-----END (?:X509 )?CERTIFICATE-----/g) ?? [] : [];
  if (begun !== ended || begun !== blocks.length) return none(`Nothing was read, as a certificate here is not whole: each needs its line with BEGIN CERTIFICATE and its line with END CERTIFICATE. ${OTHER_FORMS}`, "weak");
  if (!blocks.length) return none(`No certificate in this text. It should have lines with BEGIN CERTIFICATE. ${OTHER_FORMS}`, "weak");
  if (blocks.length > MOST) return none(`${blocks.length} certificates: a server sends a few. This reads up to ${MOST}.`, "weak");
  const certs: Certificate[] = [], links: Link[] = [];
  for (const [i, b] of blocks.entries()) {
    try {
      const c = readCertificate(Uint8Array.from(atob(b.replace(/-----[^-]+-----|\s/g, "")), (x) => x.charCodeAt(0))), key = keyOf(c), selfSigned = equalBytes(c.issuer.raw, c.subject.raw);
      certs.push(c);
      links.push({ name: short(c.subject) || subjectAltNames(c)?.[0] || "a certificate without a name", signedBy: short(c.issuer) || "an issuer without a name", key, p256: key === "ECDSA P-256", authority: basicConstraints(c)?.cA ?? selfSigned, selfSigned, ends: c.notAfter.toISOString().slice(0, 10) });
    } catch (e) { return none(`Certificate ${i + 1} cannot be read: ${e instanceof Error ? e.message : String(e)}.`, "bad"); }
  }
  // Who signed another one here is an authority, whatever it says of itself.
  links.forEach((x, i) => { x.authority ||= certs.some((c, j) => j !== i && !links[j].selfSigned && equalBytes(c.issuer.raw, certs[i].subject.raw)); });
  /** What stands above the servers here, by the names, in whatever order the text has it; without a server, everything. */
  const above = new Set(links.some((x) => !x.authority) ? links.filter((x) => !x.authority) : links);
  for (const x of above) links.forEach((y, i) => { if (equalBytes(certs[i].subject.raw, certs[links.indexOf(x)].issuer.raw)) above.add(y); });
  /** Those of them whose issuer is not in the text. */
  const open = [...above].filter((x) => !x.selfSigned && !certs.some((c) => equalBytes(c.subject.raw, certs[links.indexOf(x)].issuer.raw)));
  const isWeak = (x: Link) => x.authority && x.p256, aside = [...new Set(links.filter((x) => isWeak(x) && !above.has(x)).map((x) => x.name))];
  const weak = [...new Set([...above].filter(isWeak).map((x) => x.name))], roots = open.flatMap((x) => WEAK.filter((w) => partsOf(certs[links.indexOf(x)].issuer).some(([, v]) => v === w.name)).map((root) => ({ x, root })));
  const servers = open.filter((x) => !x.authority), says: string[] = [], concerned = weak.length > 0 || roots.length > 0;
  if (weak.length) says.push(`${list(weak)} ${weak.length > 1 ? "have" : "has"} a key of ECDSA P-256.`);
  for (const { x, root } of roots) says.push(`${x.name} is signed by ${root.name} (${root.owner}), by its name an authority with P-256.`);
  if (concerned) says.push("If this is a public authority, Chrome, Edge, Firefox and Apple are to refuse the site from 15 March 2027, and a new certificate from a chain without P-256 is needed. An authority of your own is not affected in Chrome, Firefox and Apple's systems, by their makers' announcements; Microsoft's does not say.");
  else if (servers.length) says.push(...servers.map((x) => `The key of ${x.signedBy}, which signed the certificate of ${x.name}, cannot be seen: paste what the server sends with it.`));
  else if (!links.some((x) => x.authority)) says.push("This certificate signed itself: there is no authority.");
  else {
    says.push(aside.length ? "No authority above the server has P-256." : "No authority here has P-256.");
    for (const x of open) says.push(`${x.signedBy}, which signed ${x.name}, is not in this text. By its name it is none of the ${WEAK.length} roots with P-256 on the lists above. If it is not a root, paste its certificate too.`);
  }
  if (aside.length) says.push(`${list(aside)} ${aside.length > 1 ? "have" : "has"} a key of ECDSA P-256, and did not sign what the server has here, by the names.`);
  const gap = certs.findIndex((c, i) => i > 0 && !equalBytes(certs[i - 1].issuer.raw, c.subject.raw));
  if (gap > 0) says.push(`Certificate ${gap + 1} did not sign certificate ${gap}, by their names: this is not one chain in its order.`);
  if (links.some((x) => !x.authority && x.p256)) says.push("The server's own key has P-256. That is not part of this change; Google and Microsoft advise to move it too.");
  return { links, tone: concerned ? "bad" : servers.length || !links.some((x) => x.authority) ? "weak" : "good", says: [...new Set(says)] };
}

/** A chain made for this page with OpenSSL: a server's certificate and the authority that signed it, both with P-256, below a root with P-384. */
export const EXAMPLE = `-----BEGIN CERTIFICATE-----
MIIBuTCCAV+gAwIBAgIULT7YLmmMB8vJw9IZ7T6uy2ExgZ8wCgYIKoZIzj0EAwIw
NzEWMBQGA1UECgwNRXhhbXBsZSBUcnVzdDEdMBsGA1UEAwwURXhhbXBsZSBJc3N1
aW5nIENBIDEwHhcNMjcwMTAyMDcwNzAwWhcNMzYxMjMwMDcwNzAwWjAXMRUwEwYD
VQQDDAxzaG9wLmV4YW1wbGUwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAASH78Xw
laYkjZOo0K7tcL18rusoPP1AFIvAYxDT9eOir0w0zFaVGJExxEL/zxs5KhAlkhch
4qO8cJ6yipxACjIWo2kwZzAXBgNVHREEEDAOggxzaG9wLmV4YW1wbGUwDAYDVR0T
AQH/BAIwADAdBgNVHQ4EFgQUbKsefrtrp1g7aTTqmETfQ+xHlNEwHwYDVR0jBBgw
FoAUftedqWq34MbAzwRhcGnR5S15OUowCgYIKoZIzj0EAwIDSAAwRQIhAL4RTuBI
otcChXKJVJQ42P2WyA4MlKri4weOmuOeUNrfAiAcI/X4pxjokFgMb1oVXDYEZCuH
zeqSmn42aPvecMbkfw==
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIB7jCCAXSgAwIBAgIUdnCNWDs8k4YzK3Gd72IORlnhDVUwCgYIKoZIzj0EAwIw
LzEWMBQGA1UECgwNRXhhbXBsZSBUcnVzdDEVMBMGA1UEAwwMRXhhbXBsZSBSb290
MB4XDTI3MDEwMjA3MDcwMFoXDTM2MTIzMDA3MDcwMFowNzEWMBQGA1UECgwNRXhh
bXBsZSBUcnVzdDEdMBsGA1UEAwwURXhhbXBsZSBJc3N1aW5nIENBIDEwWTATBgcq
hkjOPQIBBggqhkjOPQMBBwNCAAT0NFfNl0cYL3KI8lOW20z5T98FyumjEy1n6feb
nLACu3wiqSqeNXvTJ5PzB7xvSI4jW7sptrPyJpasvm+FhY7po2YwZDASBgNVHRMB
Af8ECDAGAQH/AgEAMA4GA1UdDwEB/wQEAwICBDAdBgNVHQ4EFgQUftedqWq34MbA
zwRhcGnR5S15OUowHwYDVR0jBBgwFoAU5PIRUqObnJ3j9nuhUv9Aru2SVEkwCgYI
KoZIzj0EAwIDaAAwZQIwI3rAlf5wuuIOhwPucj9N7QgTPyOGnI9ZxC5E1v9at4Rd
nAF/puCHSaJt/VvkX4aJAjEAk0QiuELsttNOgO85jwe3uRjylEP82zZ4YVEeSKo8
vtCV4f2U1jUbHQ/G+c4QC5s2
-----END CERTIFICATE-----
`;
