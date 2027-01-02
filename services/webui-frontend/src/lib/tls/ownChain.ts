import { basicConstraints, nameText, readCertificate, subjectAltNames, type Certificate } from "../pki/x509";
import { EC_OID, OID, TRAD_OID } from "../pki/oids";
import { decode, equalBytes, expect, readInteger, readOid, TAG } from "../pki/der";
import { isPostQuantum } from "./shippedPairs";
import { WEAK } from "./trustStores";

/**
 * The certificates that somebody's own server sends, read in the browser: whether an authority in the chain has a key of ECDSA P-256, which Chrome, Edge,
 * Firefox and Apple are to take no more from 15 March 2027 (checklist row 4.4m.11). Names are compared and no signature is checked: who has the chain wants
 * to know whom it names, and not whether it is genuine.
 */
export interface Link { name: string; signedBy: string; key: string; p256: boolean; authority: boolean; selfSigned: boolean; ends: string }
/** What the text says of the key exchange (checklist row 4.4m.12); `group` as OpenSSL writes it, or "" where none is named. */
export interface Exchange { group: string; tone: "good" | "weak" | "bad"; says: string }
export interface Reading {
  links: Link[];
  /** Nothing, where the text has certificates alone. */
  exchange?: Exchange;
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

/** The three hybrids of RFC 10024, asked for at once: a server may have another than the one that the program offers by itself. */
export const ASK_FOR_ALL = "-groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024";
const SAME = { prime256v1: "P-256", secp256r1: "P-256", secp384r1: "P-384", secp521r1: "P-521", x25519: "X25519", x448: "X448" } as Record<string, string>;
/**
 * The key exchange of a connection, from what `openssl s_client` writes of it. OpenSSL has X25519MLKEM768 and writes "Peer Temp Key" since the same version, 3.5.0;
 * before, and in LibreSSL, it is "Server Temp Key". So the words tell whether the program could have had a post-quantum one (apps/lib/s_cb.c of each release).
 * LibreSSL is known by "TLSv1/SSLv3" beside a cipher of TLS 1.3; it has the hybrid from 4.3 on.
 */
export function readExchange(text: string): Exchange | undefined {
  const made = [...text.matchAll(/^[ \t>]*(?:New|Reused), ([^,\n]+), Cipher is (\S+)/gm)], keys = [...text.matchAll(/^[ \t>]*(Peer|Server|Negotiated) (?:Temp Key|TLS1\.3 group): (?:ECDH, )?([\w-]+)/gm)];
  const weak = (says: string, group = ""): Exchange => ({ group, tone: "weak", says });
  if (made.length > 1 || keys.length > 1) return weak("This text has more than one connection. Paste one, and its key exchange is read.");
  if (!made.length && !keys.length) return undefined;
  const [, protocol = "", cipher = ""] = made[0] ?? [], [, whose = "", written = ""] = keys[0] ?? [], group = SAME[written] ?? written;
  if (cipher === "(NONE)") return weak("No connection came about, so nothing is known of the key exchange. If you asked for certain groups, the server lacks them only if the same command without -groups connects.");
  if (cipher && !cipher.startsWith("TLS_")) return weak("The connection is TLS 1.2 or older, which has no post-quantum key exchange and is to get none (RFC 9851 section 2). The reason is the server, an option such as -tls1_2, or a program without TLS 1.3.", group);
  if (isPostQuantum(group)) return { group, tone: "good", says: `The key exchange was ${group}, which is post-quantum.` };
  if (whose === "Server" && !protocol.includes("SSLv3")) return weak(`The key exchange was ${group}, which is not post-quantum. This says nothing of the server: OpenSSL before version 3.5 has no post-quantum one to offer, unless a provider was added. Try a newer one.`, group);
  if (whose === "Server") return weak(`The key exchange was ${group}, which is not post-quantum. LibreSSL has X25519MLKEM768 from version 4.3 on: with an older one this says nothing of the server.`, group);
  if (group) return { group, tone: "bad", says: `The key exchange was ${group}, which is not post-quantum. Your openssl has X25519MLKEM768, so the server did not take it, or the settings of your system or an option left it out, as the default settings of RHEL 9 do. `
    + `To know whether the server has any, add ${ASK_FOR_ALL} to the command.` };
  return weak("The text does not name the key exchange. LibreSSL 4.4.1 writes nothing where it is X25519MLKEM768, and OpenSSL before 3.5 nothing where a provider added it.");
}

export function readOwnChain(text: string): Reading {
  if (PRIVATE.test(text)) return { links: [], refused: HAS_PRIVATE_KEY, tone: "bad", says: [] };
  const exchange = readExchange(text), none = (refused: string, tone: Reading["tone"] = "none"): Reading => ({ links: [], exchange, refused, tone, says: [] });
  if (!text.trim()) return none("Nothing pasted yet.");
  const begun = text.match(/-----BEGIN [A-Z0-9 ]{0,40}CERTIFICATE-----/g)?.length ?? 0, ended = text.match(/-----END [A-Z0-9 ]{0,40}CERTIFICATE-----/g)?.length ?? 0;
  const blocks = begun === ended ? text.match(/-----BEGIN (?:X509 )?CERTIFICATE-----[\s\S]*?-----END (?:X509 )?CERTIFICATE-----/g) ?? [] : [];
  if (!begun && !ended && exchange?.says.startsWith("No connection")) return none("No connection came about, so there are no certificates either.", "weak");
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
  return { links, exchange, tone: concerned ? "bad" : servers.length || !links.some((x) => x.authority) ? "weak" : "good", says: [...new Set(says)] };
}

/**
 * What openssl would print of a server with a chain made for this page with OpenSSL: a server's certificate and the authority that signed it, both with P-256,
 * below a root with P-384; and two of its lines on the connection.
 */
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
---
Negotiated TLS1.3 group: X25519MLKEM768
---
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
`;
