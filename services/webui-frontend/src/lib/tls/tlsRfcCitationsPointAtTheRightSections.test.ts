/**
 * Every section of RFC 9846 (TLS 1.3) and RFC 10024 (the ML-KEM hybrid groups) that the page code cites exists in
 * that RFC, and the sentence that cites it is about what the section is about.
 *
 * RFC 9846 obsoletes RFC 8446 and renumbers its section 4: the transcript hash moved from 4.4.1 to 4.1,
 * supported_versions from 4.2.1 to 4.3.1, and Certificate, CertificateVerify and Finished from 4.4.2-4.4.4 to
 * 4.5.1-4.5.3. Until 2026-11-30 the code cited RFC 8446's numbers under RFC 9846's name, two of them in alerts the page
 * shows. Some of those numbers still exist in RFC 9846 with another subject (4.2.1 is Cryptographic Negotiation, 4.4.1
 * Encrypted Extensions, 4.4.2 Certificate Request), so checking that a section exists is not enough: each cited
 * section is listed below with its title, and the citing sentence must name its subject. A section cited for the first
 * time has to be added to the list, with its title read from the RFC's table of contents.
 *
 * A citation is "RFC 9846 section N", "RFC 9846 sections N and M", or a later "section N" in the same sentence before
 * another document is named ("the key schedule of RFC 9846 section 7.1, the traffic keys of section 7.3 ...").
 */
import { describe, expect, it } from "vitest";

import { readFileSync, readdirSync, statSync } from "node:fs";
import { join, relative } from "node:path";

const SRC_DIR = join(new URL(".", import.meta.url).pathname, "../..");

/** The section numbers of each RFC's table of contents (RFC 9846, July 2026; RFC 10024, August 2026). */
const CONTENTS: Record<string, readonly string[]> = {
  "9846": ("1 1.1 1.2 1.3 1.4 2 2.1 2.2 2.3 3 3.1 3.2 3.3 3.4 3.5 3.6 3.7 3.8 4 4.1 4.2 4.2.1 4.2.2 4.2.3 4.2.4 4.3 4.3.1 "
    + "4.3.2 4.3.3 4.3.4 4.3.5 4.3.6 4.3.7 4.3.8 4.3.9 4.3.10 4.3.11 4.4 4.4.1 4.4.2 4.5 4.5.1 4.5.2 4.5.3 4.6 4.7 4.7.1 "
    + "4.7.2 4.7.3 5 5.1 5.2 5.3 5.4 5.5 6 6.1 6.2 7 7.1 7.2 7.3 7.4 7.4.1 7.4.2 7.5 8 8.1 8.2 8.3 9 9.1 9.2 9.3 10 11 "
    + "11.1 12 12.1 12.2").split(" "),
  "10024": "1 2 3 4 4.1 4.2 4.3 5 6 7 7.1 7.2 7.3 7.4 8 8.1 8.2".split(" "),
};

/** The sections the code cites, each with its title and what a sentence citing it must name. */
const CITED: Record<string, Record<string, { title: string; names: RegExp }>> = {
  "9846": {
    "4": { title: "Handshake Protocol", names: /handshake/i },
    "4.1": { title: "The Transcript Hash", names: /transcript|hash of the handshake messages/i },
    "4.2.1": { title: "Cryptographic Negotiation", names: /handshake_failure|overlap|negotiat|HelloRetryRequest|no group/i },
    "2.1": { title: "Incorrect DHE Share", names: /HelloRetryRequest|message flow|key.share/i },
    "2.2": { title: "Resumption and Pre-Shared Key (PSK)", names: /\bPSK\b|pre-shared|resumption/i },
    "4.2.2": { title: "Client Hello", names: /ClientHello/ },
    "4.2.3": { title: "Server Hello", names: /ServerHello|HelloRetryRequest/ },
    "4.2.4": { title: "Hello Retry Request", names: /HelloRetryRequest|retry/i },
    "4.3.1": { title: "Supported Versions", names: /supported_versions|supported versions/i },
    "4.3.2": { title: "Cookie", names: /cookie/i },
    "4.3.3": { title: "Signature Algorithms", names: /signature_algorithms|SignatureScheme/ },
    "4.3.5": { title: "OID Filters", names: /oid_filters/ },
    "4.3.7": { title: "Supported Groups", names: /supported_groups|supported groups/i },
    // Its subsection ECDHE Parameters is cited in words, "section 4.3.8, ECDHE parameters": a four-part number reads as an address.
    "4.3.8": { title: "Key Share", names: /key.share|ECDHE|uncompressed|on the curve|HelloRetryRequest/i },
    "4.3.9": { title: "Pre-Shared Key Exchange Modes", names: /psk_key_exchange_modes|psk_dhe_ke|psk_ke|key exchange mode/i },
    // Its subsection PSK Binder is cited in words, "section 4.3.11 and its PSK Binder subsection", as section 4.3.8's is.
    "4.3.11": { title: "Pre-Shared Key Extension", names: /pre_shared_key|binder|\bPSK\b|identit/i },
    "4.4.1": { title: "Encrypted Extensions", names: /first message that is encrypted/ },
    "4.4.2": { title: "Certificate Request", names: /CertificateRequest/ },
    // Its subsections name the alerts for a certificate not accepted and for none sent.
    "4.5.1": { title: "Certificate", names: /\bCertificate\b(?!Verify)|unsupported_certificate|certificate_required/ },
    "4.5.2": { title: "Certificate Verify", names: /CertificateVerify/ },
    "4.5.3": { title: "Finished", names: /Finished|finished_key/ },
    "5": { title: "Record Protocol", names: /record/i },
    "5.1": { title: "Record Layer", names: /record/i },
    "5.2": { title: "Record Payload Protection", names: /payload protection|record protection|AEAD|AES-128-GCM/i },
    "5.3": { title: "Per-Record Nonce", names: /nonce/i },
    "6.2": { title: "Error Alerts", names: /alert/i },
    "7.1": { title: "Key Schedule", names: /key schedule|HKDF/i },
    "7.2": { title: "Updating Traffic Secrets", names: /traffic secret|later keys/i },
    "7.3": { title: "Traffic Key Calculation", names: /traffic key|\bIVs?\b|write key/i },
    "7.4.2": { title: "Elliptic Curve Diffie-Hellman", names: /x25519|Curve25519|ECDH|Diffie-Hellman|all-zero/i },
    "9.2": { title: "Mandatory-to-Implement Extensions", names: /psk_key_exchange_modes|signature_algorithms|missing_extension/i },
  },
  "10024": {
    "4": { title: "Negotiated Groups", names: /X25519MLKEM768|ML-KEM|encapsulation key|share/ },
    "4.1": { title: "Client Share", names: /client share/i },
    "4.2": { title: "Server Share", names: /server share|ciphertext|decapsulation/i },
    "4.3": { title: "Shared Secret", names: /shared ?secret/i },
    "5": { title: "Regulatory Context", names: /FIPS/ },
    "7": { title: "IANA Considerations", names: /IANA|NamedGroup/ },
    "7.1": { title: "X25519MLKEM768", names: /X25519MLKEM768/ },
  },
};

interface Citation { file: string; rfc: string; section: string; context: string }

/** Comment markers and line breaks removed, so that a sentence reads on as one line. */
const flatten = (src: string) => src.replace(/\n[ \t]*(\*|\/\/)[ \t]?/g, " ").replace(/\s+/g, " ");
/** Where a citation's sentence stops: another document named, the end of a sentence, or the end of a string. */
const ANOTHER_DOCUMENT = /RFC \d+|FIPS \d+|SP 800-|draft-|ETSI|BSI|NIST/;
const SENTENCE_END = /\.(\s|$)|[`"']\s*[,;)\]}]/;

function citationsIn(text: string, file: string): Citation[] {
  const flat = flatten(text);
  const found: Citation[] = [];
  for (const m of flat.matchAll(/RFC (9846|10024)\b/g)) {
    const after = m.index! + m[0].length;
    const rest = flat.slice(after);
    const stops = [rest.search(ANOTHER_DOCUMENT), rest.search(SENTENCE_END)].filter((i) => i >= 0);
    const sentence = rest.slice(0, Math.min(300, ...stops));
    const context = flat.slice(Math.max(0, m.index! - 120), after + sentence.length);
    for (const s of sentence.matchAll(/sections? (\d+(?:\.\d+)*(?:(?:, | and | or | to )\d+(?:\.\d+)*)*)/g)) {
      for (const section of s[1].split(/, | and | or | to /)) found.push({ file, rfc: m[1], section, context });
    }
  }
  return found;
}

function problems(cites: readonly Citation[]): string[] {
  return cites.flatMap((c) => {
    if (!CONTENTS[c.rfc].includes(c.section)) return [`${c.file}: RFC ${c.rfc} has no section ${c.section}`];
    const known = CITED[c.rfc][c.section];
    if (!known) return [`${c.file}: RFC ${c.rfc} section ${c.section} is not in the list of cited sections; add it with its title`];
    return known.names.test(c.context) ? [] : [`${c.file}: RFC ${c.rfc} section ${c.section} (${known.title}) is cited for something else: "${c.context.slice(-160)}"`];
  });
}

function sourceFiles(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) return sourceFiles(p);
    return /\.tsx?$/.test(name) && !/\.test\.tsx?$/.test(name) ? [p] : [];
  });
}

const ALL = sourceFiles(SRC_DIR).flatMap((f) => citationsIn(readFileSync(f, "utf8"), relative(SRC_DIR, f)));

describe("the page code's citations of RFC 9846 and RFC 10024", () => {
  it("are found, in the TLS library, its page and the CBOM", () => {
    expect(ALL.filter((c) => c.rfc === "9846").length).toBeGreaterThanOrEqual(20);
    expect(ALL.filter((c) => c.rfc === "10024").length).toBeGreaterThanOrEqual(6);
    const files = new Set(ALL.map((c) => c.file));
    for (const f of ["lib/tls/handshake.ts", "lib/tls/keySchedule.ts", "lib/tls/hybrid.ts", "pages/TlsLab.tsx"]) expect(files).toContain(f);
  });

  it("name sections that exist, each cited for what it is about", () => {
    expect(problems(ALL)).toEqual([]);
  });

  it("list only sections that are in the RFCs' tables of contents", () => {
    for (const [rfc, sections] of Object.entries(CITED)) {
      for (const s of Object.keys(sections)) expect(CONTENTS[rfc], `RFC ${rfc} section ${s}`).toContain(s);
    }
  });
});

describe("the check itself", () => {
  const check = (text: string) => problems(citationsIn(text, "sample.ts"));

  it("finds RFC 8446's numbers cited under RFC 9846's name, including those RFC 9846 uses for something else", () => {
    expect(check("the server's Finished is not the client's own (RFC 9846 section 4.4.4)")).toEqual(
      ["sample.ts: RFC 9846 has no section 4.4.4"]);
    expect(check("supported_versions in a ServerHello is the selected version alone (RFC 9846 section 4.2.1)")).toHaveLength(1);
    expect(check("/** The hash of the handshake messages, each with its type and length (RFC 9846 section 4.4.1). */")).toHaveLength(1);
    expect(check("Certificate: an empty certificate_request_context (RFC 9846 section 4.4.2).")).toHaveLength(1);
  });

  it("finds a section cited for something it is not about", () => {
    expect(check("the client share is 1216 bytes (RFC 10024 section 4.2)")).toHaveLength(1);
  });

  it("reads later sections of the same sentence, and stops at another document", () => {
    const cites = citationsIn("/**\n * The key schedule of RFC 9846 section 7.1, the traffic keys of section\n * 7.3 and the Finished "
      + "value of section 4.5.3, over SHA-256 (as RFC 8448 section 3 uses).\n */", "sample.ts");
    expect(cites.map((c) => c.section)).toEqual(["7.1", "7.3", "4.5.3"]);
    expect(citationsIn("X25519MLKEM768 (RFC 10024 section 4), with the modulus check of FIPS 203 section 7.2", "s.ts")
      .map((c) => [c.rfc, c.section])).toEqual([["10024", "4"]]);
  });
});
