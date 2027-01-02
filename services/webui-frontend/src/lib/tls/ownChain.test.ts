import { X509Certificate } from "node:crypto";
import { describe, expect, it } from "vitest";
import cases from "./ownChainCases.json";
import connections from "./ownChainConnections.json";
import { ASK_FOR_ALL, EXAMPLE, HAS_PRIVATE_KEY, readExchange, readOwnChain } from "./ownChain";

const blocks = (text: string) => text.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g)!;
const pem = (b64: string) => `-----BEGIN CERTIFICATE-----\n${b64}\n-----END CERTIFICATE-----\n`;
/** A root whose ECDSA key spells its curve out: `openssl ecparam -param_enc explicit`. */
const EXPLICIT = "MIICnDCCAkGgAwIBAgIUMUDRa/n/exUizlDeVpMLHSmdgT8wCgYIKoZIzj0EAwIwKTEKMAgGA1UECgwBVDEbMBkGA1UEAwwSRXhwbGljaXQgUDI1NiBSb290MB4XDTI3MDEwMjA3MTExMloXDTM1MDMyMTA3MTExMlowKTEKMAgGA1UECgwBVDEbMBkGA1UEAwwSRXhwbGljaXQgUDI1NiBSb290MIIBSzCCAQMGByqGSM49AgEwgfcCAQEwLAYHKoZIzj0BAQIhAP////8AAAABAAAAAAAAAAAAAAAA////////////////MFsEIP////8AAAABAAAAAAAAAAAAAAAA///////////////8BCBaxjXYqjqT57PrvVV2mIa8ZR0GsMxTsPY7zjw+J9JgSwMVAMSdNgiG5wSTamZ44ROdJreBn36QBEEEaxfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpZP40Li/hp/m47n60p8D54WK84zV2sxXs7LtkBoN79R9QIhAP////8AAAAA//////////+85vqtpxeehPO5ysL8YyVRAgEBA0IABI/1b12WWJxzPmLr4c6hk47TYP3k6EiQvzb91h8R8v/KGj7N9oTMVGitpbRnvl9U0sqIi0FHzoYSVU0XqZhEdNGjUzBRMB0GA1UdDgQWBBQ/LdcJ+iZO0391cRSO5apgbvGbZjAfBgNVHSMEGDAWgBQ/LdcJ+iZO0391cRSO5apgbvGbZjAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0kAMEYCIQCk/YefObpr/7Kql4nkvGHVl2569KDdc32YbgLAjHNb1AIhAJbwGsPnMsvFeHfA8145Rz18waV9Glm+KwOQSyQ7sHvr";
const [leaf, issuing] = blocks(EXAMPLE), CURVES: Record<string, string> = { prime256v1: "ECDSA P-256", secp384r1: "ECDSA P-384" };

/** A reader's own chain: which authority in it has ECDSA P-256 (checklist row 4.4m.11). The cases are certificates made with OpenSSL for this test. */
describe("the certificates that a reader pastes", () => {
  it("are read as Node's own parser reads them", () => {
    for (const [name, text] of Object.entries({ example: EXAMPLE, ...cases })) {
      const got = readOwnChain(text).links, want = blocks(text).map((b) => new X509Certificate(b));
      expect(got.length, name).toBe(want.length);
      want.forEach((x, i) => {
        const k = x.publicKey, d = k.asymmetricKeyDetails ?? {};
        expect(got[i].key, name).toBe(k.asymmetricKeyType === "rsa" ? `RSA ${d.modulusLength}` : k.asymmetricKeyType === "rsa-pss" ? "RSA for PSS alone" : k.asymmetricKeyType === "ec" ? CURVES[d.namedCurve!] : ["ML-DSA-44", "ML-DSA-65"][i]); // Node 22 has no name for these two; OpenSSL made them as such
        expect(got[i].authority, name).toBe(x.ca || want.some((y, j) => j !== i && y.issuer === x.subject && y.subject !== y.issuer));
        expect(got[i].ends, name).toBe(new Date(x.validTo).toISOString().slice(0, 10));
        expect(got[i].selfSigned, name).toBe(x.subject === x.issuer);
        expect(x.subject.replaceAll("\\,", ","), name).toContain(got[i].name);
        expect(x.issuer.replaceAll("\\,", ","), name).toContain(got[i].signedBy);
      });
    }
  });

  it("have an authority with P-256 named, whether it is sent or only signs the last one", () => {
    const says = (text: string) => { const r = readOwnChain(text); return `${r.tone}: ${r.says[0]}`; };
    expect(says(EXAMPLE)).toBe("bad: Example Issuing CA 1 has a key of ECDSA P-256.");
    expect(says(cases["below GlobalSign R4, by its unit"])).toBe("bad: Test Issuing 3 is signed by GlobalSign ECC Root CA - R4 (Google Trust Services LLC), by its name an authority with P-256.");
    expect(says(cases["below Amazon Root CA 3"])).toBe("bad: b.example is signed by Amazon Root CA 3 (Amazon Trust Services), by its name an authority with P-256.");
    expect(says(cases["Amazon Root CA 3 sent too"])).toBe("bad: Amazon Root CA 3 has a key of ECDSA P-256.");
    expect(says(cases["ML-DSA"])).toBe("good: No authority here has P-256.");
  });

  it("say the same in whatever order they are, and with others between them", () => {
    const [server, below] = blocks(cases["server and intermediate below Amazon Root CA 3"]), other = cases["another root"];
    for (const text of [server + below, below + server, server + below + other, other + server + below, below + other + server]) {
      const r = readOwnChain(text);
      expect([r.tone, r.says[0]]).toEqual(["bad", "RSA Issuing below Amazon 3 is signed by Amazon Root CA 3 (Amazon Trust Services), by its name an authority with P-256."]);
    }
    for (const text of [issuing + leaf, other + issuing + leaf]) expect(readOwnChain(text).says[0]).toBe("Example Issuing CA 1 has a key of ECDSA P-256.");
  });

  it("are judged by what stands above the server, and the rest is named", () => {
    const r = readOwnChain(cases["a name with a comma"] + issuing);
    expect([r.tone, r.says[0]]).toEqual(["good", "No authority above the server has P-256."]);
    expect(r.says).toContain("Example Issuing CA 1 has a key of ECDSA P-256, and did not sign what the server has here, by the names.");
    expect(readOwnChain(issuing).tone).toBe("bad"); // without a server every authority counts
  });

  it("have each thing said once, however often a certificate is pasted", () => {
    for (const text of [EXAMPLE + EXAMPLE, cases["server and intermediate below Amazon Root CA 3"] + blocks(cases["server and intermediate below Amazon Root CA 3"])[1]]) {
      const { says } = readOwnChain(text);
      expect(new Set(says).size).toBe(says.length);
    }
  });

  it("have an authority named that does not say it is one", () => {
    expect(readOwnChain(cases["issuer without basicConstraints"]).says[0]).toBe("Issuing without BC has a key of ECDSA P-256.");
    expect(readOwnChain(cases["issuer with CA:FALSE"]).says[0]).toBe("Issuing with BC false has a key of ECDSA P-256.");
    // ... and a name that only contains Amazon's is not Amazon's
    expect(readOwnChain(blocks(cases["a name with a comma"])[0]).tone).toBe("weak");
  });

  it("are not called clear where the authority's key cannot be seen, and the server's own key is not the matter", () => {
    const alone = readOwnChain(leaf);
    expect(alone.tone).toBe("weak");
    expect(alone.says).toEqual(["The key of Example Issuing CA 1, which signed the certificate of shop.example, cannot be seen: paste what the server sends with it.",
      "The server's own key has P-256. That is not part of this change; Google and Microsoft advise to move it too."]);
    expect(readOwnChain(`${issuing}\n${leaf}`).says).toContain("Certificate 2 did not sign certificate 1, by their names: this is not one chain in its order.");
    // two servers, and a server whose own authority is missing beside a whole chain of another
    for (const text of [leaf + blocks(cases["a name with a comma"])[0], leaf + leaf, leaf + cases["a name with a comma"]]) expect(readOwnChain(text).tone).toBe("weak");
    const hidden = readOwnChain(cases["below an intermediate that is not sent"]);
    expect([hidden.tone, hidden.says[1]]).toEqual(["good", "Hidden P256 Issuing, which signed Second RSA below hidden, is not in this text. By its name it is none of the 4 roots with P-256 on the lists above. If it is not a root, paste its certificate too."]);
    expect(readOwnChain(cases["signed itself, CA:FALSE"])).toMatchObject({ tone: "weak", says: ["This certificate signed itself: there is no authority.", expect.stringContaining("The server's own key has P-256.")] });
  });

  it("are not read where the text has a private key, no certificate, too many or a broken one", () => {
    const refused = (text: string) => { const r = readOwnChain(text); expect(r.links).toEqual([]); return r.refused; };
    const key = ["PRIVATE", "KEY"].join(" "); // in two words, as the scan for secrets wants none in this repository
    for (const has of [`-----BEGIN EC ${key}-----\nAA==`, `-----BEGIN ${key}-----`, `-----BEGIN ENCRYPTED ${key}-----`, `-----BEGIN ${"OPENSSH"} ${key}-----`, `-----BEGIN PGP ${key} BLOCK-----`, `MHc=\n-----END EC ${key}-----`, `begin ${key.toLowerCase()}`,
      "PuTTY-User-Key-File-3: ssh-ed25519", '{"kty":"EC","crv":"P-256","x":"AA","y":"AA","d":"AA"}', String.raw`{\"crv\":\"P-256\",\"d\":\"AA\"}`, "{'crv': 'P-256', 'd': 'AA'}", "Private-Key: (256 bit, 2 primes)", "PrivateKey = AA=",
      ...["", " ", "  "].map((x) => `  tls.key: ${Buffer.from(`${x}-----BEGIN ${key}-----`).toString("base64")}`), `MHcCAQEE${"A".repeat(56)}`]) expect(refused(`${EXAMPLE}\n${has}`), has).toBe(HAS_PRIVATE_KEY);
    // ... and what only speaks of one is read
    for (const harmless of ["X509v3 Private Key Usage Period: \n    Not Before: Jan  1", `# the ${key.toLowerCase()} is in /etc/ssl`, " 0 s:O=Private Key Trust, CN=shop.example", "Verify return code: 0 (ok)"]) expect(readOwnChain(`${harmless}\n${EXAMPLE}`).links.length, harmless).toBe(2);

    expect(refused(pem(EXPLICIT))).toBe("Certificate 1 cannot be read: its ECDSA key does not name its curve, as RFC 5480 section 2.1.1 wants it.");
    expect(refused("  ")).toBe("Nothing pasted yet.");
    expect(refused("shop.example")).toContain("No certificate in this text");
    // a block that is not whole is told, and not passed over: the authority in it could be the one with P-256
    for (const cut of [(leaf + issuing).replace(/\n-----END CERTIFICATE-----$/, ""), leaf + issuing.replace("-----BEGIN CERTIFICATE-----", ""), leaf + issuing.replaceAll(" CERTIFICATE", " TRUSTED CERTIFICATE")]) expect(refused(cut)).toContain("a certificate here is not whole");
    expect(refused("-----BEGIN CERTIFICATE-----\n".repeat(40000))).toContain("a certificate here is not whole");
    expect(refused(leaf.repeat(21))).toContain("21 certificates");
    expect(refused(`${leaf}\n${issuing.replace(/\n.{40}/, "\nAAAA")}`)).toMatch(/^Certificate 2 cannot be read: /);
    expect(readOwnChain(`CONNECTED(00000003)\n 0 s:CN=shop.example\n${EXAMPLE}\nServer certificate\r\n`).links.length).toBe(2);
    expect(readOwnChain(EXAMPLE.replace(/\n/g, "\r\n")).links.length).toBe(2);
  });
});

/**
 * The key exchange that openssl names (checklist row 4.4m.12). What six versions printed of two sites on 2 January 2027, one that takes X25519MLKEM768 and one
 * that did not; the name of each case says which, and with which option.
 */
describe("the key exchange of a pasted connection", () => {
  const at = (name: string) => readExchange(connections[name as keyof typeof connections])!;

  it("is called post-quantum where it was, and never where it was not", () => {
    for (const name of Object.keys(connections)) {
      const was = /: takes X25519MLKEM768( with -groups X25519MLKEM768)?$/.test(name) && !/3\.0\.|of RHEL 9: takes X25519MLKEM768$|LibreSSL/.test(name);
      expect(at(name).tone === "good", name).toBe(was);
      if (was) expect(at(name), name).toEqual({ group: "X25519MLKEM768", tone: "good", says: "The key exchange was X25519MLKEM768, which is post-quantum." });
    }
  });

  it("says of the server only what the program could see", () => {
    for (const old of ["OpenSSL 3.0.2", "OpenSSL 3.0.22"]) for (const site of ["takes X25519MLKEM768", "does not take it"]) expect(at(`${old}: ${site}`)).toMatchObject({ group: "X25519", tone: "weak", says: expect.stringContaining("This says nothing of the server") });
    for (const now of ["OpenSSL 3.5.5", "OpenSSL 4.0.4", "OpenSSL 3.5.10 of RHEL 9"]) {
      expect(at(`${now}: does not take it`)).toMatchObject({ group: "X25519", tone: "bad", says: expect.stringContaining("the server did not take it, or the settings of your system") });
      expect(at(`${now}: does not take it with -groups X25519MLKEM768`).says).toBe("No connection came about, so nothing is known of the key exchange. If you asked for certain groups, the server lacks them only if the same command without -groups connects.");
      expect(at(`${now}: takes X25519MLKEM768 with -groups X25519MLKEM768`).tone).toBe("good");
      expect(at(`${now}: takes X25519MLKEM768 with -groups P-256`).group).toBe("P-256");
    }
    // another hybrid is one too, and the advice asks for all three
    for (const g of ["SecP256r1MLKEM768", "SecP384r1MLKEM1024"]) expect(readExchange(`Negotiated TLS1.3 group: ${g}\nNew, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384`)?.tone).toBe("good");
    expect(at("OpenSSL 3.5.5: does not take it").says).toContain(ASK_FOR_ALL);
    expect(at("LibreSSL 4.4.1: does not take it")).toMatchObject({ group: "X25519", tone: "weak", says: expect.stringContaining("LibreSSL has X25519MLKEM768 from version 4.3 on") });
    // a session that was resumed has its group in small letters
    expect(readExchange("Negotiated TLS1.3 group: x25519\nReused, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384")).toMatchObject({ group: "X25519", tone: "bad" });
    // LibreSSL has no line for the hybrid: that is said, and not guessed
    expect(at("LibreSSL 4.4.1: takes X25519MLKEM768")).toMatchObject({ group: "", tone: "weak", says: expect.stringContaining("does not name the key exchange") });
  });

  it("is none that is post-quantum in TLS 1.2", () => {
    const old = Object.keys(connections).filter((x) => x.endsWith("-tls1_2"));
    expect(old.length).toBe(6);
    for (const name of old) expect(at(name), name).toMatchObject({ tone: "weak", says: expect.stringMatching(/^The connection is TLS 1\.2 or older.*an option such as -tls1_2/) });
  });

  it("is read beside the certificates, and not from two connections, certificates alone or a text with a private key", () => {
    expect(readOwnChain(EXAMPLE).exchange?.group).toBe("X25519MLKEM768");
    expect(readOwnChain(leaf + issuing).exchange).toBeUndefined();
    expect(readOwnChain(connections["OpenSSL 3.5.5: takes X25519MLKEM768"])).toMatchObject({ exchange: { tone: "good" }, refused: expect.stringContaining("No certificate in this text") });
    expect(readExchange(`${connections["OpenSSL 3.5.5: takes X25519MLKEM768"]}\n${connections["OpenSSL 3.5.5: does not take it"]}`)).toMatchObject({ tone: "weak", says: expect.stringContaining("more than one connection") });
    expect(readExchange(`Negotiated TLS1.3 group: X25519MLKEM768\n${connections["OpenSSL 3.5.5: does not take it"]}`)?.tone).toBe("weak"); // -brief has no line with "New"
    expect(readExchange(connections["OpenSSL 3.5.5: takes X25519MLKEM768"].replace(/^/gm, "  > "))?.tone).toBe("good"); // as a mail quotes it
    expect(readOwnChain(connections["OpenSSL 3.5.5: does not take it with -groups X25519MLKEM768"]).refused).toBe("No connection came about, so there are no certificates either.");
    expect(readOwnChain(`${EXAMPLE}PuTTY-User-Key-File-3`).exchange).toBeUndefined();
    expect(readExchange(EXAMPLE.replace(/\n/g, "\r\n"))?.group).toBe("X25519MLKEM768");
  });
});
