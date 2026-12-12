/*
 * The JDK's own X.509 code checks the ML-DSA hierarchies /ca makes (checklist row 4.4h.97): the java.security
 * CertPathValidator of the SUN provider, the ML-DSA of JEP 497 (FIPS 204) and nothing else.
 *
 *   java tools/jdk/JdkX509Agrees.java <PKI_EXPORT_DIR>/enterprise-pki
 *
 * The directory is the enterprise-pki/ that services/webui-frontend/src/lib/pki/enterprisePkiExport.test.ts writes.
 * The JDK reads ML-DSA keys and signatures (RFC 9881) but no composite of RFC 10073, so this reads the hierarchies of
 * cases.tsv whose four tiers are ML-DSA alone, as tools/enterprise-pki/go_x509_agrees.go and erlang_x509_agrees.escript
 * do. For each it reports what the JDK says of:
 *   - the path from the root, the trust anchor, through the two CAs to the end entity: CertPathValidator "PKIX"
 *     (RFC 5280 section 6.1), its revocation checking off;
 *   - the same path with the end entity's revocation checked from the issuing CA's CRL by the validator's own
 *     PKIXRevocationChecker (CRLs only, no fallback to OCSP, the end entity only), the CRL given in a CertStore;
 *   - each certificate's signature under its issuer's key (X509Certificate.verify);
 *   - each request's signature under the key it carries: java.security has no PKCS#10 class, so the
 *     certificationRequestInfo and the key are cut from the request's DER here, and Signature, for the OID the request
 *     names, verifies the signature over those bytes as they were signed;
 *   - the issuing CA's CRL: its signature under the issuing CA's key (X509CRL.verify), whether it is current, and
 *     whether the end entity is on it (X509CRL.isRevoked).
 *
 * Time: each hierarchy is made at a fixed instant, the fourth column of cases.tsv, and is judged a minute after it, as
 * Go and Erlang judge them; the validator is given that instant (PKIXParameters.setDate), so the clock plays no part.
 * A CRL is current if that minute is at or after its thisUpdate and before its nextUpdate. The JDK's revocation checker
 * selects CRLs with a clock skew of 15 minutes (MAX_CLOCK_SKEW in sun.security.provider.certpath.RevocationChecker,
 * passed to X509CRLSelector), so the path with the CRL is validated again 15 minutes later, and where that says
 * something else it is reported too.
 *
 * What it says of each case is pinned in EXPECTED, with why it differs from /ca where it does. It prints one line per
 * case and, if every one is as pinned, a summary naming the JDK and how many cases it judges as /ca does (asCaSays);
 * it exits 1 otherwise.
 */
import java.io.ByteArrayInputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.cert.CertPathValidator;
import java.security.cert.CertPathValidatorException;
import java.security.cert.CertStore;
import java.security.cert.CertificateFactory;
import java.security.cert.CollectionCertStoreParameters;
import java.security.cert.PKIXParameters;
import java.security.cert.PKIXRevocationChecker;
import java.security.cert.TrustAnchor;
import java.security.cert.X509CRL;
import java.security.cert.X509Certificate;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Date;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

public final class JdkX509Agrees {
    private static final String[] TIERS = {"root", "intermediate", "issuing", "end-entity"};

    private static final String CRL_OK = "CRL signature ok, current true, end entity on it false";
    private static final String GOOD = "path ok; with the CRL ok; signatures ok; requests ok; " + CRL_OK;

    /**
     * What the JDK says of each ML-DSA hierarchy, as the first run found it (2026-12-12). Each of /ca's breakages is
     * refused at the tier /ca names, for the reason it names, but three: an end entity outliving its issuer, which
     * RFC 5280 does not make a rule; a CRL number that does not increase, which only a relying party that remembers the
     * last number can tell (Go, Erlang, Bouncy Castle and OpenSSL pass both too, rows 4.4h.4, 4.4h.6, 4.4h.33 and
     * 4.4h.53); and a CRL a minute past its nextUpdate, which the revocation checker still takes, its 15 minutes of clock
     * skew not yet gone (15 minutes later it is refused). RFC 5280 section 6.3.3 (a) has no skew: past its next update,
     * a CRL is replaced by a current one or the status is UNDETERMINED. Asked directly, the CRL's own dates say it is not
     * current, as the last part of the line shows.
     */
    private static final Map<String, String> EXPECTED = new LinkedHashMap<>();
    static {
        EXPECTED.put("ml-dsa-good", GOOD);
        // The end entity's request does not verify, so /ca issued no end entity and there is no path to build.
        EXPECTED.put("ml-dsa-request-signature", "no end entity; signatures ok; requests end-entity refused; " + CRL_OK);
        // RFC 5280 section 6.1.4 (k): the intermediate is not a CA, so it may not sign the issuing CA.
        String notCa = "refused at the intermediate, NOT_CA_CERT: basic constraints check failed: this is not a CA certificate";
        EXPECTED.put("ml-dsa-intermediate-not-ca", "path " + notCa + "; with the CRL " + notCa + "; signatures ok; requests ok; " + CRL_OK);
        // Section 6.1.4 (l) and (m): the intermediate's pathLenConstraint 0 leaves no room for the issuing CA.
        String tooLong = "refused at the issuing, PATH_TOO_LONG: basic constraints check failed: pathLenConstraint violated"
            + " - this cert must be the last cert in the certification path";
        EXPECTED.put("ml-dsa-path-length", "path " + tooLong + "; with the CRL " + tooLong + "; signatures ok; requests ok; " + CRL_OK);
        EXPECTED.put("ml-dsa-beyond-issuer", GOOD);
        // Section 6.1.4 (n): the issuing CA may not sign certificates.
        String keyUsage = "refused at the issuing, INVALID_KEY_USAGE: CA key usage check failed: keyCertSign bit is not set";
        EXPECTED.put("ml-dsa-no-cert-sign", "path " + keyUsage + "; with the CRL " + keyUsage + "; signatures ok; requests ok; " + CRL_OK);
        EXPECTED.put("ml-dsa-revoked", "path ok; with the CRL refused at the end-entity, REVOKED: Certificate has been revoked,"
            + " reason: KEY_COMPROMISE; signatures ok; requests ok; CRL signature ok, current true, end entity on it true");
        EXPECTED.put("ml-dsa-stale-crl", "path ok; with the CRL ok (15 minutes later: refused at the end-entity,"
            + " UNDETERMINED_REVOCATION_STATUS: Could not determine revocation status); signatures ok; requests ok;"
            + " CRL signature ok, current false, end entity on it false");
        // A CRL that does not verify under the issuing CA's key is not used, and there is no other.
        EXPECTED.put("ml-dsa-crl-other-key", "path ok; with the CRL refused at the end-entity, UNDETERMINED_REVOCATION_STATUS:"
            + " Could not determine revocation status; signatures ok; requests ok; CRL signature refused, current true, end entity on it false");
        EXPECTED.put("ml-dsa-crl-number", GOOD);
        // Section 6.3.3 (f): an issuer without cRLSign does not make a CRL that can be used, and there is no other.
        EXPECTED.put("ml-dsa-no-crl-sign", "path ok; with the CRL refused at the end-entity, UNDETERMINED_REVOCATION_STATUS:"
            + " Could not determine revocation status; signatures ok; requests ok; " + CRL_OK);
    }

    public static void main(String[] args) throws Exception {
        if (args.length != 1) {
            System.err.println("usage: JdkX509Agrees <PKI_EXPORT_DIR>/enterprise-pki");
            System.exit(2);
        }
        Path dir = Path.of(args[0]);
        CertificateFactory x509 = CertificateFactory.getInstance("X.509");
        int bad = 0;
        List<String> seen = new ArrayList<>();
        List<String> otherwise = new ArrayList<>();
        for (String line : Files.readAllLines(dir.resolve("cases.tsv"))) {
            String[] f = line.split("\t");
            if (f.length < 5 || f[4].contains("id-")) {
                continue; // a composite tier: the JDK has none
            }
            String said = describe(x509, dir.resolve("hierarchies"), f[0], new Date(Long.parseLong(f[3]) + 60_000));
            seen.add(f[0]);
            if (!asCaSays(f[1], f[2], said)) {
                otherwise.add(f[0]);
            }
            String want = EXPECTED.get(f[0]);
            if (said.equals(want)) {
                System.out.println("ok   " + f[0] + ": " + said);
            } else {
                System.out.println("FAIL " + f[0] + ": " + said + "\n     pinned: " + (want == null ? "nothing" : want));
                bad++;
            }
        }
        for (String name : EXPECTED.keySet()) {
            if (!seen.contains(name)) {
                System.out.println("FAIL " + name + ": pinned but not in cases.tsv");
                bad++;
            }
        }
        if (bad > 0 || seen.isEmpty()) {
            System.exit(1);
        }
        System.out.println(jdk() + " says of /ca's " + seen.size() + " ML-DSA hierarchies what is pinned: "
            + (seen.size() - otherwise.size()) + " as /ca says, " + otherwise.size() + " otherwise ("
            + String.join(", ", otherwise) + ")");
    }

    /**
     * Whether the JDK says of a hierarchy what /ca does: cases.tsv names the breakage and the tier whose checks show it
     * ("-" for a good hierarchy). A good one must pass everything; a broken request must be refused at its tier; any
     * other breakage must have the path refused at that tier, without revocation or with the CRL at the time asked.
     */
    static boolean asCaSays(String broken, String tier, String said) {
        if (broken.equals("-")) {
            return said.equals(GOOD);
        }
        if (broken.equals("request-signature")) {
            return said.contains("requests " + tier + " refused");
        }
        return said.startsWith("path refused at the " + tier + ",") || said.contains("; with the CRL refused at the " + tier + ",");
    }

    /** The JDK's version by JEP 322's elements, and who built it. */
    static String jdk() {
        Runtime.Version v = Runtime.version();
        return "JDK " + v.feature() + "." + v.interim() + "." + v.update() + " patch " + v.patch()
            + ", build " + v.build().orElse(0) + " (" + System.getProperty("java.vendor") + ")";
    }

    private static String describe(CertificateFactory x509, Path h, String name, Date at) throws Exception {
        X509Certificate[] certs = new X509Certificate[TIERS.length];
        for (int i = 0; i < TIERS.length; i++) {
            Path p = h.resolve(name + "-" + i + "-" + TIERS[i] + ".pem");
            if (Files.exists(p)) {
                certs[i] = (X509Certificate) x509.generateCertificate(new ByteArrayInputStream(Files.readAllBytes(p)));
            }
        }
        Path crlFile = h.resolve(name + "-crl.pem");
        X509CRL crl = Files.exists(crlFile) ? (X509CRL) x509.generateCRL(new ByteArrayInputStream(Files.readAllBytes(crlFile))) : null;

        List<String> parts = new ArrayList<>();
        if (certs[3] == null) {
            parts.add("no end entity");
        } else {
            parts.add("path " + validate(x509, certs, at, null));
            if (crl == null) {
                parts.add("with the CRL none");
            } else {
                String now = validate(x509, certs, at, crl);
                String later = validate(x509, certs, new Date(at.getTime() + 15 * 60_000), crl);
                parts.add("with the CRL " + now + (later.equals(now) ? "" : " (15 minutes later: " + later + ")"));
            }
        }
        List<String> signatures = new ArrayList<>();
        for (int i = 1; i < TIERS.length; i++) {
            if (certs[i] != null && !verifies(certs[i], certs[i - 1].getPublicKey())) {
                signatures.add(TIERS[i] + " refused");
            }
        }
        parts.add("signatures " + (signatures.isEmpty() ? "ok" : String.join(", ", signatures)));
        List<String> requests = new ArrayList<>();
        for (int i = 1; i < TIERS.length; i++) {
            Path p = h.resolve(name + "-" + i + "-" + TIERS[i] + "-request.pem");
            if (Files.exists(p) && !requestVerifies(pem(Files.readString(p), "CERTIFICATE REQUEST"))) {
                requests.add(TIERS[i] + " refused");
            }
        }
        parts.add("requests " + (requests.isEmpty() ? "ok" : String.join(", ", requests)));
        if (crl != null && certs[2] != null) {
            boolean signature;
            try {
                crl.verify(certs[2].getPublicKey());
                signature = true;
            } catch (Exception e) {
                signature = false;
            }
            boolean current = !at.before(crl.getThisUpdate()) && crl.getNextUpdate() != null && at.before(crl.getNextUpdate());
            parts.add("CRL signature " + (signature ? "ok" : "refused") + ", current " + current
                + ", end entity on it " + (certs[3] != null && crl.isRevoked(certs[3])));
        }
        return String.join("; ", parts);
    }

    /** "ok", or where and why the PKIX validator refuses the path; with a CRL, the end entity's revocation from it. */
    private static String validate(CertificateFactory x509, X509Certificate[] c, Date at, X509CRL crl) throws Exception {
        CertPathValidator validator = CertPathValidator.getInstance("PKIX");
        PKIXParameters params = new PKIXParameters(Set.of(new TrustAnchor(c[0], null)));
        params.setDate(at);
        if (crl == null) {
            params.setRevocationEnabled(false);
        } else {
            params.addCertStore(CertStore.getInstance("Collection", new CollectionCertStoreParameters(List.of(crl))));
            PKIXRevocationChecker revocation = (PKIXRevocationChecker) validator.getRevocationChecker();
            revocation.setOptions(EnumSet.of(PKIXRevocationChecker.Option.ONLY_END_ENTITY,
                PKIXRevocationChecker.Option.PREFER_CRLS, PKIXRevocationChecker.Option.NO_FALLBACK));
            params.addCertPathChecker(revocation);
        }
        try {
            validator.validate(x509.generateCertPath(List.of(c[3], c[2], c[1])), params);
            return "ok";
        } catch (CertPathValidatorException e) {
            int index = e.getIndex();
            // A revoked certificate's message goes on with the date and the CRL's issuer; the reason is enough.
            String message = e.getMessage().replaceFirst(", revocation date: .*", "");
            return "refused at the " + (index >= 0 && index < 3 ? TIERS[3 - index] : "index " + index) + ", "
                + e.getReason() + ": " + message;
        }
    }

    private static boolean verifies(X509Certificate cert, PublicKey issuer) {
        try {
            cert.verify(issuer);
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * A request's signature under the key it carries, over its certificationRequestInfo as it was signed: the bytes
     * are cut from the DER, so nothing is re-encoded (RFC 2986 section 4).
     */
    static boolean requestVerifies(byte[] der) {
        try {
            Der request = Der.read(der, 0);
            Der info = Der.read(request.content(), 0);
            Der algorithm = Der.read(request.content(), info.end());
            Der signature = Der.read(request.content(), algorithm.end());
            Der version = Der.read(info.content(), 0);
            Der subject = Der.read(info.content(), version.end());
            Der spki = Der.read(info.content(), subject.end());
            String keyOid = oid(Der.read(Der.read(spki.content(), 0).content(), 0).content());
            String signedWith = oid(Der.read(algorithm.content(), 0).content());
            PublicKey key = KeyFactory.getInstance(keyOid).generatePublic(new X509EncodedKeySpec(spki.whole()));
            byte[] bits = signature.content();
            if (signature.tag() != 0x03 || bits.length < 1 || bits[0] != 0) {
                return false;
            }
            Signature s = Signature.getInstance(signedWith);
            s.initVerify(key);
            s.update(info.whole());
            return s.verify(Arrays.copyOfRange(bits, 1, bits.length));
        } catch (Exception e) {
            return false;
        }
    }

    /** One DER element of `in` at `at`: its tag, the whole element, its contents, and where the next one starts. */
    record Der(int tag, byte[] whole, byte[] content, int end) {
        static Der read(byte[] in, int at) {
            int tag = in[at] & 0xff;
            int first = in[at + 1] & 0xff;
            int header = 2;
            int length = first;
            if (first >= 0x80) {
                int n = first - 0x80;
                length = 0;
                for (int i = 0; i < n; i++) {
                    length = (length << 8) | (in[at + 2 + i] & 0xff);
                }
                header += n;
            }
            return new Der(tag, Arrays.copyOfRange(in, at, at + header + length),
                Arrays.copyOfRange(in, at + header, at + header + length), at + header + length);
        }
    }

    /** An OBJECT IDENTIFIER's contents in dotted form. */
    static String oid(byte[] c) {
        StringBuilder out = new StringBuilder();
        long value = 0;
        boolean first = true;
        for (byte b : c) {
            value = (value << 7) | (b & 0x7f);
            if ((b & 0x80) == 0) {
                if (first) {
                    int arc = value < 80 ? (int) (value / 40) : 2;
                    out.append(arc).append('.').append(value - 40L * arc);
                    first = false;
                } else {
                    out.append('.').append(value);
                }
                value = 0;
            }
        }
        return out.toString();
    }

    /** The first PEM block with `label`. */
    static byte[] pem(String text, String label) {
        String begin = "-----BEGIN " + label + "-----";
        int from = text.indexOf(begin);
        int to = text.indexOf("-----END " + label + "-----", from);
        return Base64.getMimeDecoder().decode(text.substring(from + begin.length(), to));
    }
}
