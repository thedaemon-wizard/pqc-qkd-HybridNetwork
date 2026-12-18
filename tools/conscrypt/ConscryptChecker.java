/*
 * The checker of VERIFICATION_CHECKLIST row 4.4f.29 (CI-only): Conscrypt 2.10.0 (google/conscrypt, Apache-2.0), the
 * Java security provider over BoringSSL, from the jar Maven Central publishes (org.conscrypt:conscrypt-openjdk-uber,
 * its native library for each platform inside), answers the questions
 * services/webui-frontend/src/lib/pki/conscryptInterop.test.ts asks about /pki's keys, signatures and certificates.
 *
 *   java -cp conscrypt-openjdk-uber-2.10.0.jar tools/conscrypt/ConscryptChecker.java
 *
 * It holds Conscrypt's provider as an object and never installs it in java.security: every KeyFactory,
 * KeyPairGenerator, Signature and CertificateFactory comes from that object, by name or by OID, so nothing falls back
 * to the JDK's own ML-DSA. It reads one JSON object per line on stdin and writes one answer per line on stdout, in
 * order; binary values are standard base64. Its first line names Conscrypt, the BoringSSL commit its jar's manifest
 * gives (BoringSSL-Version) and the JDK.
 *
 *   {"op":"algorithms"}                         each Signature, KeyFactory and KeyPairGenerator of Conscrypt's whose
 *                                               name begins with ML-DSA or MLDSA, with its aliases
 *   {"op":"generate","alg":A}                   a new key pair of A: its getEncoded(), X.509 and PKCS#8
 *   {"op":"encode","alg":A,"public":P,"publicFormat":F,"private":K,"privateFormat":G}
 *                                               A's KeyFactory reads the key or keys given, F "X.509" or "raw" and G
 *                                               "PKCS#8" or "raw", and gives their getEncoded()
 *   {"op":"sign","alg":A,"private":K,"privateFormat":G,"message":M}
 *                                               Signature A, with the private key A's KeyFactory reads, signs M
 *   {"op":"verify","alg":A,"public":P,"publicFormat":F,"message":M,"signature":S}
 *                                               whether Signature A, with the public key A's KeyFactory reads, takes S
 *                                               over M
 *   {"op":"certificate","certificate":C,"issuer":P,"issuerAlg":O}
 *                                               Conscrypt's CertificateFactory reads the certificate C; the KeyFactory
 *                                               of O, the issuer key's algorithm, reads the issuer's
 *                                               SubjectPublicKeyInfo P; the Signature of the OID the certificate's
 *                                               signatureAlgorithm names verifies its signature over its
 *                                               TBSCertificate, and so does X509Certificate.verify(key, provider)
 *
 * A is a name of Conscrypt's or an OID: ML-DSA-44, ML-DSA-65 or ML-DSA-87, or a composite's name in RFC 10073
 * section 6 without its "id-", such as MLDSA65-ECDSA-P256-SHA512, which is how Conscrypt names it. The answer is
 * {"ok":true,...} or {"ok":false,"error":"..."}, the exception Conscrypt threw, and the exit status 0 either way; a
 * request it cannot read exits 2.
 */
import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.InputStreamReader;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.EncodedKeySpec;
import java.security.spec.KeySpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;
import java.util.jar.JarFile;

public final class ConscryptChecker {
    private static final Provider CONSCRYPT = org.conscrypt.Conscrypt.newProvider();
    private static final String[] TYPES = {"Signature", "KeyFactory", "KeyPairGenerator"};

    public static void main(String[] args) throws Exception {
        PrintStream out = new PrintStream(System.out, true, StandardCharsets.UTF_8);
        out.println(new Answer().put("conscrypt", version()).put("boringssl", boringSsl()).put("jdk", jdk()));
        BufferedReader in = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        for (String line; (line = in.readLine()) != null; ) {
            if (line.isBlank()) {
                continue;
            }
            Map<String, String> request;
            try {
                request = Json.object(line);
            } catch (IllegalArgumentException e) {
                System.err.println("a request that is not a flat JSON object: " + e.getMessage());
                System.exit(2);
                return;
            }
            Answer answer;
            try {
                answer = answer(request);
            } catch (Exception e) {
                answer = new Answer(false).put("error", e.toString());
            }
            out.println(answer);
        }
    }

    private static Answer answer(Map<String, String> r) throws Exception {
        switch (r.getOrDefault("op", "")) {
            case "algorithms":
                return algorithms();
            case "generate": {
                KeyPair pair = KeyPairGenerator.getInstance(need(r, "alg"), CONSCRYPT).generateKeyPair();
                return new Answer()
                    .put("public", b64(pair.getPublic().getEncoded())).put("publicFormat", pair.getPublic().getFormat())
                    .put("private", b64(pair.getPrivate().getEncoded())).put("privateFormat", pair.getPrivate().getFormat());
            }
            case "encode": {
                Answer a = new Answer();
                if (r.containsKey("public")) {
                    PublicKey key = publicKey(r);
                    a.put("public", b64(key.getEncoded())).put("publicFormat", key.getFormat())
                        .put("publicAlgorithm", key.getAlgorithm());
                }
                if (r.containsKey("private")) {
                    PrivateKey key = privateKey(r);
                    a.put("private", b64(key.getEncoded())).put("privateFormat", key.getFormat())
                        .put("privateAlgorithm", key.getAlgorithm());
                }
                return a;
            }
            case "sign": {
                Signature s = Signature.getInstance(need(r, "alg"), CONSCRYPT);
                s.initSign(privateKey(r));
                s.update(bytes(r, "message"));
                return new Answer().put("signature", b64(s.sign()));
            }
            case "verify": {
                Signature s = Signature.getInstance(need(r, "alg"), CONSCRYPT);
                s.initVerify(publicKey(r));
                s.update(bytes(r, "message"));
                return new Answer().put("verified", s.verify(bytes(r, "signature")));
            }
            case "certificate":
                return certificate(r);
            default:
                throw new IllegalArgumentException("no op " + r.get("op"));
        }
    }

    /** Conscrypt's own X.509 reading, its KeyFactory for the issuer's key and its Signature for the certificate's OID. */
    private static Answer certificate(Map<String, String> r) throws Exception {
        CertificateFactory x509 = CertificateFactory.getInstance("X.509", CONSCRYPT);
        X509Certificate cert = (X509Certificate) x509.generateCertificate(new ByteArrayInputStream(bytes(r, "certificate")));
        PublicKey issuer = KeyFactory.getInstance(need(r, "issuerAlg"), CONSCRYPT)
            .generatePublic(new X509EncodedKeySpec(bytes(r, "issuer")));
        Signature s = Signature.getInstance(cert.getSigAlgOID(), CONSCRYPT);
        s.initVerify(issuer);
        s.update(cert.getTBSCertificate());
        boolean verified = s.verify(cert.getSignature());
        Answer a = new Answer().put("sigAlgOid", cert.getSigAlgOID()).put("verified", verified);
        try {
            cert.verify(issuer, CONSCRYPT);
            a.put("x509Verify", true);
        } catch (Exception e) {
            a.put("x509Verify", false).put("x509Error", e.toString());
        }
        return a;
    }

    /** The provider's services for ML-DSA and composite ML-DSA, each with the aliases its properties map to it. */
    private static Answer algorithms() {
        List<String> services = new ArrayList<>();
        for (String type : TYPES) {
            TreeSet<String> names = new TreeSet<>();
            for (Provider.Service s : CONSCRYPT.getServices()) {
                if (s.getType().equals(type) && (s.getAlgorithm().startsWith("ML-DSA") || s.getAlgorithm().startsWith("MLDSA"))) {
                    names.add(s.getAlgorithm());
                }
            }
            for (String name : names) {
                TreeSet<String> aliases = new TreeSet<>();
                String prefix = "Alg.Alias." + type + ".";
                for (Object k : CONSCRYPT.keySet()) {
                    String key = k.toString();
                    if (key.startsWith(prefix) && name.equals(CONSCRYPT.getProperty(key))) {
                        aliases.add(key.substring(prefix.length()));
                    }
                }
                services.add(new Answer(null).put("type", type).put("algorithm", name)
                    .putRaw("aliases", Json.array(new ArrayList<>(aliases))).toString());
            }
        }
        return new Answer().putRaw("services", "[" + String.join(",", services) + "]");
    }

    private static PublicKey publicKey(Map<String, String> r) throws Exception {
        String format = r.getOrDefault("publicFormat", "X.509");
        byte[] key = bytes(r, "public");
        return KeyFactory.getInstance(need(r, "alg"), CONSCRYPT).generatePublic(spec(format, key, "X.509"));
    }

    private static PrivateKey privateKey(Map<String, String> r) throws Exception {
        String format = r.getOrDefault("privateFormat", "PKCS#8");
        byte[] key = bytes(r, "private");
        return KeyFactory.getInstance(need(r, "alg"), CONSCRYPT).generatePrivate(spec(format, key, "PKCS#8"));
    }

    /** An encoded key spec: X.509 or PKCS#8 as the JDK has them, or "raw", the format Conscrypt's KeyFactories read too. */
    private static KeySpec spec(String format, byte[] key, String encoded) {
        if (format.equals("raw")) {
            return new EncodedKeySpec(key) {
                @Override
                public String getFormat() {
                    return "raw";
                }
            };
        }
        if (!format.equals(encoded)) {
            throw new IllegalArgumentException("a key format of " + format + " where " + encoded + " or raw is read");
        }
        return encoded.equals("X.509") ? new X509EncodedKeySpec(key) : new PKCS8EncodedKeySpec(key);
    }

    private static String version() {
        org.conscrypt.Conscrypt.Version v = org.conscrypt.Conscrypt.version();
        return v.major() + "." + v.minor() + "." + v.patch();
    }

    /** The BoringSSL commit the jar's manifest names: the jar that holds Conscrypt's classes. */
    private static String boringSsl() throws Exception {
        String jar = org.conscrypt.Conscrypt.class.getProtectionDomain().getCodeSource().getLocation().getPath();
        try (JarFile f = new JarFile(jar)) {
            return f.getManifest().getMainAttributes().getValue("BoringSSL-Version");
        }
    }

    private static String jdk() {
        Runtime.Version v = Runtime.version();
        return "JDK " + v.feature() + "." + v.interim() + "." + v.update() + " patch " + v.patch() + ", build "
            + v.build().orElse(0) + " (" + System.getProperty("java.vendor") + ")";
    }

    private static String need(Map<String, String> r, String key) {
        String v = r.get(key);
        if (v == null) {
            throw new IllegalArgumentException("the request has no " + key);
        }
        return v;
    }

    private static byte[] bytes(Map<String, String> r, String key) {
        return Base64.getDecoder().decode(need(r, key));
    }

    private static String b64(byte[] b) {
        return Base64.getEncoder().encodeToString(b);
    }

    /** One answer line: {"ok":...} and the fields put after it, in order. */
    static final class Answer {
        private final Map<String, String> fields = new LinkedHashMap<>();

        Answer() {
            this(true);
        }

        Answer(Boolean ok) {
            if (ok != null) {
                fields.put("ok", ok.toString());
            }
        }

        Answer put(String key, String value) {
            fields.put(key, Json.string(value));
            return this;
        }

        Answer put(String key, boolean value) {
            fields.put(key, Boolean.toString(value));
            return this;
        }

        Answer putRaw(String key, String json) {
            fields.put(key, json);
            return this;
        }

        @Override
        public String toString() {
            StringBuilder b = new StringBuilder("{");
            for (Map.Entry<String, String> e : fields.entrySet()) {
                if (b.length() > 1) {
                    b.append(',');
                }
                b.append(Json.string(e.getKey())).append(':').append(e.getValue());
            }
            return b.append('}').toString();
        }
    }

    /** As much JSON as the requests need: one object whose values are strings, and strings and arrays to write. */
    static final class Json {
        static Map<String, String> object(String text) {
            Map<String, String> out = new LinkedHashMap<>();
            int[] at = {skip(text, 0)};
            expect(text, at, '{');
            if (peek(text, at) == '}') {
                at[0]++;
            } else {
                while (true) {
                    String key = readString(text, at);
                    expect(text, at, ':');
                    out.put(key, readString(text, at));
                    char c = next(text, at);
                    if (c == '}') {
                        break;
                    }
                    if (c != ',') {
                        throw new IllegalArgumentException("expected , or } at " + (at[0] - 1));
                    }
                }
            }
            if (skip(text, at[0]) != text.length()) {
                throw new IllegalArgumentException("text after the object at " + at[0]);
            }
            return out;
        }

        private static int skip(String t, int i) {
            while (i < t.length() && Character.isWhitespace(t.charAt(i))) {
                i++;
            }
            return i;
        }

        private static char peek(String t, int[] at) {
            at[0] = skip(t, at[0]);
            if (at[0] >= t.length()) {
                throw new IllegalArgumentException("the text ends early");
            }
            return t.charAt(at[0]);
        }

        private static char next(String t, int[] at) {
            char c = peek(t, at);
            at[0]++;
            return c;
        }

        private static void expect(String t, int[] at, char want) {
            char c = next(t, at);
            if (c != want) {
                throw new IllegalArgumentException("expected " + want + " at " + (at[0] - 1));
            }
        }

        private static String readString(String t, int[] at) {
            expect(t, at, '"');
            StringBuilder b = new StringBuilder();
            while (true) {
                if (at[0] >= t.length()) {
                    throw new IllegalArgumentException("a string that does not end");
                }
                char c = t.charAt(at[0]++);
                if (c == '"') {
                    return b.toString();
                }
                if (c != '\\') {
                    b.append(c);
                    continue;
                }
                char e = t.charAt(at[0]++);
                switch (e) {
                    case '"': case '\\': case '/': b.append(e); break;
                    case 'b': b.append('\b'); break;
                    case 'f': b.append('\f'); break;
                    case 'n': b.append('\n'); break;
                    case 'r': b.append('\r'); break;
                    case 't': b.append('\t'); break;
                    case 'u': b.append((char) Integer.parseInt(t.substring(at[0], at[0] + 4), 16)); at[0] += 4; break;
                    default: throw new IllegalArgumentException("an escape \\" + e);
                }
            }
        }

        static String string(String s) {
            StringBuilder b = new StringBuilder("\"");
            for (char c : s.toCharArray()) {
                if (c == '"' || c == '\\') {
                    b.append('\\').append(c);
                } else if (c < 0x20) {
                    b.append(String.format("\\u%04x", (int) c));
                } else {
                    b.append(c);
                }
            }
            return b.append('"').toString();
        }

        static String array(List<String> items) {
            List<String> quoted = new ArrayList<>();
            for (String s : items) {
                quoted.add(string(s));
            }
            return "[" + String.join(",", quoted) + "]";
        }
    }
}
