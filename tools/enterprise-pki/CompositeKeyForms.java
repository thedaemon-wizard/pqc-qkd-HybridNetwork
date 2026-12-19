/*
 * Which encodings of a composite ML-DSA public key Bouncy Castle's KeyFactory takes (checklist row 4.4h.110).
 *
 * RFC 10073 section 5.1 puts a composite public key in the subjectPublicKey BIT STRING as the concatenation
 * mldsaPK || tradPK, and /ca writes it so and reads only that (src/lib/pki/composite.test.ts). Bouncy Castle 1.87's
 * composite KeyFactory also took a SEQUENCE of the two halves, as two OCTET STRINGs or two BIT STRINGs, which gives
 * one key a second SubjectPublicKeyInfo; on its main, from bcgit/bc-java commit 7b6d1e7783 (2026-12-12; "only the
 * mldsaPK || tradPK concatenation ... is now accepted", its release notes for 1.88), it takes the concatenation alone.
 *
 * For the self-signed certificate of each of the 18 composites of RFC 10073 Appendix E (appendix-e/<id>.pem under the
 * directory services/webui-frontend/src/lib/pki/enterprisePkiExport.test.ts writes), this asks the provider's
 * KeyFactory for the algorithm's OID to read the certificate's SubjectPublicKeyInfo as it is, and the same key with its
 * subjectPublicKey as each of the two SEQUENCE forms, the halves split at the ML-DSA key's length (1312, 1952 or 2592
 * bytes). Every certificate's own form must be read, as the key the certificate has; the SEQUENCE forms are counted,
 * and the counts must be the ones given:
 *
 *   java -cp bcprov.jar:bcutil.jar -Dbc.version=1.87 -Dbc.sequence=18 tools/enterprise-pki/CompositeKeyForms.java <dir>
 *
 * bc.version is the version the provider must report the start of (1.8799 is what the provider of main, 1.88-SNAPSHOT,
 * reports), and bc.sequence how many keys of the 18 each SEQUENCE form must be read for: 18 for 1.87, 0 for main.
 * Exits 1 on any disagreement.
 */
import java.io.Reader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Security;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;

import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.DERBitString;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.x509.Certificate;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.util.io.pem.PemReader;

public final class CompositeKeyForms {
    private static int problems = 0;

    private static void problem(String what) {
        problems++;
        System.out.println("FAIL " + what);
    }

    /** The ML-DSA public key's length for a composite OID's arc (RFC 10073 section 6: 37-40 ML-DSA-44, 41-48 -65, 49-54 -87). */
    private static int mldsaLength(int arc) {
        return arc <= 40 ? 1312 : arc <= 48 ? 1952 : 2592;
    }

    private static boolean reads(KeyFactory kf, byte[] spki) {
        try {
            kf.generatePublic(new X509EncodedKeySpec(spki));
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    public static void main(String[] args) throws Exception {
        if (args.length != 1) {
            System.err.println("usage: CompositeKeyForms <dir>");
            System.exit(2);
        }
        String version = System.getProperty("bc.version", "1.87");
        int expected = Integer.parseInt(System.getProperty("bc.sequence", "18"));
        BouncyCastleProvider bc = new BouncyCastleProvider();
        Security.addProvider(bc);
        if (!bc.getVersionStr().startsWith(version)) {
            problem("the provider is Bouncy Castle " + bc.getVersionStr() + ", not " + version);
        }
        Path e = Path.of(args[0]).resolve("appendix-e");
        int keys = 0, octets = 0, bits = 0;
        for (String id : Files.readAllLines(e.resolve("samples.tsv"))) {
            if (id.isBlank() || id.startsWith("id-ML-DSA-")) {
                continue;
            }
            byte[] der;
            try (Reader r = Files.newBufferedReader(e.resolve(id + ".pem")); PemReader pem = new PemReader(r)) {
                der = pem.readPemObject().getContent();
            }
            // The certificate's SubjectPublicKeyInfo as its bytes are, read with Bouncy Castle's ASN.1 classes alone.
            SubjectPublicKeyInfo info = Certificate.getInstance(der).getSubjectPublicKeyInfo();
            byte[] own = info.getEncoded();
            String oid = info.getAlgorithm().getAlgorithm().getId();
            if (!oid.startsWith("1.3.6.1.5.5.7.6.")) {
                problem(id + ": its key's algorithm is " + oid + ", not a composite");
                continue;
            }
            int arc = Integer.parseInt(oid.substring("1.3.6.1.5.5.7.6.".length()));
            KeyFactory kf = KeyFactory.getInstance(oid, "BC");
            byte[] body = info.getPublicKeyData().getOctets();
            int n = mldsaLength(arc);
            byte[] mldsa = Arrays.copyOfRange(body, 0, n);
            byte[] trad = Arrays.copyOfRange(body, n, body.length);
            keys++;
            if (!reads(kf, own)) {
                problem(id + ": the certificate's own key, the concatenation, is not read");
                continue;
            }
            PublicKey back = kf.generatePublic(new X509EncodedKeySpec(own));
            if (!Arrays.equals(back.getEncoded(), own)) {
                problem(id + ": the key read is not encoded back as the certificate's");
            }
            byte[] asOctets = new SubjectPublicKeyInfo(info.getAlgorithm(),
                new DERSequence(new ASN1Encodable[] {new DEROctetString(mldsa), new DEROctetString(trad)}).getEncoded()).getEncoded();
            byte[] asBits = new SubjectPublicKeyInfo(info.getAlgorithm(),
                new DERSequence(new ASN1Encodable[] {new DERBitString(mldsa), new DERBitString(trad)}).getEncoded()).getEncoded();
            boolean o = reads(kf, asOctets), b = reads(kf, asBits);
            octets += o ? 1 : 0;
            bits += b ? 1 : 0;
            System.out.println((o ? "reads " : "refuses ") + "a SEQUENCE of two OCTET STRINGs, " + (b ? "reads " : "refuses ")
                + "a SEQUENCE of two BIT STRINGs: " + id);
        }
        if (keys != 18) {
            problem(keys + " composite keys, not 18");
        }
        if (octets != expected || bits != expected) {
            problem("the SEQUENCE forms are read for " + octets + " and " + bits + " keys, not " + expected);
        }
        if (problems > 0) {
            System.out.println(problems + " disagreement(s)");
            System.exit(1);
        }
        System.out.println("Bouncy Castle " + bc.getVersionStr() + " reads the " + keys + " composite keys of RFC 10073 Appendix E as their "
            + "certificates have them; a SEQUENCE of the two halves as OCTET STRINGs for " + octets + ", as BIT STRINGs for " + bits);
    }
}
