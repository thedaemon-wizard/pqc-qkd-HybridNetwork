/*
 * Bouncy Castle 1.87 and /pki's CMS SignedData with Composite ML-DSA (RFC 10082), both ways (VERIFICATION_CHECKLIST
 * row 4.4f.22).
 *
 * Usage: java -cp <bcprov:bcutil:bcpkix 1.87> CmsSignedAgrees.java DIR
 *
 * DIR is the enterprise-pki/cms-signed/ that src/lib/pki/cmsSignedExport.test.ts writes. Bouncy Castle:
 *   - for each line of cases.tsv, verifies the SignedData with the certificate named there: exactly one signer, and
 *     SignerInformation.verify, which with signed attributes also recomputes the message digest; a SignedData it
 *     cannot read or verify counts as refused, and the outcome must be the one named there;
 *   - signs content.txt with each of the 18 composites' keys and certificates (CMSSignedDataGenerator, signed
 *     attributes, the certificate included, the digest its DefaultDigestAlgorithmIdentifierFinder picks), writing
 *     bc-<name>.p7s in DER (CMSSignedData.getEncoded("DER")), which src/lib/pki/cmsSignedFromBc.test.ts checks with
 *     the page's checks. Bouncy Castle's own getEncoded() writes BER, with indefinite lengths, which the CMS allows
 *     outside the signed attributes (RFC 5652 section 5.3) and the page, which reads DER only, refuses: the one with
 *     id-MLDSA65-ECDSA-P256-SHA512 is also written as it comes, bc-ber-<name>.p7s, so that the test pins that difference.
 * It prints one line per disagreement and a summary, and exits 1 on any disagreement or when there is nothing to check.
 */
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.Security;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.TreeSet;

import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaCertStore;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.CMSSignedDataGenerator;
import org.bouncycastle.cms.SignerInformation;
import org.bouncycastle.cms.jcajce.JcaSignerInfoGeneratorBuilder;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.util.io.pem.PemReader;

public class CmsSignedAgrees {
    static final String BER_NAME = "id-MLDSA65-ECDSA-P256-SHA512";

    static byte[] pem(Path p) throws Exception {
        try (PemReader r = new PemReader(Files.newBufferedReader(p))) {
            return r.readPemObject().getContent();
        }
    }

    public static void main(String[] args) throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        Path dir = Paths.get(args[0]);
        List<String> fails = new ArrayList<>();
        int verified = 0, refused = 0;
        for (String line : Files.readAllLines(dir.resolve("cases.tsv"))) {
            if (line.isBlank()) continue;
            String[] f = line.split("\t");
            X509CertificateHolder cert = new X509CertificateHolder(pem(dir.resolve(f[1])));
            String got;
            try {
                CMSSignedData sd = new CMSSignedData(Files.readAllBytes(dir.resolve(f[0])));
                Collection<SignerInformation> signers = sd.getSignerInfos().getSigners();
                got = signers.size() == 1
                    && signers.iterator().next().verify(new JcaSimpleSignerInfoVerifierBuilder().setProvider("BC").build(cert))
                    ? "verifies" : "refused";
            } catch (Exception e) {
                got = "refused";
            }
            if (got.equals("verifies")) verified++; else refused++;
            if (!got.equals(f[2])) fails.add("FAIL " + f[0] + ": Bouncy Castle makes it '" + got + "', the page says '" + f[2] + "'");
        }

        byte[] content = Files.readAllBytes(dir.resolve("content.txt"));
        TreeSet<String> names = new TreeSet<>();
        try (DirectoryStream<Path> keys = Files.newDirectoryStream(dir, "*.key")) {
            for (Path k : keys) names.add(k.getFileName().toString().replaceFirst("\\.key$", ""));
        }
        int signed = 0;
        for (String name : names) {
            String bcName = name.replaceFirst("^id-", "");
            try {
                PrivateKey key = KeyFactory.getInstance(bcName, "BC").generatePrivate(new PKCS8EncodedKeySpec(pem(dir.resolve(name + ".key"))));
                X509CertificateHolder cert = new X509CertificateHolder(pem(dir.resolve(name + ".pem")));
                ContentSigner signer = new JcaContentSignerBuilder(bcName).setProvider("BC").build(key);
                CMSSignedDataGenerator gen = new CMSSignedDataGenerator();
                gen.addSignerInfoGenerator(new JcaSignerInfoGeneratorBuilder(new JcaDigestCalculatorProviderBuilder().setProvider("BC").build())
                    .build(signer, cert));
                gen.addCertificates(new JcaCertStore(List.of(cert)));
                CMSSignedData sd = gen.generate(new CMSProcessableByteArray(content), true);
                Files.write(dir.resolve("bc-" + name + ".p7s"), sd.getEncoded(ASN1Encoding.DER));
                if (name.equals(BER_NAME)) Files.write(dir.resolve("bc-ber-" + name + ".p7s"), sd.getEncoded());
                signed++;
            } catch (Exception e) {
                fails.add("FAIL " + name + ": Bouncy Castle cannot sign with it: " + e);
            }
        }

        fails.forEach(System.out::println);
        int cases = verified + refused;
        if (cases == 0 || names.isEmpty()) {
            System.out.println("nothing to check");
            System.exit(1);
        }
        System.out.println("Bouncy Castle 1.87 agrees with /pki on " + cases + " CMS SignedData with Composite ML-DSA ("
            + verified + " verified, RFC 10082's example and one naming its signer by subjectKeyIdentifier among them; " + refused + " refused, a bit changed in the content or"
            + " either half of the signature, or an algorithm substituted in CMSAlgorithmProtection) and signs with all " + signed + " of " + names.size() + " composites");
        System.exit(fails.isEmpty() ? 0 : 1);
    }
}
