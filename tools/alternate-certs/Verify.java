import java.io.FileInputStream;
import java.security.cert.CertPathValidator;
import java.security.cert.CertPathValidatorException;
import java.security.cert.CertificateFactory;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.util.List;
import java.util.Set;

/**
 * The JDK's CertPathValidator on one certificate, for verifiers_agree.py: java Verify.java ROOT LEAF. It exits 0 if
 * the validator takes LEAF under ROOT now, without revocation, and 1 with its error if not. The JDK gives a program no
 * public check of a host name, so none is made.
 */
public class Verify {
    public static void main(String[] args) throws Exception {
        CertificateFactory x509 = CertificateFactory.getInstance("X.509");
        X509Certificate root = (X509Certificate) x509.generateCertificate(new FileInputStream(args[0]));
        X509Certificate leaf = (X509Certificate) x509.generateCertificate(new FileInputStream(args[1]));
        PKIXParameters parameters = new PKIXParameters(Set.of(new TrustAnchor(root, null)));
        parameters.setRevocationEnabled(false);
        try {
            CertPathValidator.getInstance("PKIX").validate(x509.generateCertPath(List.of(leaf)), parameters);
        } catch (CertPathValidatorException e) {
            System.out.println(e.getReason() + ": " + e.getMessage());
            System.exit(1);
        }
    }
}
