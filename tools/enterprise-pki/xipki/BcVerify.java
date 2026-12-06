// Bouncy Castle 1.87 (the jars the CI job enterprise-pki builds from submodules/bc-java) verifies each signature
// XiPKI 6.7.1 made (checklist row 4.4h.88): certificates with the issuer's key, CRLs and the sweep with the issuing CA's key.
import org.bouncycastle.cert.X509CRLHolder;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import java.io.FileReader;
import java.nio.file.*;
import java.security.Security;
import java.util.*;

public class BcVerify {
  static Object read(Path p) throws Exception { try (PEMParser r = new PEMParser(new FileReader(p.toFile()))) { return r.readObject(); } }
  public static void main(String[] a) throws Exception {
    Security.insertProviderAt(new BouncyCastleProvider(), 1);
    var b = new JcaContentVerifierProviderBuilder().setProvider("BC");
    int ok = 0, bad = 0;
    try (var ds = Files.list(Path.of(a[0]))) {
      for (Path d : ds.sorted().toList()) {
        if (!Files.exists(d.resolve("0-root.pem"))) continue;
        X509CertificateHolder[] c = new X509CertificateHolder[4];
        String[] f = {"0-root", "1-intermediate", "2-issuing", "3-end-entity"};
        for (int i = 0; i < 4; i++) c[i] = (X509CertificateHolder) read(d.resolve(f[i] + ".pem"));
        List<String> res = new ArrayList<>();
        for (int i = 0; i < 4; i++) {
          boolean v = c[i].isSignatureValid(b.build(c[i == 0 ? 0 : i - 1]));
          res.add(f[i] + "=" + v); if (v) ok++; else bad++;
        }
        for (String crl : new String[] {"crl-empty", "crl-revoked"}) {
          boolean v = ((X509CRLHolder) read(d.resolve(crl + ".pem"))).isSignatureValid(b.build(c[2]));
          res.add(crl + "=" + v); if (v) ok++; else bad++;
        }
        try (var ss = Files.list(d)) {
          for (Path s : ss.filter(p -> p.getFileName().toString().startsWith("sweep-")).sorted().toList()) {
            boolean v = ((X509CertificateHolder) read(s)).isSignatureValid(b.build(c[2]));
            if (v) ok++; else { bad++; res.add(s.getFileName() + "=false"); }
          }
        }
        System.out.println(d.getFileName() + " sig=" + c[0].getSignatureAlgorithm().getAlgorithm() + ": " + res);
      }
    }
    System.out.println("BC " + Security.getProvider("BC").getVersionStr() + ": " + ok + " valid, " + bad + " invalid");
    System.exit(bad == 0 ? 0 : 1);
  }
}
