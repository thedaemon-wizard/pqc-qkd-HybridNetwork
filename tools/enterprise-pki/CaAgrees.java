/*
 * Bouncy Castle 1.87 checks what /ca makes, and RFC 10073's own samples (CI job enterprise-pki).
 *
 * The directory is the enterprise-pki/ that services/webui-frontend/src/lib/pki/enterprisePkiExport.test.ts
 * writes with PKI_EXPORT_DIR set. For each hierarchy in cases.tsv:
 *   - every request (PKCS#10, RFC 2986) is checked with PKCS10CertificationRequest.isSignatureValid,
 *     against the key it carries;
 *   - the path from the root, taken as the trust anchor, to the end entity is validated by Bouncy
 *     Castle's PKIX CertPathValidator (RFC 5280 section 6.1) a minute after the hierarchy was made,
 *     with the end entity's revocation checked from the issuing CA's CRL (<case>-crl.pem) by its
 *     PKIXRevocationChecker, CRLs only and for the end entity only.
 * A good hierarchy, the one whose end entity outlives its issuer (RFC 5280 does not forbid it) and
 * the one whose CRL number does not increase (only a relying party that remembers the last number
 * can tell) must be valid with every request verifying. intermediate-not-ca, path-length,
 * no-cert-sign, revoked, stale-crl, crl-other-key and no-crl-sign must be refused at the tier /ca
 * names, for the reason it names (the three of the path without revocation, as Bouncy Castle would
 * otherwise look for the root's CRL first, see PATH_BREAKAGES). request-signature must have an
 * end-entity request that does not verify, and no end entity.
 * For each sample of RFC 10073 Appendix E, its self-signed certificate must verify, s over m,
 * sWithContext over m under the appendix's context, and neither under the other's context.
 *
 *   java -cp bcprov.jar:bcutil.jar:bcpkix.jar tools/enterprise-pki/CaAgrees.java <PKI_EXPORT_DIR>/enterprise-pki
 *
 * The provider must be Bouncy Castle 1.87, or the version -Dbc.version gives the start of.
 *
 * Exits 1 on any disagreement, or when there is nothing to check.
 */
import java.io.IOException;
import java.io.InputStream;
import java.io.Reader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PublicKey;
import java.security.Security;
import java.security.Signature;
import java.security.cert.CertPathValidator;
import java.security.cert.CertStore;
import java.security.cert.CollectionCertStoreParameters;
import java.security.cert.CertPathValidatorException;
import java.security.cert.CertificateFactory;
import java.security.cert.PKIXParameters;
import java.security.cert.PKIXRevocationChecker;
import java.security.cert.TrustAnchor;
import java.security.cert.X509CRL;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Date;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.bouncycastle.jcajce.spec.ContextParameterSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.util.io.pem.PemReader;

public final class CaAgrees {
    private static final String[] TIERS = {"root", "intermediate", "issuing", "end-entity"};

    /** Bouncy Castle's reason for each breakage RFC 5280 section 6.1.4 refuses: steps (k), (l) and (n). */
    private static final Map<String, String> REFUSED = Map.of(
        "intermediate-not-ca", "Not a CA certificate",
        "path-length", "Max path length not greater than zero",
        "no-cert-sign", "does not permit key signing",
        "revoked", "Certificate revocation after",
        // A CRL past its nextUpdate is left out by Bouncy Castle's CRL selection for the time asked, so none is found.
        "stale-crl", "No CRLs found for issuer",
        "crl-other-key", "Cannot verify CRL",
        "no-crl-sign", "does not permit CRL signing");

    /**
     * The breakages of the path itself, validated without revocation: with the revocation checker set to
     * end entities only, Bouncy Castle counts an intermediate without cA as an end entity and first looks for
     * the root's CRL, which /ca does not publish, so its reason would be that rather than the one /ca names.
     */
    private static final Set<String> PATH_BREAKAGES = Set.of("intermediate-not-ca", "path-length", "no-cert-sign");

    private static CertificateFactory x509;
    private static int problems = 0;
    private static int crls = 0;

    public static void main(String[] args) throws Exception {
        if (args.length != 1) {
            System.err.println("usage: CaAgrees <dir>");
            System.exit(2);
        }
        BouncyCastleProvider bc = new BouncyCastleProvider();
        Security.addProvider(bc);
        x509 = CertificateFactory.getInstance("X.509", "BC");
        // 1.87, the submodule's release; the CI job pki-upstream gives -Dbc.version=1.8799, what the provider of Bouncy Castle's
        // main (1.88-SNAPSHOT) reports itself as (row 4.4h.110).
        String version = System.getProperty("bc.version", "1.87");
        if (!bc.getVersionStr().startsWith(version)) {
            problem("the provider is Bouncy Castle " + bc.getVersionStr() + ", not " + version);
        }
        Path dir = Path.of(args[0]);

        int hierarchies = 0, requests = 0, refused = 0;
        for (String line : Files.readAllLines(dir.resolve("cases.tsv"))) {
            if (line.isBlank()) {
                continue;
            }
            String[] f = line.split("\t");
            int[] r = hierarchy(dir.resolve("hierarchies"), f[0], f[1], f[2], Long.parseLong(f[3]));
            hierarchies++;
            requests += r[0];
            refused += r[1];
        }

        Path e = dir.resolve("appendix-e");
        byte[] m = Files.readAllBytes(e.resolve("m.bin"));
        byte[] ctx = Files.readAllBytes(e.resolve("ctx.bin"));
        int samples = 0;
        for (String id : Files.readAllLines(e.resolve("samples.tsv"))) {
            if (!id.isBlank()) {
                sample(e, id, m, ctx);
                samples++;
            }
        }

        if (hierarchies == 0 || samples == 0) {
            problem("nothing to check: " + hierarchies + " hierarchies, " + samples + " samples");
        }
        if (problems > 0) {
            System.out.println(problems + " disagreement(s)");
            System.exit(1);
        }
        System.out.println("Bouncy Castle " + bc.getVersionStr() + " agrees with /ca on " + hierarchies + " hierarchies: "
            + requests + " requests verify, " + refused + " broken ones are refused for the reason /ca names, "
            + crls + " CRLs read; "
            + "RFC 10073 Appendix E: " + samples + " samples verify");
    }

    /** Returns {requests that verified, breakages refused as expected}. */
    private static int[] hierarchy(Path dir, String name, String broken, String tier, long madeAt) throws Exception {
        int verified = 0;
        List<String> found = new ArrayList<>();
        for (int i = 1; i < TIERS.length; i++) {
            PKCS10CertificationRequest req = new PKCS10CertificationRequest(pem(dir.resolve(stem(name, i) + "-request.pem")));
            boolean ok = req.isSignatureValid(new JcaContentVerifierProviderBuilder().setProvider("BC").build(req.getSubjectPublicKeyInfo()));
            boolean expected = !(broken.equals("request-signature") && i == 3);
            if (ok != expected) {
                found.add("the " + TIERS[i] + " request " + (ok ? "verifies" : "does not verify"));
            }
            if (ok) {
                verified++;
            }
        }

        int refusedAsNamed = 0;
        Path endEntity = dir.resolve(stem(name, 3) + ".pem");
        if (broken.equals("request-signature")) {
            if (Files.exists(endEntity)) {
                found.add("an end entity was issued from a request that does not verify");
            } else {
                refusedAsNamed++;
            }
        } else {
            X509Certificate[] c = new X509Certificate[TIERS.length];
            for (int i = 0; i < TIERS.length; i++) {
                c[i] = certificate(dir.resolve(stem(name, i) + ".pem"));
            }
            PKIXParameters params = new PKIXParameters(Set.of(new TrustAnchor(c[0], null)));
            params.setDate(new Date(madeAt + 60_000));
            CertPathValidator validator = CertPathValidator.getInstance("PKIX", "BC");
            Path crlFile = dir.resolve(name + "-crl.pem");
            if (Files.exists(crlFile) && !PATH_BREAKAGES.contains(broken)) {
                X509CRL crl;
                try (InputStream in = Files.newInputStream(crlFile)) {
                    crl = (X509CRL) x509.generateCRL(in);
                }
                params.addCertStore(CertStore.getInstance("Collection", new CollectionCertStoreParameters(List.of(crl)), "BC"));
                PKIXRevocationChecker revocation = (PKIXRevocationChecker) validator.getRevocationChecker();
                revocation.setOptions(EnumSet.of(PKIXRevocationChecker.Option.ONLY_END_ENTITY,
                    PKIXRevocationChecker.Option.PREFER_CRLS, PKIXRevocationChecker.Option.NO_FALLBACK));
                params.addCertPathChecker(revocation);
                crls++;
            } else {
                params.setRevocationEnabled(false);
            }
            String verdict;
            try {
                validator.validate(x509.generateCertPath(List.of(c[3], c[2], c[1])), params);
                verdict = "valid";
            } catch (CertPathValidatorException ex) {
                int index = ex.getIndex();
                String why = ex.getMessage() + (ex.getCause() != null && ex.getCause().getMessage() != null
                    && !ex.getCause().getMessage().equals(ex.getMessage()) ? " (" + ex.getCause().getMessage() + ")" : "");
                verdict = "refused at the " + (index >= 0 && index < 3 ? TIERS[3 - index] : "index " + index) + ": " + why;
            }
            String reason = REFUSED.get(broken);
            if (reason == null) {
                if (!verdict.equals("valid")) {
                    found.add("the path is " + verdict);
                }
            } else if (verdict.startsWith("refused at the " + tier + ": ") && verdict.contains(reason)) {
                refusedAsNamed++;
            } else {
                found.add("expected refused at the " + tier + " (" + reason + "), but the path is " + verdict);
            }
        }

        if (found.isEmpty()) {
            System.out.println("ok   " + name + ": " + verified + " requests verify"
                + (REFUSED.containsKey(broken) ? ", refused at the " + tier + " as /ca names"
                : broken.equals("request-signature") ? ", the broken one is not issued" : ", the path is valid"));
        } else {
            for (String s : found) {
                problem(name + ": " + s);
            }
        }
        return new int[] {verified, refusedAsNamed};
    }

    private static void sample(Path dir, String id, byte[] m, byte[] ctx) throws Exception {
        X509Certificate cert = certificate(dir.resolve(id + ".pem"));
        byte[] s = Files.readAllBytes(dir.resolve(id + ".s"));
        byte[] sCtx = Files.readAllBytes(dir.resolve(id + ".s-ctx"));
        List<String> found = new ArrayList<>();
        try {
            cert.verify(cert.getPublicKey(), "BC");
        } catch (Exception ex) {
            found.add("its self-signed certificate does not verify: " + ex.getMessage());
        }
        String alg = cert.getSigAlgOID();
        if (!verifies(alg, cert.getPublicKey(), m, null, s)) {
            found.add("s does not verify over m");
        }
        if (!verifies(alg, cert.getPublicKey(), m, ctx, sCtx)) {
            found.add("sWithContext does not verify over m under the context");
        }
        if (verifies(alg, cert.getPublicKey(), m, ctx, s)) {
            found.add("s verifies under the context too");
        }
        if (verifies(alg, cert.getPublicKey(), m, null, sCtx)) {
            found.add("sWithContext verifies without the context too");
        }
        if (found.isEmpty()) {
            System.out.println("ok   Appendix E " + id + ": the certificate, s and sWithContext verify, and neither under the other's context");
        } else {
            for (String f : found) {
                problem("Appendix E " + id + ": " + f);
            }
        }
    }

    private static boolean verifies(String alg, PublicKey key, byte[] m, byte[] ctx, byte[] sig) throws Exception {
        Signature v = Signature.getInstance(alg, "BC");
        v.initVerify(key);
        if (ctx != null) {
            v.setParameter(new ContextParameterSpec(ctx));
        }
        v.update(m);
        try {
            return v.verify(sig);
        } catch (java.security.SignatureException ex) {
            return false;
        }
    }

    private static String stem(String name, int i) {
        return name + "-" + i + "-" + TIERS[i];
    }

    private static X509Certificate certificate(Path file) throws Exception {
        try (InputStream in = Files.newInputStream(file)) {
            return (X509Certificate) x509.generateCertificate(in);
        }
    }

    private static byte[] pem(Path file) throws IOException {
        try (Reader r = Files.newBufferedReader(file); PemReader p = new PemReader(r)) {
            return p.readPemObject().getContent();
        }
    }

    private static void problem(String what) {
        problems++;
        System.out.println("FAIL " + what);
    }
}
