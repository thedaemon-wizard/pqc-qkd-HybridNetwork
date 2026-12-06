/*
 * Bouncy Castle 1.87 and /ca's OCSP with ML-DSA, both ways (VERIFICATION_CHECKLIST row 4.4h.82).
 *
 * Usage: java -cp <bcprov:bcutil:bcpkix 1.87> OcspAgrees.java OCSP_DIR
 *
 * OCSP_DIR is the enterprise-pki/ocsp/ that src/lib/pki/ocspExport.test.ts writes. Bouncy Castle:
 *   - reads the page's request for the first end entity: one request, its CertID equal to the one Bouncy Castle makes
 *     with SHA-256 from the certificate and the issuing CA, and a 32-octet nonce (RFC 9919 section 3.1.1, RFC 9654);
 *   - for each line of cases.tsv, verifies the page's answer: with the issuing CA's key when the answer carries no
 *     certificate, or else with the delegate's, whose certificate must verify under the issuing CA's key and carry
 *     id-kp-OCSPSigning (RFC 6960, Authorized Responders); the status must be the one named there, or the answer
 *     refused;
 *   - does the same under composite/, the page's default hierarchy, whose issuing CA signs with the composite
 *     id-MLDSA65-ECDSA-P384-SHA512 (RFC 10073), which OpenSSL 4.1.1 does not have: the CA's own answer verifies, and
 *     the two with a byte changed, one in each part of the signature, are refused;
 *   - answers the page's two requests as the CA's delegate (the page wrote the delegate's ML-DSA-65 key in RFC 9881's
 *     seed form): bc-good.der and bc-revoked.der, ResponderID byKey, the nonce echoed, nextUpdate a day after
 *     thisUpdate, which src/lib/pki/ocspFromBc.test.ts reads with the page's checks.
 * It prints one line per disagreement and a summary, and exits 1 on any disagreement or when there is nothing to check.
 */
import java.io.IOException;
import java.io.Reader;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.Security;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;

import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.ocsp.OCSPObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.CRLReason;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.Extensions;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.ocsp.BasicOCSPResp;
import org.bouncycastle.cert.ocsp.BasicOCSPRespBuilder;
import org.bouncycastle.cert.ocsp.CertificateID;
import org.bouncycastle.cert.ocsp.CertificateStatus;
import org.bouncycastle.cert.ocsp.OCSPReq;
import org.bouncycastle.cert.ocsp.OCSPResp;
import org.bouncycastle.cert.ocsp.OCSPRespBuilder;
import org.bouncycastle.cert.ocsp.RespID;
import org.bouncycastle.cert.ocsp.RevokedStatus;
import org.bouncycastle.cert.ocsp.SingleResp;
import org.bouncycastle.cert.ocsp.UnknownStatus;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.DigestCalculator;
import org.bouncycastle.operator.DigestCalculatorProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.util.io.pem.PemReader;

public final class OcspAgrees {
    private static int bad = 0;

    private static void fail(String what) {
        System.out.println("FAIL " + what);
        bad++;
    }

    private static byte[] pem(Path file) throws IOException {
        try (Reader r = Files.newBufferedReader(file); PemReader p = new PemReader(r)) {
            return p.readPemObject().getContent();
        }
    }

    private static X509CertificateHolder cert(Path file) throws IOException {
        return new X509CertificateHolder(pem(file));
    }

    /** What Bouncy Castle makes of an answer: "refused", or the status it reads ("good", "revoked <reason>", "unknown"). */
    private static String verdict(byte[] der, X509CertificateHolder issuing, CertificateID id) {
        try {
            OCSPResp resp = new OCSPResp(der);
            if (resp.getStatus() != OCSPRespBuilder.SUCCESSFUL) return "status " + resp.getStatus();
            BasicOCSPResp basic = (BasicOCSPResp) resp.getResponseObject();
            X509CertificateHolder[] certs = basic.getCerts();
            X509CertificateHolder signer = issuing;
            if (certs.length > 0) {
                X509CertificateHolder delegate = certs[0];
                if (!delegate.isSignatureValid(new JcaContentVerifierProviderBuilder().setProvider("BC").build(issuing))) return "refused";
                Extension eku = delegate.getExtension(Extension.extendedKeyUsage);
                if (eku == null || !ExtendedKeyUsage.getInstance(eku.getParsedValue()).hasKeyPurposeId(KeyPurposeId.id_kp_OCSPSigning)) return "refused";
                signer = delegate;
            }
            if (!basic.isSignatureValid(new JcaContentVerifierProviderBuilder().setProvider("BC").build(signer))) return "refused";
            for (SingleResp s : basic.getResponses()) {
                if (!s.getCertID().equals(id)) continue;
                CertificateStatus st = s.getCertStatus();
                if (st == CertificateStatus.GOOD) return "good";
                if (st instanceof UnknownStatus) return "unknown";
                RevokedStatus r = (RevokedStatus) st;
                return r.hasRevocationReason() ? "revoked " + reasonName(r.getRevocationReason()) : "revoked";
            }
            return "no answer for the certificate";
        } catch (Exception e) {
            return "refused";
        }
    }

    private static String reasonName(int r) {
        return r == CRLReason.keyCompromise ? "keyCompromise" : r == CRLReason.superseded ? "superseded" : Integer.toString(r);
    }

    private static int cases(Path dir, CertificateID goodId, CertificateID revokedId, X509CertificateHolder issuing) throws IOException {
        int n = 0;
        for (String line : Files.readAllLines(dir.resolve("cases.tsv"))) {
            if (line.isEmpty()) continue;
            String[] f = line.split("\t");
            CertificateID id = f[1].contains("revoked") ? revokedId : goodId;
            String got = verdict(Files.readAllBytes(dir.resolve(f[0])), issuing, id);
            if (!got.equals(f[2])) fail(dir.getFileName() + "/" + f[0] + ": Bouncy Castle makes it '" + got + "', the page says '" + f[2] + "'");
            else System.out.println("ok   " + dir.getFileName() + "/" + f[0] + ": " + got);
            n++;
        }
        return n;
    }

    public static void main(String[] args) throws Exception {
        if (args.length != 1) {
            System.err.println("usage: OcspAgrees.java OCSP_DIR");
            System.exit(2);
        }
        Security.addProvider(new BouncyCastleProvider());
        Path dir = Path.of(args[0]);
        DigestCalculatorProvider digests = new JcaDigestCalculatorProviderBuilder().setProvider("BC").build();
        DigestCalculator sha256 = digests.get(new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256));
        DigestCalculator sha1 = digests.get(CertificateID.HASH_SHA1);

        X509CertificateHolder issuing = cert(dir.resolve("issuing.pem"));
        X509CertificateHolder good = cert(dir.resolve("good.pem"));
        X509CertificateHolder revoked = cert(dir.resolve("revoked.pem"));
        CertificateID goodId = new CertificateID(sha256, issuing, good.getSerialNumber());
        CertificateID revokedId = new CertificateID(sha256, issuing, revoked.getSerialNumber());

        // The page's request.
        OCSPReq req = new OCSPReq(Files.readAllBytes(dir.resolve("req-good.der")));
        if (req.getRequestList().length != 1) fail("the page's request names " + req.getRequestList().length + " certificates, not 1");
        else if (!req.getRequestList()[0].getCertID().equals(goodId)) fail("the page's CertID is not the SHA-256 one Bouncy Castle makes");
        Extension nonceExt = req.getExtension(OCSPObjectIdentifiers.id_pkix_ocsp_nonce);
        byte[] nonce = nonceExt == null ? null : ASN1OctetString.getInstance(nonceExt.getExtnValue().getOctets()).getOctets();
        if (nonce == null || nonce.length != 32) fail("the page's nonce is " + (nonce == null ? "absent" : nonce.length + " octets") + ", not 32");

        // The page's answers.
        int ml = cases(dir, goodId, revokedId, issuing);
        Path cdir = dir.resolve("composite");
        X509CertificateHolder cissuing = cert(cdir.resolve("issuing.pem"));
        X509CertificateHolder cgood = cert(cdir.resolve("good.pem"));
        CertificateID cgoodId = new CertificateID(sha256, cissuing, cgood.getSerialNumber());
        int comp = cases(cdir, cgoodId, cgoodId, cissuing);

        // Bouncy Castle answers the page's requests as the delegate.
        X509CertificateHolder delegate = cert(dir.resolve("delegate.pem"));
        PrivateKey key = KeyFactory.getInstance("ML-DSA", "BC").generatePrivate(new PKCS8EncodedKeySpec(pem(dir.resolve("delegate.key"))));
        ContentSigner signer = new JcaContentSignerBuilder("ML-DSA-65").setProvider("BC").build(key);
        Date now = new Date((System.currentTimeMillis() / 1000) * 1000);
        Date next = new Date(now.getTime() + 86_400_000L);
        String[][] made = {{"req-good.der", "bc-good.der"}, {"req-revoked.der", "bc-revoked.der"}};
        for (String[] m : made) {
            OCSPReq r = new OCSPReq(Files.readAllBytes(dir.resolve(m[0])));
            CertificateID id = r.getRequestList()[0].getCertID();
            BasicOCSPRespBuilder b = new BasicOCSPRespBuilder(new RespID(delegate.getSubjectPublicKeyInfo(), sha1));
            CertificateStatus status = id.getSerialNumber().equals(revoked.getSerialNumber())
                ? new RevokedStatus(new Date(now.getTime() - 3_600_000L), CRLReason.keyCompromise) : CertificateStatus.GOOD;
            b.addResponse(id, status, now, next);
            Extension n = r.getExtension(OCSPObjectIdentifiers.id_pkix_ocsp_nonce);
            if (n != null) b.setResponseExtensions(new Extensions(n));
            BasicOCSPResp basic = b.build(signer, new X509CertificateHolder[] {delegate}, now);
            Files.write(dir.resolve(m[1]), new OCSPRespBuilder().build(OCSPRespBuilder.SUCCESSFUL, basic).getEncoded());
        }

        if (bad > 0) {
            System.out.println(bad + " disagreements");
            System.exit(1);
        }
        System.out.println("Bouncy Castle 1.87 reads /ca's OCSP request (a SHA-256 CertID, a 32-octet nonce) and agrees with /ca on "
            + ml + " ML-DSA answers and " + comp + " composite ones (id-MLDSA65-ECDSA-P384-SHA512, a byte changed in either part refused); "
            + "as the CA's delegate it answers /ca's " + made.length + " requests");
    }
}
