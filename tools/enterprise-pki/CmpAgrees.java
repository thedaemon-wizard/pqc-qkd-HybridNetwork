/*
 * The CMP exchanges of an ML-KEM certificate that /ca runs (RFC 9810, the indirect method), read by Bouncy
 * Castle 1.87 (bcprov, bcutil and bcpkix, built from source in the CI job enterprise-pki). Run as a single
 * file: java -cp <the three jars> CmpAgrees.java <the directory enterprisePkiExport.test.ts wrote>.
 *
 * For each exchange it reads the messages as the recipient of each would:
 *   cr        the protection verifies with the end entity's certificate, which is the one in extraCerts;
 *             the version is cmp2021; proof of possession is keyEncipherment, subsequentMessage encrCert;
 *             a cr in another version is answered by the CA's error message instead (RFC 9810 section 7),
 *             whose protection verifies with the issuing CA's certificate, in cmp2021, following the cr,
 *             a rejection whose failInfo is unsupportedVersion alone;
 *   cp        the protection verifies with the issuing CA's certificate; transactionID and recipNonce
 *             follow the cr; the certificate, an EncryptedKey's envelopedData, decrypts with the end
 *             entity's ML-KEM private key (Bouncy Castle's CertificateResponse and JceKEMEnvelopedRecipient),
 *             is the certificate /ca's end entity recovered, holds the requested key and verifies under
 *             the issuing CA's key;
 *   certConf  the protection verifies with the end entity's certificate; certHash is the hash of that
 *             certificate, both as Bouncy Castle's CertificateStatus.isVerified computes it and as RFC 9810
 *             section 5.3.18 has it: hashAlg when present (ML-DSA, which names no hash), else the hash the
 *             certificate's signature algorithm names (a composite's pre-hash);
 *   pkiconf   the protection verifies with the issuing CA's certificate, and the body is pkiconf.
 * A broken exchange must be refused at the message /ca stops it at, for the reason /ca stops it.
 *
 * It also reports, without failing on it, what Bouncy Castle makes of a certConf whose hashAlg names a
 * hash other than the one it would choose itself: its CertificateStatus.isVerified does not read hashAlg.
 */
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Security;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.cmp.CMPCertificate;
import org.bouncycastle.asn1.cmp.CertConfirmContent;
import org.bouncycastle.asn1.cmp.CertStatus;
import org.bouncycastle.asn1.cmp.ErrorMsgContent;
import org.bouncycastle.asn1.cmp.PKIBody;
import org.bouncycastle.asn1.cmp.PKIFailureInfo;
import org.bouncycastle.asn1.cmp.PKIHeader;
import org.bouncycastle.asn1.cmp.PKIStatus;
import org.bouncycastle.asn1.cmp.PKIStatusInfo;
import org.bouncycastle.asn1.crmf.POPOPrivKey;
import org.bouncycastle.asn1.crmf.SubsequentMessage;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.cmp.CertificateConfirmationContent;
import org.bouncycastle.cert.cmp.CertificateStatus;
import org.bouncycastle.cert.cmp.GeneralPKIMessage;
import org.bouncycastle.cert.cmp.ProtectedPKIMessage;
import org.bouncycastle.cert.crmf.CertificateRepMessage;
import org.bouncycastle.cert.crmf.CertificateReqMessages;
import org.bouncycastle.cert.crmf.CertificateRequestMessage;
import org.bouncycastle.cert.crmf.CertificateResponse;
import org.bouncycastle.cms.jcajce.JceKEMEnvelopedRecipient;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.DefaultDigestAlgorithmIdentifierFinder;
import org.bouncycastle.operator.DigestCalculator;
import org.bouncycastle.operator.DigestCalculatorProvider;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.util.Arrays;

public class CmpAgrees {
    /** Where /ca stops each broken exchange, and the start of what this checker reports there. */
    private static final Map<String, String> REFUSED = Map.of(
        "cr-protection", "cr: the protection does not verify",
        "cp-protection", "cp: the protection does not verify",
        "kem-ciphertext", "cp: the certificate does not decrypt",
        "wrapped-key", "cp: the certificate does not decrypt",
        "other-key", "cp: the certificate does not decrypt",
        "cert-hash", "certConf: certHash is not the hash of the certificate",
        "version", "cr: the version is 2, which the CA answers with unsupportedVersion");

    private static final DefaultDigestAlgorithmIdentifierFinder FINDER = new DefaultDigestAlgorithmIdentifierFinder();
    private static DigestCalculatorProvider digests;
    private static int failures = 0;
    private static int protections = 0;
    private static int decrypted = 0;
    private static int withHashAlg = 0;
    private static int withoutHashAlg = 0;
    private static X509CertificateHolder mlDsaSample;

    public static void main(String[] args) throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        digests = new JcaDigestCalculatorProviderBuilder().setProvider("BC").build();
        Path dir = Path.of(args[0], "cmp");
        int complete = 0;
        int refused = 0;
        List<String> cases = Files.readAllLines(dir.resolve("cases.tsv"));
        for (String line : cases) {
            String[] f = line.split("\t");
            String label = f[0], broken = f[1], set = f[2], issuer = f[3];
            List<String> messages = List.of(f[5].split(","));
            String verdict;
            try {
                verdict = exchange(dir, label, broken, set, issuer, messages);
            } catch (Exception e) {
                verdict = "an exception: " + e;
            }
            if (broken.equals("-")) {
                if (verdict.equals("complete")) complete++;
                else problem(label + ": " + verdict);
            } else if (verdict.startsWith(REFUSED.get(broken))) {
                refused++;
                System.out.println("refused " + label + ": " + verdict);
            } else {
                problem(label + ": expected \"" + REFUSED.get(broken) + "\", got \"" + verdict + "\"");
            }
        }
        System.out.println(hashAlgNote());
        if (failures > 0) {
            System.out.println(failures + " disagreement(s)");
            System.exit(1);
        }
        System.out.println("Bouncy Castle 1.87 agrees with /ca on " + cases.size() + " CMP exchanges: " + complete
            + " complete, " + protections + " protections verify, " + decrypted + " certificates decrypt with the ML-KEM key, "
            + (withHashAlg + withoutHashAlg) + " certHashes verify (" + withHashAlg + " named in hashAlg, " + withoutHashAlg
            + " by the signature algorithm); " + refused + " broken ones are refused where /ca stops them");
    }

    /** Reads one exchange as its recipients would: "complete", or where and why it stops. */
    private static String exchange(Path dir, String label, String broken, String set, String issuer, List<String> messages)
        throws Exception {
        X509CertificateHolder ee = holder(dir.resolve(label + "-ee.pem"));
        X509CertificateHolder ca = holder(dir.resolve(label + "-ca.pem"));

        ProtectedPKIMessage cr = read(dir, label, "cr");
        if (cr.getHeader().getPvno().getValue().intValueExact() != PKIHeader.CMP_2021) return unsupported(dir, label, cr, ee, ca, messages);
        if (!protects(cr, ee)) return "cr: the protection does not verify";
        expect(label, "cr", cr.getBody().getType() == PKIBody.TYPE_CERT_REQ, "the body is cr");
        CertificateRequestMessage req = CertificateReqMessages.fromPKIBody(cr.getBody()).getRequests()[0];
        expect(label, "cr", req.getProofOfPossessionType() == CertificateRequestMessage.popKeyEncipherment,
            "proof of possession is keyEncipherment");
        POPOPrivKey pop = POPOPrivKey.getInstance(req.toASN1Structure().getPop().getObject());
        expect(label, "cr", pop.getType() == POPOPrivKey.subsequentMessage
            && SubsequentMessage.encrCert.equals(pop.getValue()), "the POPOPrivKey is subsequentMessage encrCert");
        if (!messages.contains("cp")) return "stopped after cr";

        ProtectedPKIMessage cp = read(dir, label, "cp");
        if (!protects(cp, ca)) return "cp: the protection does not verify";
        follows(label, "cp", cp, cr);
        CertificateResponse response = CertificateRepMessage.fromPKIBody(cp.getBody()).getResponses()[0];
        expect(label, "cp", response.hasEncryptedCertificate(), "the certificate is encrypted");
        PrivateKey kem = broken.equals("other-key") ? KeyPairGenerator.getInstance(set, "BC").generateKeyPair().getPrivate()
            : KeyFactory.getInstance("ML-KEM", "BC").generatePrivate(new PKCS8EncodedKeySpec(Files.readAllBytes(dir.resolve(label + "-ee-kem.der"))));
        CMPCertificate recovered;
        try {
            recovered = response.getCertificate(new JceKEMEnvelopedRecipient(kem).setProvider("BC"));
        } catch (Exception e) {
            return "cp: the certificate does not decrypt (" + e.getMessage() + ")";
        }
        decrypted++;
        X509CertificateHolder issued = new X509CertificateHolder(recovered.getX509v3PKCert());
        expect(label, "cp", Arrays.areEqual(issued.getEncoded(), pem(dir.resolve(label + "-certificate.pem"))),
            "the certificate is the one /ca's end entity recovered");
        expect(label, "cp", issued.getSubjectPublicKeyInfo().equals(req.getCertTemplate().getPublicKey()),
            "the certificate holds the requested ML-KEM key");
        expect(label, "cp", issued.isSignatureValid(new JcaContentVerifierProviderBuilder().setProvider("BC").build(ca)),
            "the certificate verifies under the issuing CA's key");
        if (issuer.startsWith("ML-DSA") && mlDsaSample == null) mlDsaSample = issued;
        if (!messages.contains("certConf")) return "stopped after cp";

        ProtectedPKIMessage cc = read(dir, label, "certConf");
        if (!protects(cc, ee)) return "certConf: the protection does not verify";
        follows(label, "certConf", cc, cp);
        CertStatus status = CertConfirmContent.getInstance(cc.getBody().getContent()).toCertStatusArray()[0];
        AlgorithmIdentifier hashAlg = status.getHashAlg();
        expect(label, "certConf", (hashAlg != null) == issuer.startsWith("ML-DSA"),
            "hashAlg is present exactly when the signature algorithm names no hash (ML-DSA)");
        byte[] rfc = digest(hashAlg != null ? hashAlg : FINDER.find(issued.getSignatureAlgorithm()), issued.getEncoded());
        boolean byRfc = Arrays.constantTimeAreEqual(status.getCertHash().getOctets(), rfc);
        CertificateStatus bc = CertificateConfirmationContent.fromPKIBody(cc.getBody(), FINDER).getStatusMessages()[0];
        boolean byBc = bc.isVerified(issued, digests);
        if (byRfc != byBc) problem(label + ": certConf: RFC 9810's reading and CertificateStatus.isVerified disagree");
        if (!byRfc) return "certConf: certHash is not the hash of the certificate";
        if (hashAlg != null) withHashAlg++; else withoutHashAlg++;
        if (!messages.contains("pkiconf")) return "stopped after certConf";

        ProtectedPKIMessage conf = read(dir, label, "pkiconf");
        if (!protects(conf, ca)) return "pkiconf: the protection does not verify";
        follows(label, "pkiconf", conf, cc);
        expect(label, "pkiconf", conf.getBody().getType() == PKIBody.TYPE_CONFIRM
            && DERNull.INSTANCE.equals(conf.getBody().getContent()), "the body is pkiconf, NULL");
        return "complete";
    }

    /** A certConf for an ML-DSA certificate whose hash is SHA-256, named so in hashAlg, as RFC 9810 allows. */
    private static String hashAlgNote() throws Exception {
        if (mlDsaSample == null) return "NOTE: no ML-DSA certificate was recovered, so hashAlg was not tried";
        AlgorithmIdentifier sha256 = new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256);
        CertStatus status = new CertStatus(digest(sha256, mlDsaSample.getEncoded()), BigInteger.ZERO, null, sha256);
        CertificateConfirmationContent content = new CertificateConfirmationContent(
            CertConfirmContent.getInstance(new DERSequence(status)), FINDER);
        boolean verified = content.getStatusMessages()[0].isVerified(mlDsaSample, digests);
        return "NOTE: a certConf with certHash made with SHA-256 and SHA-256 named in hashAlg, for an ML-DSA certificate: "
            + "CertificateStatus.isVerified returns " + verified
            + (verified ? "" : " (it computes the hash its finder gives for the signature algorithm, SHA-512, and does not read hashAlg)");
    }

    /**
     * A cr in a version other than cmp2021, which the issuing CA does not support: its protection still verifies, and the
     * CA's error answers it, in cmp2021, a rejection whose failInfo is unsupportedVersion alone (RFC 9810 section 7).
     */
    private static String unsupported(Path dir, String label, ProtectedPKIMessage cr, X509CertificateHolder ee, X509CertificateHolder ca,
        List<String> messages) throws Exception {
        int pvno = cr.getHeader().getPvno().getValue().intValueExact();
        expect(label, "cr", verifies(cr, ee), "the protection verifies, whatever the version");
        if (!messages.contains("error")) return "cr: the version is " + pvno + ", and no error answers it";
        ProtectedPKIMessage error = read(dir, label, "error");
        if (!protects(error, ca)) return "error: the protection does not verify";
        follows(label, "error", error, cr);
        expect(label, "error", error.getBody().getType() == PKIBody.TYPE_ERROR, "the body is error");
        PKIStatusInfo info = ErrorMsgContent.getInstance(error.getBody().getContent()).getPKIStatusInfo();
        expect(label, "error", info.getStatus().intValue() == PKIStatus.REJECTION, "the status is rejection");
        expect(label, "error", info.getFailInfo() != null && info.getFailInfo().intValue() == PKIFailureInfo.unsupportedVersion,
            "the failInfo is unsupportedVersion, alone");
        return "cr: the version is " + pvno + ", which the CA answers with unsupportedVersion in cmp2021";
    }

    private static boolean protects(ProtectedPKIMessage m, X509CertificateHolder sender) throws Exception {
        return m.getHeader().getPvno().getValue().intValueExact() == PKIHeader.CMP_2021 && verifies(m, sender);
    }

    /** The protection verifies with `sender`'s certificate, the first in extraCerts, whatever the message's version. */
    private static boolean verifies(ProtectedPKIMessage m, X509CertificateHolder sender) throws Exception {
        if (m.hasPasswordBasedMacProtection() || m.getCertificates().length == 0 || !m.getCertificates()[0].equals(sender)) return false;
        boolean ok = m.verify(new JcaContentVerifierProviderBuilder().setProvider("BC").build(sender));
        if (ok) protections++;
        return ok;
    }

    /** The transactionID of the exchange, and recipNonce the sender's nonce of the message it answers. */
    private static void follows(String label, String name, ProtectedPKIMessage m, ProtectedPKIMessage before) {
        PKIHeader h = m.getHeader();
        PKIHeader b = before.getHeader();
        expect(label, name, h.getTransactionID().equals(b.getTransactionID()), "the transactionID is the exchange's");
        expect(label, name, h.getRecipNonce() != null && h.getRecipNonce().equals(b.getSenderNonce()),
            "recipNonce is the senderNonce of the message it answers");
    }

    private static byte[] digest(AlgorithmIdentifier alg, byte[] data) throws Exception {
        DigestCalculator calc = digests.get(alg);
        calc.getOutputStream().write(data);
        calc.getOutputStream().close();
        return calc.getDigest();
    }

    private static ProtectedPKIMessage read(Path dir, String label, String name) throws Exception {
        return new ProtectedPKIMessage(new GeneralPKIMessage(Files.readAllBytes(dir.resolve(label + "-" + name + ".der"))));
    }

    private static X509CertificateHolder holder(Path file) throws Exception {
        return new X509CertificateHolder(pem(file));
    }

    private static byte[] pem(Path file) throws Exception {
        String text = Files.readString(file);
        return Base64.getMimeDecoder().decode(text.replaceAll("-----[A-Z ]+-----", ""));
    }

    private static void expect(String label, String name, boolean ok, String what) {
        if (!ok) problem(label + ": " + name + ": not so that " + what);
    }

    private static void problem(String what) {
        failures++;
        System.out.println("FAIL " + what);
    }
}
