/*
 * CMP exchanges for an end entity that holds no certificate, every message protected with PBMAC1 from a shared
 * secret (RFC 9810 Appendix C.4, RFC 9481 section 6.1.2), made by Bouncy Castle 1.87 (bcprov, bcutil and bcpkix, built
 * from source in the CI job enterprise-pki), for /ca's checks to read: the other direction of CmpMacAgrees.java.
 * Bouncy Castle plays both parties. Run as a single file: java -cp <the three jars> CmpMacMakes.java <a directory>.
 *
 * The secret is the lab's published test value, the SHA-256 of a published sentence as 64 hexadecimal characters,
 * worked out here as /ca works it out, under the lab's reference number. In each exchange:
 *   the CA    a self-signed CA of ML-DSA-65, or of the composite MLDSA65-ECDSA-P256-SHA512 (RFC 10073);
 *   ir        JcaCertificateRequestMessageBuilder: the reference as the subject's commonName and a new ML-DSA key,
 *             proof of possession by setProofOfPossessionSigningKeySigner; the message built with
 *             ProtectedPKIMessageBuilder.build(MacCalculator), the calculator a JcePBMac1CalculatorBuilder's, the
 *             sender the reference in a commonName, senderKID the reference;
 *   ip        the certificate (digitalSignature alone) in the clear, CertificateResponseBuilder.withCertificate, the
 *             CA's certificate in caPubs; protected with the request's PBMAC1 parameters, or, in one exchange, with
 *             a builder of its own, which draws a new salt for each message;
 *   certConf  for an ML-DSA certificate a CertStatus with SHA-512 named in hashAlg, built from Bouncy Castle's ASN.1
 *             classes (its builder writes none, which /ca's CA cannot check: checklist row 4.4h.17); for a composite
 *             one, CertificateConfirmationContentBuilder, the pre-hash the composite names;
 *   pkiconf   TYPE_CONFIRM, NULL.
 * Each message is read back with Bouncy Castle as its recipient would read it before it is written out.
 *
 * Six exchanges use parameters /ca's parties take. Four more do not, and /ca's CA must stop at their ir: a request
 * under another secret, which Bouncy Castle's CA refuses too; and three Bouncy Castle completes, with 100 iterations,
 * with a 20-octet key for HMAC-SHA-256 (the least Bouncy Castle takes) and with HMAC-SHA-1 as PBKDF2's PRF. RFC 9481
 * rules out none of the three; /ca's limits are RFC 8018's recommendations and its own.
 *
 * It writes cases.tsv (label, what /ca is expected to make of it, the new key's set, the CA's algorithm as /ca names
 * it, the messages there are), secrets.tsv (reference and secret), made.txt (when, in milliseconds since 1970), and
 * for each label the CA's certificate, the certificate it issued if it issued one, and the messages, DER.
 */
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.Security;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;

import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.cmp.CertConfirmContent;
import org.bouncycastle.asn1.cmp.CertStatus;
import org.bouncycastle.asn1.cmp.PKIBody;
import org.bouncycastle.asn1.cmp.PKIHeader;
import org.bouncycastle.asn1.cmp.PKIStatus;
import org.bouncycastle.asn1.cmp.PKIStatusInfo;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PBMAC1Params;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.cmp.CertificateConfirmationContent;
import org.bouncycastle.cert.cmp.CertificateConfirmationContentBuilder;
import org.bouncycastle.cert.cmp.GeneralPKIMessage;
import org.bouncycastle.cert.cmp.ProtectedPKIMessage;
import org.bouncycastle.cert.cmp.ProtectedPKIMessageBuilder;
import org.bouncycastle.cert.crmf.CertificateRepMessage;
import org.bouncycastle.cert.crmf.CertificateRepMessageBuilder;
import org.bouncycastle.cert.crmf.CertificateReqMessages;
import org.bouncycastle.cert.crmf.CertificateReqMessagesBuilder;
import org.bouncycastle.cert.crmf.CertificateRequestMessage;
import org.bouncycastle.cert.crmf.CertificateResponseBuilder;
import org.bouncycastle.cert.crmf.jcajce.JcaCertificateRequestMessageBuilder;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.DefaultDigestAlgorithmIdentifierFinder;
import org.bouncycastle.operator.DigestCalculator;
import org.bouncycastle.operator.DigestCalculatorProvider;
import org.bouncycastle.operator.MacCalculator;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.pkcs.jcajce.JcePBMac1CalculatorBuilder;
import org.bouncycastle.pkcs.jcajce.JcePBMac1CalculatorProviderBuilder;
import org.bouncycastle.util.encoders.Hex;

public class CmpMacMakes {
    private static final String REFERENCE = "pqcqkd-lab-device-0001";
    private static final String SENTENCE = "PQC-QKD lab CMP shared secret: a published test value, not a secret";
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final DefaultDigestAlgorithmIdentifierFinder FINDER = new DefaultDigestAlgorithmIdentifierFinder();
    private static final AlgorithmIdentifier SHA512 = new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha512);
    private static final AlgorithmIdentifier PRF_SHA1 = new AlgorithmIdentifier(PKCSObjectIdentifiers.id_hmacWithSHA1, DERNull.INSTANCE);
    private static DigestCalculatorProvider digests;
    private static JcaX509ExtensionUtils extensions;
    private static Date now;

    /**
     * One exchange to make: its label; what /ca is expected to make of it ("complete", or the check its CA stops at);
     * the new key's set; the CA's algorithm; the MAC, its key's bits and PBKDF2's PRF (null for the builder's default);
     * the iteration count and the salt's length (0 for the builder's defaults); whether the CA answers with the
     * request's parameters; and whether the end entity uses the lab's secret.
     */
    private record Case(String label, String expected, String set, String issuer, String mac, int keyBits, AlgorithmIdentifier prf,
                        int iterations, int saltLength, boolean sameParameters, boolean labSecret) {}

    public static void main(String[] args) throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        digests = new JcaDigestCalculatorProviderBuilder().setProvider("BC").build();
        extensions = new JcaX509ExtensionUtils();
        now = new Date();
        Path dir = Path.of(args[0]);
        Files.createDirectories(dir);
        String secret = Hex.toHexString(MessageDigest.getInstance("SHA-256").digest(SENTENCE.getBytes(StandardCharsets.UTF_8)));

        String composite = "MLDSA65-ECDSA-P256-SHA512";
        List<Case> cases = List.of(
            new Case("defaults", "complete", "ML-DSA-65", "ML-DSA-65", "HmacSHA256", 256, null, 0, 0, true, true),
            new Case("sha384", "complete", "ML-DSA-44", "ML-DSA-65", "HmacSHA384", 384, JcePBMac1CalculatorBuilder.PRF_SHA384, 2000, 16, true, true),
            new Case("sha512", "complete", "ML-DSA-87", "ML-DSA-65", "HmacSHA512", 512, JcePBMac1CalculatorBuilder.PRF_SHA512, 1000, 8, true, true),
            new Case("prf-sha512", "complete", "ML-DSA-65", "ML-DSA-65", "HmacSHA256", 256, JcePBMac1CalculatorBuilder.PRF_SHA512, 4096, 16, true, true),
            new Case("fresh-salts", "complete", "ML-DSA-65", "ML-DSA-65", "HmacSHA256", 256, null, 0, 0, false, true),
            new Case("composite", "complete", "ML-DSA-65", composite, "HmacSHA256", 256, null, 0, 0, true, true),
            new Case("other-secret", "mac", "ML-DSA-65", "ML-DSA-65", "HmacSHA256", 256, null, 0, 0, true, false),
            new Case("iterations-100", "parameters", "ML-DSA-65", "ML-DSA-65", "HmacSHA256", 256, null, 100, 16, true, true),
            new Case("key-20-octets", "parameters", "ML-DSA-65", "ML-DSA-65", "HmacSHA256", 160, null, 0, 16, true, true),
            new Case("prf-sha1", "parameters", "ML-DSA-65", "ML-DSA-65", "HmacSHA256", 256, PRF_SHA1, 0, 16, true, true));

        StringBuilder tsv = new StringBuilder();
        int complete = 0;
        for (Case c : cases) {
            List<String> messages = exchange(dir, c, secret.toCharArray());
            if (messages.size() == 4) complete++;
            tsv.append(String.join("\t", c.label(), c.expected(), c.set(), c.issuer().equals("ML-DSA-65") ? c.issuer() : "id-" + c.issuer(),
                String.join(",", messages))).append('\n');
            System.out.println("made " + c.label() + ": " + String.join(", ", messages));
        }
        Files.writeString(dir.resolve("cases.tsv"), tsv.toString());
        Files.writeString(dir.resolve("secrets.tsv"), REFERENCE + "\t" + secret + "\n");
        Files.writeString(dir.resolve("made.txt"), Long.toString(now.getTime()) + "\n");
        System.out.println("Bouncy Castle 1.87 made " + cases.size() + " CMP exchanges protected with PBMAC1: " + complete
            + " to pkiconf, and " + (cases.size() - complete) + " its own CA refused at the ir, each message read back by Bouncy Castle as its recipient would");
    }

    /** The exchange, written out; the names of the messages there are, in the order they were sent. */
    private static List<String> exchange(Path dir, Case c, char[] secret) throws Exception {
        X500Name caName = new X500Name("CN=Bouncy Castle CA, O=CMP PBMAC1 test");
        X500Name eeName = new X500Name("CN=" + REFERENCE);
        KeyPair ca = keyPair(c.issuer());
        KeyPair ee = keyPair(c.set());
        ContentSigner caSigner = new JcaContentSignerBuilder(c.issuer()).setProvider("BC").build(ca.getPrivate());
        SubjectPublicKeyInfo caSpki = SubjectPublicKeyInfo.getInstance(ca.getPublic().getEncoded());
        X509CertificateHolder caCert = certificate(caName, caSpki, caName, caSpki, caSigner, true, KeyUsage.keyCertSign | KeyUsage.cRLSign);
        Files.write(dir.resolve(c.label() + "-ca.der"), caCert.getEncoded());

        GeneralName ca_ = new GeneralName(caName);
        GeneralName ee_ = new GeneralName(eeName);
        byte[] kid = REFERENCE.getBytes(StandardCharsets.UTF_8);
        byte[] transactionID = random(16);
        byte[] irNonce = random(16);
        byte[] ipNonce = random(16);
        byte[] ccNonce = random(16);
        char[] eeSecret = c.labSecret() ? secret : "another secret, not the lab's".toCharArray();
        List<String> sent = new ArrayList<>();

        // ir: the end entity asks for its first certificate, proving possession of the new key with a signature.
        CertificateReqMessagesBuilder requestBuilder = new CertificateReqMessagesBuilder();
        requestBuilder.addRequest(new JcaCertificateRequestMessageBuilder(BigInteger.ZERO)
            .setPublicKey(ee.getPublic())
            .setSubject(eeName)
            .setProofOfPossessionSigningKeySigner(new JcaContentSignerBuilder(c.set()).setProvider("BC").build(ee.getPrivate()))
            .build());
        ProtectedPKIMessage ir = header(ee_, ca_, transactionID, irNonce, null, kid)
            .setBody(PKIBody.TYPE_INIT_REQ, requestBuilder.build()).build(calculator(c, eeSecret, null));
        write(dir, c.label(), "ir", ir);
        sent.add("ir");
        PBMAC1Params chosen = PBMAC1Params.getInstance(ir.getProtectionAlgorithm().getParameters());

        // The CA reads ir as its recipient: the MAC with its own copy of the secret, then the proof of possession.
        ProtectedPKIMessage irRead = reread(ir);
        boolean verified = irRead.verify(new JcePBMac1CalculatorProviderBuilder().setProvider("BC").build(), secret);
        must(verified == c.labSecret(), c, "Bouncy Castle's CA verifies the ir's MAC exactly when the end entity used the lab's secret");
        if (!verified) return sent;
        CertificateRequestMessage req = CertificateReqMessages.fromPKIBody(irRead.getBody()).getRequests()[0];
        must(req.getProofOfPossessionType() == CertificateRequestMessage.popSigningKey, c, "ir proves possession by signature");
        must(req.isValidSigningKeyPOP(new JcaContentVerifierProviderBuilder().setProvider("BC").build(req.getCertTemplate().getPublicKey())), c,
            "the proof of possession verifies with the key in the template");
        X509CertificateHolder issued = certificate(caName, caSpki, req.getCertTemplate().getSubject(), req.getCertTemplate().getPublicKey(),
            caSigner, false, KeyUsage.digitalSignature);
        Files.write(dir.resolve(c.label() + "-certificate.der"), issued.getEncoded());

        // ip: the certificate in the clear, the CA's own certificate in caPubs.
        CertificateRepMessage response = new CertificateRepMessageBuilder(caCert).addCertificateResponse(
            new CertificateResponseBuilder(new ASN1Integer(req.getCertReqId().getValue()), new PKIStatusInfo(PKIStatus.granted))
                .withCertificate(issued).build()).build();
        ProtectedPKIMessage ip = header(ca_, ee_, transactionID, ipNonce, irNonce, kid)
            .setBody(PKIBody.TYPE_INIT_REP, response).build(calculator(c, secret, c.sameParameters() ? chosen : null));
        write(dir, c.label(), "ip", ip);
        sent.add("ip");

        // The end entity reads ip: the MAC, then the certificate, which holds its key and verifies under the CA in caPubs.
        ProtectedPKIMessage ipRead = reread(ip);
        must(ipRead.verify(new JcePBMac1CalculatorProviderBuilder().setProvider("BC").build(), eeSecret), c, "the end entity verifies the ip's MAC");
        CertificateRepMessage got = CertificateRepMessage.fromPKIBody(ipRead.getBody());
        X509CertificateHolder trusted = got.getX509Certificates()[0];
        X509CertificateHolder taken = new X509CertificateHolder(got.getResponses()[0].toASN1Structure().getCertifiedKeyPair().getCertOrEncCert()
            .getCertificate().getX509v3PKCert());
        must(taken.equals(issued) && taken.isSignatureValid(new JcaContentVerifierProviderBuilder().setProvider("BC").build(trusted)), c,
            "the end entity takes the certificate the CA issued, which verifies under the certificate in caPubs");

        // certConf: the certificate's hash, with SHA-512 named in hashAlg for ML-DSA, else as Bouncy Castle's builder makes it.
        CertificateConfirmationContent confirmation;
        if (c.issuer().equals("ML-DSA-65")) {
            confirmation = new CertificateConfirmationContent(CertConfirmContent.getInstance(
                new DERSequence(new CertStatus(digest(SHA512, taken.getEncoded()), BigInteger.ZERO, null, SHA512))), FINDER);
        } else {
            confirmation = new CertificateConfirmationContentBuilder().addAcceptedCertificate(taken, BigInteger.ZERO).build(digests);
        }
        ProtectedPKIMessage certConf = header(ee_, ca_, transactionID, ccNonce, ipNonce, kid)
            .setBody(PKIBody.TYPE_CERT_CONFIRM, confirmation).build(calculator(c, eeSecret, c.sameParameters() ? chosen : null));
        write(dir, c.label(), "certConf", certConf);
        sent.add("certConf");
        must(reread(certConf).verify(new JcePBMac1CalculatorProviderBuilder().setProvider("BC").build(), secret), c, "the CA verifies the certConf's MAC");

        // pkiconf
        ProtectedPKIMessage pkiconf = header(ca_, ee_, transactionID, random(16), ccNonce, kid)
            .setBody(new PKIBody(PKIBody.TYPE_CONFIRM, DERNull.INSTANCE)).build(calculator(c, secret, c.sameParameters() ? chosen : null));
        must(reread(pkiconf).verify(new JcePBMac1CalculatorProviderBuilder().setProvider("BC").build(), eeSecret), c, "the end entity verifies the pkiconf's MAC");
        write(dir, c.label(), "pkiconf", pkiconf);
        sent.add("pkiconf");
        return sent;
    }

    /** A PBMAC1 calculator: with `reuse`'s parameters when given, else as the case sets a JcePBMac1CalculatorBuilder up. */
    private static MacCalculator calculator(Case c, char[] password, PBMAC1Params reuse) throws Exception {
        if (reuse != null) return new JcePBMac1CalculatorBuilder(reuse).setProvider("BC").build(password);
        JcePBMac1CalculatorBuilder b = new JcePBMac1CalculatorBuilder(c.mac(), c.keyBits()).setProvider("BC");
        if (c.prf() != null) b.setPrf(c.prf());
        if (c.iterations() > 0) b.setIterationCount(c.iterations());
        if (c.saltLength() > 0) b.setSaltLength(c.saltLength());
        return b.build(password);
    }

    private static ProtectedPKIMessageBuilder header(GeneralName sender, GeneralName recipient, byte[] transactionID, byte[] senderNonce,
                                                     byte[] recipNonce, byte[] senderKID) {
        // cmp2021: the one version /ca's CA supports, and a certConf here may carry hashAlg (RFC 9810 sections 5.3.18 and 7).
        ProtectedPKIMessageBuilder b = new ProtectedPKIMessageBuilder(PKIHeader.CMP_2021, sender, recipient)
            .setMessageTime(now).setTransactionID(transactionID).setSenderNonce(senderNonce).setSenderKID(senderKID);
        return recipNonce == null ? b : b.setRecipNonce(recipNonce);
    }

    private static X509CertificateHolder certificate(X500Name issuer, SubjectPublicKeyInfo issuerKey, X500Name subject,
                                                     SubjectPublicKeyInfo subjectKey, ContentSigner signer, boolean ca, int usage) throws Exception {
        X509v3CertificateBuilder b = new X509v3CertificateBuilder(issuer, new BigInteger(127, RANDOM).add(BigInteger.ONE),
            new Date(now.getTime() - 60_000L), new Date(now.getTime() + (ca ? 60L : 30L) * 86_400_000L), subject, subjectKey)
            .addExtension(Extension.keyUsage, true, new KeyUsage(usage))
            .addExtension(Extension.subjectKeyIdentifier, false, extensions.createSubjectKeyIdentifier(subjectKey))
            .addExtension(Extension.authorityKeyIdentifier, false, extensions.createAuthorityKeyIdentifier(issuerKey));
        b.addExtension(Extension.basicConstraints, true, ca ? new BasicConstraints(0) : new BasicConstraints(false));
        return b.build(signer);
    }

    private static KeyPair keyPair(String algorithm) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance(algorithm, "BC");
        if (algorithm.startsWith("MLDSA")) g.initialize(null, RANDOM);
        return g.generateKeyPair();
    }

    private static ProtectedPKIMessage reread(ProtectedPKIMessage m) throws Exception {
        return new ProtectedPKIMessage(new GeneralPKIMessage(m.toASN1Structure().getEncoded("DER")));
    }

    private static byte[] digest(AlgorithmIdentifier alg, byte[] data) throws Exception {
        DigestCalculator calc = digests.get(alg);
        calc.getOutputStream().write(data);
        calc.getOutputStream().close();
        return calc.getDigest();
    }

    private static byte[] random(int n) {
        byte[] b = new byte[n];
        RANDOM.nextBytes(b);
        return b;
    }

    private static void write(Path dir, String label, String name, ProtectedPKIMessage m) throws Exception {
        Files.write(dir.resolve(label + "-" + name + ".der"), m.toASN1Structure().getEncoded("DER"));
    }

    private static void must(boolean ok, Case c, String what) {
        if (!ok) throw new IllegalStateException(c.label() + ": not so that " + what);
    }
}
