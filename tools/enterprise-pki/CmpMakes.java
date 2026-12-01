/*
 * CMP exchanges of an ML-KEM certificate made by Bouncy Castle 1.87 (bcprov, bcutil and bcpkix, built from source in
 * the CI job enterprise-pki), for /ca's checks to read: the other direction of CmpAgrees.java. Bouncy Castle plays
 * both parties. Run as a single file: java -cp <the three jars> CmpMakes.java <a directory to write to>.
 *
 * Each exchange is RFC 9810's indirect method, every message cmp2021 and protected with its sender's signature:
 *   the CA    a self-signed issuing CA of ML-DSA-65, or of a composite of RFC 10073 whose pre-hash is SHA-512,
 *             SHA-256 or SHAKE256;
 *   the EE    a signature certificate that CA issues (ML-DSA-44 under ML-DSA-65, else the CA's composite), and an
 *             ML-KEM key made from a 64-byte seed (d and z, FIPS 203), which is written out for the page to open
 *             the certificate with;
 *   cr        JcaCertificateRequestMessageBuilder: the end entity's name and its ML-KEM key, proof of possession by
 *             keyEncipherment, subsequentMessage encrCert;
 *   cp        the certificate (keyEncipherment alone) in an EnvelopedData of CMSEnvelopedDataGenerator with one
 *             JceKEMRecipientInfoGenerator: HKDF with SHA-256 and the AES key wrap RFC 9936 makes mandatory for the
 *             set; AES-CBC of the same size for the content; CertificateResponseBuilder.withCertificate, the CA's
 *             certificate in caPubs;
 *   certConf  CertificateConfirmationContentBuilder, which writes no hashAlg and hashes with the digest its finder
 *             names for the certificate's signature algorithm (SHA-512 for ML-DSA, a composite's pre-hash); for an
 *             ML-DSA certificate also a CertStatus with SHA-512 named in hashAlg, built from Bouncy Castle's ASN.1
 *             classes, as RFC 9810 section 5.3.18 has it for a signature algorithm that names no hash;
 *   pkiconf   TYPE_CONFIRM, NULL.
 * Three more are broken by Bouncy Castle before the sender signs: one byte of the KEM ciphertext or of the wrapped
 * key in cp, and of certHash in certConf. Each message is read back with Bouncy Castle as its recipient would read it
 * before it is written out, so a file the page cannot read is one Bouncy Castle itself reads.
 *
 * It writes cases.tsv (label, broken, ML-KEM set, issuing CA's algorithm as /ca names it, the certConf's form, the
 * messages there are), made.txt (when, in milliseconds since 1970), and for each label the CA's certificate, the end
 * entity's, the certificate the CA issued, the end entity's ML-KEM seed and the messages, DER.
 */
import java.io.OutputStream;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Security;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;

import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1Set;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERSet;
import org.bouncycastle.asn1.cmp.CertConfirmContent;
import org.bouncycastle.asn1.cmp.CertStatus;
import org.bouncycastle.asn1.cmp.PKIBody;
import org.bouncycastle.asn1.cmp.PKIHeader;
import org.bouncycastle.asn1.cmp.PKIStatus;
import org.bouncycastle.asn1.cmp.PKIStatusInfo;
import org.bouncycastle.asn1.cms.CMSObjectIdentifiers;
import org.bouncycastle.asn1.cms.ContentInfo;
import org.bouncycastle.asn1.cms.EnvelopedData;
import org.bouncycastle.asn1.cms.KEMRecipientInfo;
import org.bouncycastle.asn1.cms.OtherRecipientInfo;
import org.bouncycastle.asn1.cms.RecipientInfo;
import org.bouncycastle.asn1.crmf.SubsequentMessage;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.cmp.CMSProcessableCMPCertificate;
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
import org.bouncycastle.cert.crmf.CertificateResponse;
import org.bouncycastle.cert.crmf.CertificateResponseBuilder;
import org.bouncycastle.cert.crmf.jcajce.JcaCertificateRequestMessageBuilder;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cms.CMSAlgorithm;
import org.bouncycastle.cms.CMSEnvelopedData;
import org.bouncycastle.cms.CMSEnvelopedDataGenerator;
import org.bouncycastle.cms.jcajce.JceCMSContentEncryptorBuilder;
import org.bouncycastle.cms.jcajce.JceKEMEnvelopedRecipient;
import org.bouncycastle.cms.jcajce.JceKEMRecipientInfoGenerator;
import org.bouncycastle.jcajce.interfaces.MLKEMPrivateKey;
import org.bouncycastle.jcajce.spec.MLKEMParameterSpec;
import org.bouncycastle.jcajce.spec.MLKEMPrivateKeySpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.DefaultDigestAlgorithmIdentifierFinder;
import org.bouncycastle.operator.DigestCalculator;
import org.bouncycastle.operator.DigestCalculatorProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;

public class CmpMakes {
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final DefaultDigestAlgorithmIdentifierFinder FINDER = new DefaultDigestAlgorithmIdentifierFinder();
    private static final AlgorithmIdentifier SHA512 = new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha512);
    private static DigestCalculatorProvider digests;
    private static JcaX509ExtensionUtils extensions;
    private static Date now;

    /** One exchange to make: its label, how it is broken ("-" if not), the ML-KEM set, the issuing CA's algorithm, the certConf's form. */
    private record Case(String label, String broken, String set, String issuer, String certConf) {}

    public static void main(String[] args) throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        digests = new JcaDigestCalculatorProviderBuilder().setProvider("BC").build();
        extensions = new JcaX509ExtensionUtils();
        now = new Date();
        Path dir = Path.of(args[0]);
        Files.createDirectories(dir);

        List<Case> cases = new ArrayList<>();
        for (String set : List.of("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024")) {
            String n = set.substring(7);
            cases.add(new Case("ml-dsa-hashalg-" + n, "-", set, "ML-DSA-65", "hashAlg"));
            cases.add(new Case("ml-dsa-builder-" + n, "-", set, "ML-DSA-65", "builder"));
        }
        for (String issuer : List.of("MLDSA65-ECDSA-P256-SHA512", "MLDSA44-ECDSA-P256-SHA256", "MLDSA87-Ed448-SHAKE256")) {
            cases.add(new Case("composite-" + issuer.toLowerCase(), "-", "ML-KEM-768", issuer, "builder"));
        }
        for (String broken : List.of("kem-ciphertext", "wrapped-key", "cert-hash")) {
            cases.add(new Case("broken-" + broken, broken, "ML-KEM-768", "ML-DSA-65", "hashAlg"));
        }

        StringBuilder tsv = new StringBuilder();
        int complete = 0;
        for (Case c : cases) {
            List<String> messages = exchange(dir, c);
            if (messages.size() == 4) complete++;
            tsv.append(String.join("\t", c.label(), c.broken(), c.set(), pageName(c.issuer()), c.certConf(), String.join(",", messages))).append('\n');
            System.out.println("made " + c.label() + ": " + String.join(", ", messages));
        }
        Files.writeString(dir.resolve("cases.tsv"), tsv.toString());
        Files.writeString(dir.resolve("made.txt"), Long.toString(now.getTime()) + "\n");
        System.out.println("Bouncy Castle 1.87 made " + cases.size() + " CMP exchanges of an ML-KEM certificate: " + complete
            + " to pkiconf, and " + (cases.size() - complete) + " broken before the sender signed, each read back by Bouncy Castle as its recipient would");
    }

    /** The exchange, written out; the names of the messages there are, in the order they were sent. */
    private static List<String> exchange(Path dir, Case c) throws Exception {
        String eeAlg = c.issuer().equals("ML-DSA-65") ? "ML-DSA-44" : c.issuer();
        X500Name caName = new X500Name("CN=Bouncy Castle issuing CA, O=CMP test");
        X500Name eeName = new X500Name("CN=Bouncy Castle end entity, O=CMP test");
        KeyPair ca = keyPair(c.issuer());
        KeyPair ee = keyPair(eeAlg);
        ContentSigner caSigner = new JcaContentSignerBuilder(c.issuer()).setProvider("BC").build(ca.getPrivate());
        ContentSigner eeSigner = new JcaContentSignerBuilder(eeAlg).setProvider("BC").build(ee.getPrivate());
        SubjectPublicKeyInfo caSpki = SubjectPublicKeyInfo.getInstance(ca.getPublic().getEncoded());
        SubjectPublicKeyInfo eeSpki = SubjectPublicKeyInfo.getInstance(ee.getPublic().getEncoded());
        X509CertificateHolder caCert = certificate(caName, caSpki, caName, caSpki, caSigner, true,
            KeyUsage.keyCertSign | KeyUsage.cRLSign | KeyUsage.digitalSignature);
        X509CertificateHolder eeCert = certificate(caName, caSpki, eeName, eeSpki, caSigner, false, KeyUsage.digitalSignature);
        byte[] caKid = extensions.createSubjectKeyIdentifier(caSpki).getKeyIdentifier();
        byte[] eeKid = extensions.createSubjectKeyIdentifier(eeSpki).getKeyIdentifier();

        // The end entity's ML-KEM key, from its seed.
        byte[] seed = random(64);
        PrivateKey kemPrivate = KeyFactory.getInstance("ML-KEM", "BC").generatePrivate(new MLKEMPrivateKeySpec(spec(c.set()), seed));
        PublicKey kemPublic = ((MLKEMPrivateKey)kemPrivate).getPublicKey();

        GeneralName ca_ = new GeneralName(caName);
        GeneralName ee_ = new GeneralName(eeName);
        byte[] transactionID = random(16);
        byte[] crNonce = random(16);
        byte[] cpNonce = random(16);
        byte[] ccNonce = random(16);
        byte[] confNonce = random(16);
        List<String> sent = new ArrayList<>();

        // cr: the end entity asks for a certificate for its ML-KEM key.
        CertificateReqMessagesBuilder requestBuilder = new CertificateReqMessagesBuilder();
        requestBuilder.addRequest(new JcaCertificateRequestMessageBuilder(BigInteger.ZERO)
            .setPublicKey(kemPublic)
            .setSubject(eeName)
            .setProofOfPossessionSubsequentMessage(SubsequentMessage.encrCert)
            .build());
        CertificateReqMessages requests = requestBuilder.build();
        ProtectedPKIMessage cr = header(ee_, ca_, transactionID, crNonce, null, eeKid)
            .setBody(PKIBody.TYPE_CERT_REQ, requests).addCMPCertificate(eeCert).build(eeSigner);
        write(dir, c.label(), "cr", cr);
        sent.add("cr");

        // The CA reads cr as its recipient, and issues the certificate for the key in the template.
        ProtectedPKIMessage crRead = reread(cr);
        must(crRead.verify(new JcaContentVerifierProviderBuilder().setProvider("BC").build(eeCert)), c, "the CA verifies cr");
        CertificateRequestMessage req = CertificateReqMessages.fromPKIBody(crRead.getBody()).getRequests()[0];
        must(req.getProofOfPossessionType() == CertificateRequestMessage.popKeyEncipherment, c, "cr asks for proof of possession by keyEncipherment");
        SubjectPublicKeyInfo kemSpki = req.getCertTemplate().getPublicKey();
        X509CertificateHolder issued = certificate(caName, caSpki, req.getCertTemplate().getSubject(), kemSpki, caSigner, false,
            KeyUsage.keyEncipherment);
        PublicKey toKey = KeyFactory.getInstance("ML-KEM", "BC").generatePublic(new X509EncodedKeySpec(kemSpki.getEncoded()));
        CMSEnvelopedDataGenerator envelope = new CMSEnvelopedDataGenerator();
        envelope.addRecipientInfoGenerator(new JceKEMRecipientInfoGenerator(
            extensions.createSubjectKeyIdentifier(kemSpki).getKeyIdentifier(), toKey,
            c.set().equals("ML-KEM-512") ? CMSAlgorithm.AES128_WRAP : CMSAlgorithm.AES256_WRAP)
            .setKDF(CMSAlgorithm.SHA256_HKDF).setProvider("BC"));
        CMSEnvelopedData encrypted = envelope.generate(new CMSProcessableCMPCertificate(issued),
            new JceCMSContentEncryptorBuilder(c.set().equals("ML-KEM-512") ? CMSAlgorithm.AES128_CBC : CMSAlgorithm.AES256_CBC)
                .setProvider("BC").build());
        if (c.broken().equals("kem-ciphertext") || c.broken().equals("wrapped-key")) encrypted = breakKemRecipientInfo(encrypted, c.broken());
        CertificateRepMessage response = new CertificateRepMessageBuilder(caCert).addCertificateResponse(
            new CertificateResponseBuilder(new ASN1Integer(req.getCertReqId().getValue()), new PKIStatusInfo(PKIStatus.granted))
                .withCertificate(encrypted).build()).build();
        ProtectedPKIMessage cp = header(ca_, ee_, transactionID, cpNonce, crNonce, caKid)
            .setBody(PKIBody.TYPE_CERT_REP, response).addCMPCertificate(caCert).build(caSigner);
        write(dir, c.label(), "cp", cp);
        sent.add("cp");

        // The end entity reads cp, and opens the certificate with its ML-KEM key.
        ProtectedPKIMessage cpRead = reread(cp);
        must(cpRead.verify(new JcaContentVerifierProviderBuilder().setProvider("BC").build(caCert)), c, "the end entity verifies cp");
        CertificateResponse got = CertificateRepMessage.fromPKIBody(cpRead.getBody()).getResponses()[0];
        X509CertificateHolder recovered;
        try {
            recovered = new X509CertificateHolder(got.getCertificate(new JceKEMEnvelopedRecipient(kemPrivate).setProvider("BC")).getX509v3PKCert());
        } catch (Exception e) {
            must(!c.broken().equals("-"), c, "the end entity opens the certificate: " + e);
            writeParties(dir, c.label(), caCert, eeCert, issued, seed);
            return sent; // the end entity cannot go on
        }
        must(c.broken().equals("-") || c.broken().equals("cert-hash"), c, "a broken cp does not open");
        must(recovered.equals(issued), c, "the end entity recovers the certificate the CA issued");

        // certConf: the hash of the certificate, as Bouncy Castle's builder makes it, or with SHA-512 named in hashAlg.
        CertificateConfirmationContent confirmation;
        if (c.certConf().equals("builder")) {
            confirmation = new CertificateConfirmationContentBuilder().addAcceptedCertificate(recovered, BigInteger.ZERO).build(digests);
        } else {
            byte[] hash = digest(SHA512, recovered.getEncoded());
            if (c.broken().equals("cert-hash")) hash[0] ^= 0x01;
            confirmation = new CertificateConfirmationContent(CertConfirmContent.getInstance(
                new DERSequence(new CertStatus(hash, BigInteger.ZERO, null, SHA512))), FINDER);
        }
        ProtectedPKIMessage certConf = header(ee_, ca_, transactionID, ccNonce, cpNonce, eeKid)
            .setBody(PKIBody.TYPE_CERT_CONFIRM, confirmation).addCMPCertificate(eeCert).build(eeSigner);
        write(dir, c.label(), "certConf", certConf);
        sent.add("certConf");

        // The CA reads certConf, and acknowledges it only if the hash is the hash of the certificate it issued.
        ProtectedPKIMessage ccRead = reread(certConf);
        must(ccRead.verify(new JcaContentVerifierProviderBuilder().setProvider("BC").build(eeCert)), c, "the CA verifies certConf");
        boolean verified = CertificateConfirmationContent.fromPKIBody(ccRead.getBody(), FINDER).getStatusMessages()[0].isVerified(issued, digests);
        must(verified == !c.broken().equals("cert-hash"), c, "Bouncy Castle's CA verifies certHash exactly when it is not broken");
        if (verified) {
            ProtectedPKIMessage pkiconf = header(ca_, ee_, transactionID, confNonce, ccNonce, caKid)
                .setBody(new PKIBody(PKIBody.TYPE_CONFIRM, DERNull.INSTANCE)).addCMPCertificate(caCert).build(caSigner);
            must(reread(pkiconf).verify(new JcaContentVerifierProviderBuilder().setProvider("BC").build(caCert)), c, "the end entity verifies pkiconf");
            write(dir, c.label(), "pkiconf", pkiconf);
            sent.add("pkiconf");
        }
        writeParties(dir, c.label(), caCert, eeCert, issued, seed);
        return sent;
    }

    /** The one KEMRecipientInfo with one byte of its KEM ciphertext or of its wrapped key changed. */
    private static CMSEnvelopedData breakKemRecipientInfo(CMSEnvelopedData encrypted, String which) throws Exception {
        EnvelopedData ed = EnvelopedData.getInstance(encrypted.toASN1Structure().getContent());
        OtherRecipientInfo ori = OtherRecipientInfo.getInstance(RecipientInfo.getInstance(ed.getRecipientInfos().getObjectAt(0)).getInfo());
        KEMRecipientInfo k = KEMRecipientInfo.getInstance(ori.getValue());
        byte[] kemct = k.getKemct().getOctets();
        byte[] wrapped = k.getEncryptedKey().getOctets();
        if (which.equals("kem-ciphertext")) kemct[100] ^= 0x01; else wrapped[wrapped.length - 1] ^= 0x01;
        KEMRecipientInfo changed = new KEMRecipientInfo(k.getRecipientIdentifier(), k.getKem(), new DEROctetString(kemct), k.getKdf(),
            new ASN1Integer(k.getKekLength()), k.getUkm() == null ? null : new DEROctetString(k.getUkm()), k.getWrap(),
            new DEROctetString(wrapped));
        RecipientInfo ri = new RecipientInfo(new OtherRecipientInfo(CMSObjectIdentifiers.id_ori_kem, changed));
        EnvelopedData broken = new EnvelopedData(ed.getOriginatorInfo(), new DERSet(ri), ed.getEncryptedContentInfo(),
            (ASN1Set)ed.getUnprotectedAttrs());
        return new CMSEnvelopedData(new ContentInfo(CMSObjectIdentifiers.envelopedData, broken));
    }

    private static ProtectedPKIMessageBuilder header(GeneralName sender, GeneralName recipient, byte[] transactionID, byte[] senderNonce,
                                                     byte[] recipNonce, byte[] senderKID) {
        // cmp2021: the exchange uses EnvelopedData, and certConf may carry hashAlg (RFC 9810 sections 5.3.18 and 7).
        ProtectedPKIMessageBuilder b = new ProtectedPKIMessageBuilder(PKIHeader.CMP_2021, sender, recipient)
            .setMessageTime(now).setTransactionID(transactionID).setSenderNonce(senderNonce).setSenderKID(senderKID);
        return recipNonce == null ? b : b.setRecipNonce(recipNonce);
    }

    private static X509CertificateHolder certificate(X500Name issuer, SubjectPublicKeyInfo issuerKey, X500Name subject,
                                                     SubjectPublicKeyInfo subjectKey, ContentSigner signer, boolean ca, int usage) throws Exception {
        X509v3CertificateBuilder b = new X509v3CertificateBuilder(issuer, new BigInteger(127, RANDOM).add(BigInteger.ONE),
            new Date(now.getTime() - 60_000L), new Date(now.getTime() + 30L * 86_400_000L), subject, subjectKey)
            .addExtension(Extension.keyUsage, true, new KeyUsage(usage))
            .addExtension(Extension.subjectKeyIdentifier, false, extensions.createSubjectKeyIdentifier(subjectKey))
            .addExtension(Extension.authorityKeyIdentifier, false, extensions.createAuthorityKeyIdentifier(issuerKey));
        if (ca) b.addExtension(Extension.basicConstraints, true, new BasicConstraints(0));
        return b.build(signer);
    }

    private static KeyPair keyPair(String algorithm) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance(algorithm, "BC");
        if (algorithm.startsWith("MLDSA")) g.initialize(null, RANDOM);
        return g.generateKeyPair();
    }

    private static MLKEMParameterSpec spec(String set) {
        return switch (set) {
            case "ML-KEM-512" -> MLKEMParameterSpec.ml_kem_512;
            case "ML-KEM-768" -> MLKEMParameterSpec.ml_kem_768;
            default -> MLKEMParameterSpec.ml_kem_1024;
        };
    }

    /** The issuing CA's algorithm as /ca names it: ML-DSA-65, or a composite's name in RFC 10073. */
    private static String pageName(String issuer) {
        return issuer.equals("ML-DSA-65") ? issuer : "id-" + issuer;
    }

    private static ProtectedPKIMessage reread(ProtectedPKIMessage m) throws Exception {
        return new ProtectedPKIMessage(new GeneralPKIMessage(m.toASN1Structure().getEncoded("DER")));
    }

    private static byte[] digest(AlgorithmIdentifier alg, byte[] data) throws Exception {
        DigestCalculator calc = digests.get(alg);
        OutputStream out = calc.getOutputStream();
        out.write(data);
        out.close();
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

    private static void writeParties(Path dir, String label, X509CertificateHolder ca, X509CertificateHolder ee,
                                     X509CertificateHolder issued, byte[] seed) throws Exception {
        Files.write(dir.resolve(label + "-ca.der"), ca.getEncoded());
        Files.write(dir.resolve(label + "-ee.der"), ee.getEncoded());
        Files.write(dir.resolve(label + "-certificate.der"), issued.getEncoded());
        Files.write(dir.resolve(label + "-ee-kem-seed.bin"), seed);
    }

    private static void must(boolean ok, Case c, String what) {
        if (!ok) throw new IllegalStateException(c.label() + ": not so that " + what);
    }
}
