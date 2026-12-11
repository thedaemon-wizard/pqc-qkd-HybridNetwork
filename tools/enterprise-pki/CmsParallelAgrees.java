/*
 * Bouncy Castle 1.87 and /pki's CMS SignedData beyond one composite signer, both ways (VERIFICATION_CHECKLIST row
 * 4.4f.25).
 *
 * Usage: java -cp <bcprov:bcutil:bcpkix 1.87> CmsParallelAgrees.java DIR
 *
 * DIR is the enterprise-pki/cms-parallel/ that src/lib/pki/cmsParallelExport.test.ts writes. Bouncy Castle:
 *   - for each line of cases.tsv, "<file> <content or -> <kind> <index> <certificate or -> <expected>", reads the
 *     SignedData (with content.txt as its content when the line names it: a detached signature) and checks the
 *     SignerInfo at <index>, in the order the SignerInfos are encoded:
 *       sig  SignerInformation.verify with the certificate named, which with signed attributes also recomputes the
 *            message digest and checks CMSAlgorithmProtection: "verifies" or "refused";
 *       ts   the RFC 3161 token in its unsigned attribute id-aa-timeStampToken, TimeStampToken.validate with the TSA's
 *            certificate named (the token's signature, the certificate the token names, and TSPUtil's check of a
 *            critical extKeyUsage of id-kp-timeStamping alone, RFC 3161 section 2.3), and its messageImprint against
 *            the hash of the SignerInfo's signature value (Appendix A): "verifies" or "refused";
 *       ms   RFC 5752's multiple-signatures attribute (errata 4444's identifier), which Bouncy Castle has no class for:
 *            its values read with Bouncy Castle's ASN.1 classes and each hash recomputed here as section 4.4.1 builds
 *            it, over each other SignerInfo's signed attributes with every hash emptied, in a DERSet: "present" when
 *            there is one matching value for every other SignerInfo (section 4.6), else "absent";
 *     a SignedData it cannot read counts as refused (or absent), and the outcome must be the one named;
 *   - makes its own, with keys and certificates it makes now (an ML-DSA-87 CA, end entities for ML-DSA-65 and -87,
 *     SLH-DSA-SHA2-128F, ECDSA P-256 and P-384, and an ML-DSA-65 TSA whose certificate has a critical extKeyUsage of
 *     id-kp-timeStamping): a detached ML-DSA-65 SignedData, one without signed attributes, ML-DSA-87, SLH-DSA, ECDSA
 *     with SHA-256, SHA-384 and SHA-512, three signers in one detached SignedData, and two signers each time-stamped
 *     by TimeStampTokenGenerator. Each is written in DER (getEncoded("DER")) as bc-<name>.p7s, the certificates as
 *     bc-<name>.pem, and bc-cases.tsv lists them for src/lib/pki/cmsParallelFromBc.test.ts.
 * It prints one line per disagreement and a summary, and exits 1 on any disagreement or when there is nothing to check.
 */
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Security;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.ASN1Set;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERSet;
import org.bouncycastle.asn1.cms.Attribute;
import org.bouncycastle.asn1.cms.AttributeTable;
import org.bouncycastle.asn1.cms.ContentInfo;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.CMSSignedDataGenerator;
import org.bouncycastle.cms.SignerInfoGenerator;
import org.bouncycastle.cms.SignerInformation;
import org.bouncycastle.cms.SignerInformationStore;
import org.bouncycastle.cms.jcajce.JcaSignerInfoGeneratorBuilder;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoGeneratorBuilder;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.tsp.TSPAlgorithms;
import org.bouncycastle.tsp.TimeStampRequest;
import org.bouncycastle.tsp.TimeStampRequestGenerator;
import org.bouncycastle.tsp.TimeStampToken;
import org.bouncycastle.tsp.TimeStampTokenGenerator;
import org.bouncycastle.util.CollectionStore;
import org.bouncycastle.util.io.pem.PemReader;

public class CmsParallelAgrees {
    /** id-aa-multipleSignatures as RFC 5752's errata 4444 gives it. */
    static final ASN1ObjectIdentifier MULTIPLE_SIGNATURES = new ASN1ObjectIdentifier("1.2.840.113549.1.9.16.2.51");
    static final long DAY_MS = 86_400_000L;

    static byte[] pem(Path p) throws Exception {
        try (PemReader r = new PemReader(Files.newBufferedReader(p))) {
            return r.readPemObject().getContent();
        }
    }

    static String pemOf(String label, byte[] der) {
        return "-----BEGIN " + label + "-----\n" + Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(der) + "\n-----END " + label + "-----\n";
    }

    static boolean verifies(SignerInformation si, X509CertificateHolder cert) {
        try {
            return si.verify(new JcaSimpleSignerInfoVerifierBuilder().setProvider("BC").build(cert));
        } catch (Exception e) {
            return false;
        }
    }

    /** RFC 3161: TimeStampToken.validate with the TSA's certificate, then the imprint against the signature value (Appendix A). */
    static boolean tokenVerifies(SignerInformation si, X509CertificateHolder tsa) {
        try {
            AttributeTable unsigned = si.getUnsignedAttributes();
            Attribute a = unsigned == null ? null : unsigned.get(PKCSObjectIdentifiers.id_aa_signatureTimeStampToken);
            if (a == null) return false;
            TimeStampToken token = new TimeStampToken(ContentInfo.getInstance(a.getAttrValues().getObjectAt(0)));
            token.validate(new JcaSimpleSignerInfoVerifierBuilder().setProvider("BC").build(tsa));
            MessageDigest md = MessageDigest.getInstance(token.getTimeStampInfo().getMessageImprintAlgOID().getId(), "BC");
            return Arrays.equals(md.digest(si.getSignature()), token.getTimeStampInfo().getMessageImprintDigest());
        } catch (Exception e) {
            return false;
        }
    }

    /** A SignerInfo's signed attributes as a DERSet, every multiple-signatures hash a zero-length OCTET STRING (RFC 5752 section 4.4.1). */
    static byte[] emptied(SignerInformation o) throws Exception {
        ASN1EncodableVector attrs = new ASN1EncodableVector();
        for (ASN1Encodable e : o.toASN1Structure().getAuthenticatedAttributes()) {
            Attribute at = Attribute.getInstance(e);
            if (!at.getAttrType().equals(MULTIPLE_SIGNATURES)) {
                attrs.add(at);
                continue;
            }
            ASN1EncodableVector values = new ASN1EncodableVector();
            for (ASN1Encodable v : at.getAttrValues()) {
                ASN1Sequence ms = ASN1Sequence.getInstance(v);
                ASN1EncodableVector f = new ASN1EncodableVector();
                f.add(ms.getObjectAt(0));
                f.add(ms.getObjectAt(1));
                f.add(new DERSequence(new ASN1Encodable[] { ASN1Sequence.getInstance(ms.getObjectAt(2)).getObjectAt(0), new DEROctetString(new byte[0]) }));
                for (int k = 3; k < ms.size(); k++) f.add(ms.getObjectAt(k));
                values.add(new DERSequence(f));
            }
            attrs.add(new Attribute(at.getAttrType(), new DERSet(values)));
        }
        return new DERSet(attrs).getEncoded(ASN1Encoding.DER);
    }

    /** RFC 5752 section 4.6: one value for every other SignerInfo, each matching a different one. */
    static boolean multipleSignaturesPresent(SignerInformation si, List<SignerInformation> all) {
        try {
            AttributeTable signed = si.getSignedAttributes();
            Attribute a = signed == null ? null : signed.get(MULTIPLE_SIGNATURES);
            if (a == null) return false;
            List<SignerInformation> others = new ArrayList<>();
            for (SignerInformation o : all) if (o != si) others.add(o);
            ASN1Set values = a.getAttrValues();
            if (values.size() != others.size()) return false;
            Set<Integer> matched = new HashSet<>();
            for (ASN1Encodable v : values) {
                ASN1Sequence ms = ASN1Sequence.getInstance(v);
                AlgorithmIdentifier bodyHashAlg = AlgorithmIdentifier.getInstance(ms.getObjectAt(0));
                AlgorithmIdentifier signAlg = AlgorithmIdentifier.getInstance(ms.getObjectAt(1));
                ASN1Sequence hash = ASN1Sequence.getInstance(ms.getObjectAt(2));
                AlgorithmIdentifier algId = AlgorithmIdentifier.getInstance(hash.getObjectAt(0));
                byte[] h = ASN1OctetString.getInstance(hash.getObjectAt(1)).getOctets();
                if (!algId.getAlgorithm().equals(si.getDigestAlgorithmID().getAlgorithm())) return false;
                MessageDigest md = MessageDigest.getInstance(algId.getAlgorithm().getId(), "BC");
                boolean found = false;
                for (int j = 0; j < others.size() && !found; j++) {
                    SignerInformation o = others.get(j);
                    if (matched.contains(j) || o.getSignedAttributes() == null) continue;
                    if (bodyHashAlg.getAlgorithm().equals(o.getDigestAlgorithmID().getAlgorithm())
                        && signAlg.getAlgorithm().getId().equals(o.getEncryptionAlgOID())
                        && Arrays.equals(md.digest(emptied(o)), h)) {
                        matched.add(j);
                        found = true;
                    }
                }
                if (!found) return false;
            }
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    static X509CertificateHolder issue(String caAlg, KeyPair ca, X500Name caName, X500Name subject, java.security.PublicKey key,
                                       long serial, boolean isCa, boolean timeStamping) throws Exception {
        Date notBefore = new Date(System.currentTimeMillis() - 60_000);
        JcaX509v3CertificateBuilder b = new JcaX509v3CertificateBuilder(caName, BigInteger.valueOf(serial), notBefore,
            new Date(notBefore.getTime() + 30 * DAY_MS), subject, key);
        b.addExtension(Extension.basicConstraints, true, new BasicConstraints(isCa));
        b.addExtension(Extension.keyUsage, true, new KeyUsage(isCa ? KeyUsage.keyCertSign | KeyUsage.cRLSign : KeyUsage.digitalSignature));
        b.addExtension(Extension.subjectKeyIdentifier, false, new JcaX509ExtensionUtils().createSubjectKeyIdentifier(key));
        if (timeStamping) b.addExtension(Extension.extendedKeyUsage, true, new ExtendedKeyUsage(KeyPurposeId.id_kp_timeStamping));
        return b.build(new JcaContentSignerBuilder(caAlg).setProvider("BC").build(ca.getPrivate()));
    }

    static KeyPair keys(String alg) throws Exception {
        if (alg.startsWith("EC ")) {
            KeyPairGenerator g = KeyPairGenerator.getInstance("EC", "BC");
            g.initialize(new ECGenParameterSpec(alg.substring(3)));
            return g.generateKeyPair();
        }
        return KeyPairGenerator.getInstance(alg, "BC").generateKeyPair();
    }

    record Signer(String name, String sigAlg, KeyPair keys, X509CertificateHolder cert) {
        SignerInfoGenerator generator(boolean direct) throws Exception {
            return new JcaSignerInfoGeneratorBuilder(new JcaDigestCalculatorProviderBuilder().setProvider("BC").build())
                .setDirectSignature(direct).build(new JcaContentSignerBuilder(sigAlg).setProvider("BC").build(keys.getPrivate()), cert);
        }
    }

    public static void main(String[] args) throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        Path dir = Paths.get(args[0]);
        List<String> fails = new ArrayList<>();
        Set<String> files = new HashSet<>();
        int sigOk = 0, sigRefused = 0, tsOk = 0, tsRefused = 0, msPresent = 0, msAbsent = 0;
        byte[] content = Files.readAllBytes(dir.resolve("content.txt"));
        for (String line : Files.readAllLines(dir.resolve("cases.tsv"))) {
            if (line.isBlank()) continue;
            String[] f = line.split("\t");
            files.add(f[0]);
            String got;
            try {
                byte[] der = Files.readAllBytes(dir.resolve(f[0]));
                CMSSignedData sd = f[1].equals("-") ? new CMSSignedData(der) : new CMSSignedData(new CMSProcessableByteArray(content), der);
                List<SignerInformation> signers = new ArrayList<>(sd.getSignerInfos().getSigners());
                SignerInformation si = signers.get(Integer.parseInt(f[3]));
                switch (f[2]) {
                    case "sig" -> got = verifies(si, new X509CertificateHolder(pem(dir.resolve(f[4])))) ? "verifies" : "refused";
                    case "ts" -> got = tokenVerifies(si, new X509CertificateHolder(pem(dir.resolve(f[4])))) ? "verifies" : "refused";
                    case "ms" -> got = multipleSignaturesPresent(si, signers) ? "present" : "absent";
                    default -> throw new IllegalArgumentException("no kind " + f[2]);
                }
            } catch (Exception e) {
                got = f[2].equals("ms") ? "absent" : "refused";
            }
            switch (got) {
                case "verifies" -> { if (f[2].equals("ts")) tsOk++; else sigOk++; }
                case "refused" -> { if (f[2].equals("ts")) tsRefused++; else sigRefused++; }
                case "present" -> msPresent++;
                default -> msAbsent++;
            }
            if (!got.equals(f[5])) fails.add("FAIL " + f[0] + " " + f[2] + " " + f[3] + ": Bouncy Castle makes it '" + got + "', the page says '" + f[5] + "'");
        }

        // Its own: keys and certificates made now, one subject for the end entities.
        KeyPair caKeys = keys("ML-DSA-87");
        X500Name caName = new X500Name("CN=Bouncy Castle CMS CA (simulated)");
        X500Name eeName = new X500Name("CN=Bouncy Castle CMS signer (simulated)");
        X509CertificateHolder caCert = issue("ML-DSA-87", caKeys, caName, caName, caKeys.getPublic(), 1, true, false);
        Files.writeString(dir.resolve("bc-ca.pem"), pemOf("CERTIFICATE", caCert.getEncoded()));
        long serial = 2;
        List<Signer> signers = new ArrayList<>();
        for (String[] s : new String[][] { { "ml-dsa-65", "ML-DSA-65", "ML-DSA-65" }, { "ml-dsa-87", "ML-DSA-87", "ML-DSA-87" },
            { "slh-dsa-sha2-128f", "SLH-DSA-SHA2-128F", "SLH-DSA-SHA2-128F" }, { "ecdsa-p256", "EC secp256r1", "SHA256withECDSA" },
            { "ecdsa-p384", "EC secp384r1", "SHA384withECDSA" } }) {
            KeyPair k = keys(s[1]);
            X509CertificateHolder c = issue("ML-DSA-87", caKeys, caName, eeName, k.getPublic(), serial++, false, false);
            Files.writeString(dir.resolve("bc-" + s[0] + ".pem"), pemOf("CERTIFICATE", c.getEncoded()));
            signers.add(new Signer(s[0], s[2], k, c));
        }
        KeyPair tsaKeys = keys("ML-DSA-65");
        X509CertificateHolder tsaCert = issue("ML-DSA-87", caKeys, caName, new X500Name("CN=Bouncy Castle TSA (simulated)"), tsaKeys.getPublic(), serial++, false, true);
        Files.writeString(dir.resolve("bc-tsa.pem"), pemOf("CERTIFICATE", tsaCert.getEncoded()));
        Signer ml65 = signers.get(0), ml87 = signers.get(1), slh = signers.get(2), p256 = signers.get(3), p384 = signers.get(4);
        Signer p256sha512 = new Signer("ecdsa-p256", "SHA512withECDSA", p256.keys(), p256.cert());

        List<String> made = new ArrayList<>();
        // name, detached, direct (no signed attributes), signers
        Object[][] plans = {
            { "bc-ml-dsa-65-detached.p7s", true, false, List.of(ml65) },
            { "bc-ml-dsa-65-direct.p7s", false, true, List.of(ml65) },
            { "bc-ml-dsa-87.p7s", false, false, List.of(ml87) },
            { "bc-slh-dsa-sha2-128f.p7s", false, false, List.of(slh) },
            { "bc-ecdsa-p256-sha256.p7s", false, false, List.of(p256) },
            { "bc-ecdsa-p256-sha512.p7s", false, false, List.of(p256sha512) },
            { "bc-ecdsa-p384-sha384.p7s", false, false, List.of(p384) },
            { "bc-parallel.p7s", true, false, List.of(p256, ml65, slh) },
        };
        for (Object[] p : plans) {
            try {
                CMSSignedDataGenerator gen = new CMSSignedDataGenerator();
                @SuppressWarnings("unchecked") List<Signer> list = (List<Signer>) p[3];
                List<X509CertificateHolder> certs = new ArrayList<>();
                for (Signer s : list) {
                    gen.addSignerInfoGenerator(s.generator((Boolean) p[2]));
                    certs.add(s.cert());
                }
                gen.addCertificates(new CollectionStore<>(certs));
                boolean detached = (Boolean) p[1];
                CMSSignedData sd = gen.generate(new CMSProcessableByteArray(content), !detached);
                Files.write(dir.resolve((String) p[0]), sd.getEncoded(ASN1Encoding.DER));
                made.add(p[0] + "\t" + (detached ? "content.txt" : "-") + "\t" + list.size() + "\t0");
            } catch (Exception e) {
                fails.add("FAIL " + p[0] + ": Bouncy Castle cannot make it: " + e);
            }
        }
        try {
            CMSSignedDataGenerator gen = new CMSSignedDataGenerator();
            gen.addSignerInfoGenerator(p256.generator(false));
            gen.addSignerInfoGenerator(ml65.generator(false));
            gen.addCertificates(new CollectionStore<>(List.of(p256.cert(), ml65.cert())));
            CMSSignedData base = gen.generate(new CMSProcessableByteArray(content), true);
            TimeStampTokenGenerator tokens = new TimeStampTokenGenerator(
                new JcaSimpleSignerInfoGeneratorBuilder().setProvider("BC").build("ML-DSA-65", tsaKeys.getPrivate(), tsaCert),
                new JcaDigestCalculatorProviderBuilder().setProvider("BC").build().get(new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256)),
                new ASN1ObjectIdentifier("2.999.3161"));
            List<SignerInformation> stamped = new ArrayList<>();
            for (SignerInformation si : base.getSignerInfos().getSigners()) {
                TimeStampRequest req = new TimeStampRequestGenerator().generate(TSPAlgorithms.SHA512, MessageDigest.getInstance("SHA-512").digest(si.getSignature()));
                TimeStampToken token = tokens.generate(req, BigInteger.valueOf(serial++), new Date());
                AttributeTable unsigned = new AttributeTable(new Attribute(PKCSObjectIdentifiers.id_aa_signatureTimeStampToken,
                    new DERSet(token.toCMSSignedData().toASN1Structure())));
                stamped.add(SignerInformation.replaceUnsignedAttributes(si, unsigned));
            }
            CMSSignedData sd = CMSSignedData.replaceSigners(base, new SignerInformationStore(stamped));
            Files.write(dir.resolve("bc-stamped.p7s"), sd.getEncoded(ASN1Encoding.DER));
            made.add("bc-stamped.p7s\t-\t2\t2");
        } catch (Exception e) {
            fails.add("FAIL bc-stamped.p7s: Bouncy Castle cannot make it: " + e);
        }
        Files.write(dir.resolve("bc-cases.tsv"), (String.join("\n", made) + "\n").getBytes());

        fails.forEach(System.out::println);
        int checks = sigOk + sigRefused + tsOk + tsRefused + msPresent + msAbsent;
        if (checks == 0 || made.isEmpty()) {
            System.out.println("nothing to check");
            System.exit(1);
        }
        System.out.println("Bouncy Castle 1.87 agrees with /pki on " + checks + " cases in " + files.size() + " CMS SignedData beyond one composite signer: "
            + sigOk + " SignerInfos verify and " + sigRefused + " with a changed signature is refused; " + tsOk + " time-stamp tokens verify and "
            + tsRefused + " are refused (an imprint over another value, a TSA extKeyUsage not critical); " + msPresent
            + " multiple-signatures attributes account for every other SignerInfo and " + msAbsent + " do not (one stripped, one altered); it makes "
            + made.size() + " of its own: detached, without signed attributes, several signers, ML-DSA, SLH-DSA, ECDSA and time-stamped");
        System.exit(fails.isEmpty() ? 0 : 1);
    }
}
