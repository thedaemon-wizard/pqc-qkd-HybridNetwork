/*
 * The CMP exchanges /ca runs for an end entity that holds no certificate, every message protected with PBMAC1 from a
 * shared secret (RFC 9810 Appendix C.4, RFC 9481 section 6.1.2), read by Bouncy Castle 1.87 (bcprov, bcutil and
 * bcpkix, built from source in the CI job enterprise-pki). Run as a single file:
 * java -cp <the three jars> CmpMacAgrees.java <the directory cmpMacExport.test.ts wrote>.
 *
 * The secret is the lab's published test value, read from secrets.tsv with its reference number. For each exchange
 * this reads the messages as the recipient of each would:
 *   ir        the protection is PBMAC1, and verifies with the secret senderKID's reference names
 *             (ProtectedPKIMessage.verify with JcePBMac1CalculatorProviderBuilder); the sender is the reference in a
 *             commonName alone; no certificate comes with it; the body is ir, one request, with a subject and an
 *             ML-DSA key, and proof of possession by signature, which verifies with the key in the template
 *             (CertificateRequestMessage.isValidSigningKeyPOP);
 *   ip        the MAC verifies, with the request's parameters; transactionID and recipNonce follow the ir; the
 *             status is accepted; caPubs holds the root alone; the certificate is in the clear, holds the requested
 *             key and name, and verifies under the issuing CA's key, the issuing CA's under the intermediate's and
 *             that under the root's, the two CA certificates the ones in extraCerts;
 *   certConf  the MAC verifies; certHash is the hash of the certificate, by hashAlg when present (an ML-DSA issuing
 *             CA, whose signature names no hash) and else by the hash the composite's signature algorithm names;
 *   pkiconf   the MAC verifies, and the body is pkiconf.
 * A broken exchange must be refused at the message /ca stops it at, for the reason /ca stops it, and the CA's answer
 * must be what /ca says it is: an error message signed with the issuing CA's key, in cmp2021, a rejection with the
 * failInfo the breakage gets; or, for a broken proof of possession, an ip that rejects with badPOP, MAC-protected.
 *
 * Two of /ca's breakages Bouncy Castle does not refuse, and they are reported as known differences, not failures:
 * a PBMAC1 of 100 iterations and one with a 4-octet salt verify here. RFC 9481 sets no minimum for either; /ca's CA
 * refuses them as under what RFC 8018 sections 4.1 and 4.2 recommend. A request protected with PasswordBasedMac
 * verifies with Bouncy Castle's PKMACBuilder: a correct MAC of the older kind, which /ca's CA refuses for its
 * algorithm.
 */
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.Security;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.cmp.CertConfirmContent;
import org.bouncycastle.asn1.cmp.CertRepMessage;
import org.bouncycastle.asn1.cmp.CertResponse;
import org.bouncycastle.asn1.cmp.CertStatus;
import org.bouncycastle.asn1.cmp.ErrorMsgContent;
import org.bouncycastle.asn1.cmp.PKIBody;
import org.bouncycastle.asn1.cmp.PKIFailureInfo;
import org.bouncycastle.asn1.cmp.PKIHeader;
import org.bouncycastle.asn1.cmp.PKIStatus;
import org.bouncycastle.asn1.cmp.PKIStatusInfo;
import org.bouncycastle.asn1.pkcs.PBKDF2Params;
import org.bouncycastle.asn1.pkcs.PBMAC1Params;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x500.RDN;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x500.style.IETFUtils;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.cmp.GeneralPKIMessage;
import org.bouncycastle.cert.cmp.ProtectedPKIMessage;
import org.bouncycastle.cert.crmf.CertificateReqMessages;
import org.bouncycastle.cert.crmf.CertificateRequestMessage;
import org.bouncycastle.cert.crmf.PKMACBuilder;
import org.bouncycastle.cert.crmf.jcajce.JcePKMACValuesCalculator;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.DefaultDigestAlgorithmIdentifierFinder;
import org.bouncycastle.operator.DigestCalculator;
import org.bouncycastle.operator.DigestCalculatorProvider;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.pkcs.jcajce.JcePBMac1CalculatorProviderBuilder;
import org.bouncycastle.util.Arrays;

public class CmpMacAgrees {
    /** Where /ca stops each broken exchange, and the start of what this checker reports there. */
    private static final Map<String, String> REFUSED = Map.of(
        "wrong-secret", "ir: the MAC does not verify",
        "salt-changed", "ir: the MAC does not verify",
        "iterations-changed", "ir: the MAC does not verify",
        "truncated-mac", "ir: the MAC does not verify",
        "unknown-reference", "ir: senderKID names no secret this party holds",
        "password-based-mac", "ir: the protection is PasswordBasedMac",
        "pop", "ir: the proof of possession does not verify",
        "ip-mac", "ip: the MAC does not verify");
    /** The breakages Bouncy Castle does not refuse: what it reports instead, which is pinned. */
    private static final Map<String, String> KNOWN_DIFFERENCE = Map.of(
        "weak-iterations", "ir: the MAC verifies with 100 iterations",
        "short-salt", "ir: the MAC verifies with a 4-octet salt");
    /** The failInfo of the error /ca's CA answers each refused request with (RFC 9810's PKIFailureInfo). */
    private static final Map<String, Integer> FAIL_INFO = Map.of(
        "wrong-secret", PKIFailureInfo.badMessageCheck, "salt-changed", PKIFailureInfo.badMessageCheck,
        "iterations-changed", PKIFailureInfo.badMessageCheck, "truncated-mac", PKIFailureInfo.badMessageCheck,
        "unknown-reference", PKIFailureInfo.badMessageCheck, "password-based-mac", PKIFailureInfo.badAlg,
        "weak-iterations", PKIFailureInfo.badAlg, "short-salt", PKIFailureInfo.badAlg);

    private static final DefaultDigestAlgorithmIdentifierFinder FINDER = new DefaultDigestAlgorithmIdentifierFinder();
    private static final Map<String, char[]> SECRETS = new HashMap<>();
    private static DigestCalculatorProvider digests;
    private static int failures = 0;
    private static int macs = 0;
    private static int pops = 0;
    private static int paths = 0;
    private static int withHashAlg = 0;
    private static int withoutHashAlg = 0;
    private static int errors = 0;

    public static void main(String[] args) throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        digests = new JcaDigestCalculatorProviderBuilder().setProvider("BC").build();
        Path dir = Path.of(args[0]);
        for (String line : Files.readAllLines(dir.resolve("secrets.tsv"))) {
            String[] f = line.split("\t");
            SECRETS.put(f[0], f[1].toCharArray());
        }
        int complete = 0;
        int refused = 0;
        int known = 0;
        List<String> cases = Files.readAllLines(dir.resolve("cases.tsv"));
        for (String line : cases) {
            String[] f = line.split("\t");
            String label = f[0], broken = f[1], set = f[2], issuer = f[3];
            List<String> messages = List.of(f[6].split(","));
            String verdict;
            try {
                verdict = exchange(dir, label, broken, set, issuer, messages);
            } catch (Exception e) {
                verdict = "an exception: " + e;
            }
            if (broken.equals("-")) {
                if (verdict.equals("complete")) complete++;
                else problem(label + ": " + verdict);
            } else if (KNOWN_DIFFERENCE.containsKey(broken)) {
                if (verdict.startsWith(KNOWN_DIFFERENCE.get(broken))) {
                    known++;
                    System.out.println("known difference " + label + ": " + verdict);
                } else {
                    problem(label + ": expected \"" + KNOWN_DIFFERENCE.get(broken) + "\", got \"" + verdict + "\"");
                }
            } else if (verdict.startsWith(REFUSED.get(broken))) {
                refused++;
                System.out.println("refused " + label + ": " + verdict);
            } else {
                problem(label + ": expected \"" + REFUSED.get(broken) + "\", got \"" + verdict + "\"");
            }
        }
        if (failures > 0) {
            System.out.println(failures + " disagreement(s)");
            System.exit(1);
        }
        System.out.println("Bouncy Castle 1.87 agrees with /ca on " + cases.size() + " CMP exchanges protected with PBMAC1: " + complete
            + " complete, " + macs + " MACs verify, " + pops + " proofs of possession verify, " + paths
            + " certificates chain to the root in caPubs, " + (withHashAlg + withoutHashAlg) + " certHashes verify (" + withHashAlg
            + " named in hashAlg, " + withoutHashAlg + " by the signature algorithm); " + refused + " broken ones are refused where /ca stops them, "
            + errors + " signed errors and 1 rejecting ip read as /ca answers; " + known + " known differences");
    }

    /** Reads one exchange as its recipients would: "complete", or where and why it stops. */
    private static String exchange(Path dir, String label, String broken, String set, String issuer, List<String> messages) throws Exception {
        X509CertificateHolder root = new X509CertificateHolder(Files.readAllBytes(dir.resolve(label + "-root.der")));
        X509CertificateHolder intermediate = new X509CertificateHolder(Files.readAllBytes(dir.resolve(label + "-intermediate.der")));
        X509CertificateHolder ca = new X509CertificateHolder(Files.readAllBytes(dir.resolve(label + "-ca.der")));

        ProtectedPKIMessage ir = read(dir, label, "ir");
        expect(label, "ir", ir.getHeader().getPvno().getValue().intValueExact() == PKIHeader.CMP_2021, "the version is cmp2021");
        expect(label, "ir", ir.getCertificates().length == 0, "no certificate comes with it");
        expect(label, "ir", ir.getBody().getType() == PKIBody.TYPE_INIT_REQ, "the body is ir");
        String reference = reference(ir);
        expect(label, "ir", reference != null && reference.equals(commonNameAlone(ir.getHeader().getSender())),
            "the sender is the reference senderKID gives, in a commonName alone");
        String stopped = irProtection(label, broken, ir, reference);
        if (stopped != null) return answered(dir, label, broken, ir, ca, messages, stopped);
        CertificateRequestMessage req = CertificateReqMessages.fromPKIBody(ir.getBody()).getRequests()[0];
        expect(label, "ir", CertificateReqMessages.fromPKIBody(ir.getBody()).getRequests().length == 1, "it carries one request");
        expect(label, "ir", req.getCertReqId().getValue().signum() == 0, "certReqId is 0");
        expect(label, "ir", req.getCertTemplate().getSubject() != null && req.getCertTemplate().getPublicKey() != null,
            "the template has a subject and a key");
        expect(label, "ir", req.getProofOfPossessionType() == CertificateRequestMessage.popSigningKey, "proof of possession is by signature");
        if (!req.isValidSigningKeyPOP(new JcaContentVerifierProviderBuilder().setProvider("BC").build(req.getCertTemplate().getPublicKey()))) {
            return rejected(dir, label, ir, reference, messages);
        }
        pops++;
        if (!messages.contains("ip")) return "stopped after ir";

        ProtectedPKIMessage ip = read(dir, label, "ip");
        if (!macVerifies(ip, reference)) return "ip: the MAC does not verify";
        follows(label, "ip", ip, ir);
        expect(label, "ip", ip.getProtectionAlgorithm().equals(ir.getProtectionAlgorithm()), "the CA answers with the request's PBMAC1 parameters");
        expect(label, "ip", X500Name.getInstance(ip.getHeader().getSender().getName()).equals(ca.getSubject()), "the sender is the issuing CA");
        expect(label, "ip", ip.getBody().getType() == PKIBody.TYPE_INIT_REP, "the body is ip");
        CertRepMessage rep = CertRepMessage.getInstance(ip.getBody().getContent());
        CertResponse response = rep.getResponse()[0];
        expect(label, "ip", response.getStatus().getStatus().intValue() == PKIStatus.GRANTED, "the status is accepted");
        expect(label, "ip", rep.getCaPubs() != null && rep.getCaPubs().length == 1
            && new X509CertificateHolder(rep.getCaPubs()[0].getX509v3PKCert()).equals(root), "caPubs holds the root alone");
        X509CertificateHolder[] extra = ip.getCertificates();
        expect(label, "ip", extra.length == 2 && extra[0].equals(ca) && extra[1].equals(intermediate),
            "extraCerts holds the issuing CA's and the intermediate CA's certificates");
        X509CertificateHolder issued = new X509CertificateHolder(response.getCertifiedKeyPair().getCertOrEncCert().getCertificate().getX509v3PKCert());
        expect(label, "ip", Arrays.areEqual(issued.getEncoded(), Files.readAllBytes(dir.resolve(label + "-certificate.der"))),
            "the certificate is the one /ca's end entity took");
        expect(label, "ip", issued.getSubjectPublicKeyInfo().equals(req.getCertTemplate().getPublicKey())
            && issued.getSubject().equals(req.getCertTemplate().getSubject()), "the certificate holds the requested key and name");
        boolean chains = issued.isSignatureValid(new JcaContentVerifierProviderBuilder().setProvider("BC").build(ca))
            && ca.isSignatureValid(new JcaContentVerifierProviderBuilder().setProvider("BC").build(intermediate))
            && intermediate.isSignatureValid(new JcaContentVerifierProviderBuilder().setProvider("BC").build(root))
            && root.isSignatureValid(new JcaContentVerifierProviderBuilder().setProvider("BC").build(root));
        expect(label, "ip", chains, "the certificate verifies under the issuing CA's key, and so on up to the root in caPubs");
        if (chains) paths++;
        if (!messages.contains("certConf")) return "stopped after ip";

        ProtectedPKIMessage cc = read(dir, label, "certConf");
        if (!macVerifies(cc, reference)) return "certConf: the MAC does not verify";
        follows(label, "certConf", cc, ip);
        expect(label, "certConf", cc.getCertificates().length == 0, "no certificate comes with it");
        CertStatus status = CertConfirmContent.getInstance(cc.getBody().getContent()).toCertStatusArray()[0];
        AlgorithmIdentifier hashAlg = status.getHashAlg();
        expect(label, "certConf", (hashAlg != null) == issuer.startsWith("ML-DSA"),
            "hashAlg is present exactly when the signature algorithm names no hash (ML-DSA)");
        byte[] hash = digest(hashAlg != null ? hashAlg : FINDER.find(issued.getSignatureAlgorithm()), issued.getEncoded());
        if (!Arrays.constantTimeAreEqual(status.getCertHash().getOctets(), hash)) return "certConf: certHash is not the hash of the certificate";
        if (hashAlg != null) withHashAlg++; else withoutHashAlg++;
        if (!messages.contains("pkiconf")) return "stopped after certConf";

        ProtectedPKIMessage conf = read(dir, label, "pkiconf");
        if (!macVerifies(conf, reference)) return "pkiconf: the MAC does not verify";
        follows(label, "pkiconf", conf, cc);
        expect(label, "pkiconf", conf.getBody().getType() == PKIBody.TYPE_CONFIRM && DERNull.INSTANCE.equals(conf.getBody().getContent()),
            "the body is pkiconf, NULL");
        return "complete";
    }

    /** The ir's protection as a CA would take it: null when the MAC verifies and nothing is odd, else where it stops. */
    private static String irProtection(String label, String broken, ProtectedPKIMessage ir, String reference) throws Exception {
        if (ir.hasPasswordBasedMacProtection()) {
            char[] secret = SECRETS.get(reference);
            boolean correct = secret != null && ir.verify(new PKMACBuilder(new JcePKMACValuesCalculator().setProvider("BC")), secret);
            return "ir: the protection is PasswordBasedMac, " + (correct ? "a correct one for the secret" : "which does not verify")
                + "; /ca's CA takes PBMAC1 alone";
        }
        if (!PKCSObjectIdentifiers.id_PBMAC1.equals(ir.getProtectionAlgorithm().getAlgorithm())) return "ir: the protection is not PBMAC1";
        if (reference == null || !SECRETS.containsKey(reference)) return "ir: senderKID names no secret this party holds";
        if (!macVerifies(ir, reference)) return "ir: the MAC does not verify";
        PBKDF2Params kdf = PBKDF2Params.getInstance(PBMAC1Params.getInstance(ir.getProtectionAlgorithm().getParameters()).getKeyDerivationFunc().getParameters());
        if (broken.equals("weak-iterations")) return "ir: the MAC verifies with " + kdf.getIterationCount() + " iterations";
        if (broken.equals("short-salt")) return "ir: the MAC verifies with a " + kdf.getSalt().length + "-octet salt";
        return null;
    }

    /** The error /ca's CA answered a refused request with: signed by the issuing CA, in cmp2021, the failInfo the breakage gets. */
    private static String answered(Path dir, String label, String broken, ProtectedPKIMessage ir, X509CertificateHolder ca, List<String> messages,
        String stopped) throws Exception {
        if (!messages.contains("error")) return stopped + ", and no error answers it";
        ProtectedPKIMessage error = read(dir, label, "error");
        expect(label, "error", error.getHeader().getPvno().getValue().intValueExact() == PKIHeader.CMP_2021, "the version is cmp2021");
        expect(label, "error", error.getCertificates().length == 1 && error.getCertificates()[0].equals(ca), "it carries the issuing CA's certificate");
        expect(label, "error", !error.hasPasswordBasedMacProtection()
            && error.verify(new JcaContentVerifierProviderBuilder().setProvider("BC").build(ca)), "the issuing CA's signature verifies");
        follows(label, "error", error, ir);
        expect(label, "error", error.getBody().getType() == PKIBody.TYPE_ERROR, "the body is error");
        PKIStatusInfo info = ErrorMsgContent.getInstance(error.getBody().getContent()).getPKIStatusInfo();
        expect(label, "error", info.getStatus().intValue() == PKIStatus.REJECTION, "the status is rejection");
        boolean named = info.getFailInfo() != null && info.getFailInfo().intValue() == FAIL_INFO.getOrDefault(broken, -1);
        expect(label, "error", named, "the failInfo is the one /ca gives this breakage, alone");
        if (named) errors++;
        return stopped + "; /ca's CA answers " + (FAIL_INFO.getOrDefault(broken, -1) == PKIFailureInfo.badAlg ? "badAlg" : "badMessageCheck");
    }

    /** The ip /ca's CA answered a request whose proof of possession fails with: MAC-protected, a rejection, badPOP, no certificate. */
    private static String rejected(Path dir, String label, ProtectedPKIMessage ir, String reference, List<String> messages) throws Exception {
        if (!messages.contains("ip")) return "ir: the proof of possession does not verify, and no ip answers it";
        ProtectedPKIMessage ip = read(dir, label, "ip");
        expect(label, "ip", macVerifies(ip, reference), "the MAC of the rejecting ip verifies");
        follows(label, "ip", ip, ir);
        CertRepMessage rep = CertRepMessage.getInstance(ip.getBody().getContent());
        CertResponse response = rep.getResponse()[0];
        PKIStatusInfo info = response.getStatus();
        expect(label, "ip", info.getStatus().intValue() == PKIStatus.REJECTION && info.getFailInfo() != null
            && info.getFailInfo().intValue() == PKIFailureInfo.badPOP, "the status is rejection, the failInfo badPOP alone");
        expect(label, "ip", response.getCertifiedKeyPair() == null && rep.getCaPubs() == null, "it carries no certificate and no caPubs");
        return "ir: the proof of possession does not verify; /ca's CA answers with an ip that rejects, badPOP";
    }

    /** The PBMAC1 of `m` verifies with the secret `reference` names, the message being cmp2021 and naming that reference. */
    private static boolean macVerifies(ProtectedPKIMessage m, String reference) throws Exception {
        char[] secret = SECRETS.get(reference);
        if (secret == null || !reference.equals(reference(m)) || m.getHeader().getPvno().getValue().intValueExact() != PKIHeader.CMP_2021
            || !PKCSObjectIdentifiers.id_PBMAC1.equals(m.getProtectionAlgorithm().getAlgorithm())) return false;
        boolean ok = m.verify(new JcePBMac1CalculatorProviderBuilder().setProvider("BC").build(), secret);
        if (ok) macs++;
        return ok;
    }

    /** senderKID as text: the reference number. */
    private static String reference(ProtectedPKIMessage m) {
        ASN1OctetString kid = m.getHeader().getSenderKID();
        return kid == null ? null : new String(kid.getOctets(), StandardCharsets.UTF_8);
    }

    /** The commonName of a sender whose name is one RDN, a commonName; null otherwise. */
    private static String commonNameAlone(GeneralName sender) {
        if (sender.getTagNo() != GeneralName.directoryName) return null;
        RDN[] rdns = X500Name.getInstance(sender.getName()).getRDNs();
        if (rdns.length != 1 || rdns[0].isMultiValued() || !BCStyle.CN.equals(rdns[0].getFirst().getType())) return null;
        return IETFUtils.valueToString(rdns[0].getFirst().getValue());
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

    private static void expect(String label, String name, boolean ok, String what) {
        if (!ok) problem(label + ": " + name + ": not so that " + what);
    }

    private static void problem(String what) {
        failures++;
        System.out.println("FAIL " + what);
    }
}
