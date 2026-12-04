/*
 * The Merkle Tree certificates of /ca's model (draft-ietf-plants-merkle-tree-certs-09, whose encodings are -08's), read by Bouncy Castle 1.87
 * (bcprov, bcutil and bcpkix, built from source in the CI job enterprise-pki), whose org.bouncycastle.cert.plants
 * tracks -08. Run as a single file: java -cp <the three jars> MtcAgrees.java <PKI_EXPORT_DIR>/enterprise-pki, under which
 * src/lib/pki/mtcExport.test.ts writes mtc/.
 *
 * It checks, each against Bouncy Castle's own code:
 *   the CA certificate   its CA ID (MTCCertificationAuthorityCertificate.extractCaId) is the first cosigner's, and its
 *                        serial range (extractAuthorityInfo) is the one the page gives its relying party;
 *   the IDs              the log ID, landmark ID and landmark group ID, and a serial (TrustAnchorIDs), are /ca's;
 *   the landmarks        the -08 document parses (LandmarkSequence.parse) and the subtrees of landmark 1 are the
 *                        trusted ones /ca's relying party holds;
 *   each certificate     its MTCProof round-trips (new MTCProof(bytes).encode()); its entry hash
 *                        (MerkleTreeCertificateValidator.computeEntryHash) is the one /ca computed; for a standalone
 *                        one, the CosignedSubtree Bouncy Castle builds (MTCCosignedSubtree.encode) is the one /ca's
 *                        CA signed; and MerkleTreeCertificateValidator.validateCertificate, with the CA and both
 *                        witnesses as cosigners, the policy "the CA and one of the two witnesses", the trusted
 *                        subtrees and the CA certificate's serial range, accepts it exactly when /ca's relying party
 *                        does. For a certificate both refuse, Bouncy Castle's reason is printed: its steps are not
 *                        named as /ca's are, so only the verdicts are compared.
 * Three differences are recorded rather than failed on, each named in cases.tsv's sixth column, and each fails if it goes
 * away (rows 4.4h.27 and 4.4h.60):
 *   bc-accepts   Bouncy Castle accepts what /ca refuses. validateCertificate reads only the outer signatureAlgorithm,
 *                so it accepts a TBSCertificate whose signature field names another algorithm, which section 7.2 step 1
 *                refuses; and extractCaIdFromIssuer reads a CA ID from any ASN.1 string, as dotted decimal, and from an
 *                OCTET STRING, where TAI -08 section 4.1 makes the attribute a RELATIVE-OID, so it accepts an issuer
 *                naming the CA ID in a UTF8String, which /ca refuses at step 6.
 *   bc-step-3    Both refuse, Bouncy Castle at its step 3: it asks for a positive serial number, where section 7.2's
 *                step 3 refuses only a negative one or one above 2^64 - 1, so a serial of 0 goes on to step 4 (a revoked
 *                range, [0, minSerial) for a relying party configured from a CA certificate) or step 5 (log number zero).
 */
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Security;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;

import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.plants.CosignerRequirement;
import org.bouncycastle.cert.plants.LandmarkSequence;
import org.bouncycastle.cert.plants.MTCCertificationAuthorityCertificate;
import org.bouncycastle.cert.plants.MTCCosignedSubtree;
import org.bouncycastle.cert.plants.MTCProof;
import org.bouncycastle.cert.plants.MerkleTreeCertificateValidator;
import org.bouncycastle.cert.plants.MerkleTreeHash;
import org.bouncycastle.cert.plants.TrustAnchorIDs;
import org.bouncycastle.cert.plants.bc.BcSha256MerkleTreeHash;
import org.bouncycastle.cert.plants.jcajce.JcaMTCCosignerVerifierProvider;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

public class MtcAgrees
{
    private static final HexFormat HEX = HexFormat.of();
    /** What validateCertificate says of a serial number below 1, at its step 3. */
    private static final String BC_STEP_3 = "SecurityException: Serial number must be positive";
    private static int failures = 0;

    private static void fail(String what)
    {
        failures++;
        System.out.println("FAIL " + what);
    }

    private static void same(String what, byte[] got, byte[] want)
    {
        if (!Arrays.equals(got, want))
        {
            fail(what + ": Bouncy Castle " + HEX.formatHex(got) + ", /ca " + HEX.formatHex(want));
        }
    }

    public static void main(String[] args) throws Exception
    {
        Security.addProvider(new BouncyCastleProvider());
        Path dir = Path.of(args[0], "mtc");
        MerkleTreeHash hash = new BcSha256MerkleTreeHash();

        // The cosigners: the CA's first, then the witnesses, each an ID and an ML-DSA-44 public key.
        List<byte[]> ids = new ArrayList<>();
        JcaMTCCosignerVerifierProvider.Builder verifiers = new JcaMTCCosignerVerifierProvider.Builder().setProvider("BC");
        KeyFactory mlDsa = KeyFactory.getInstance("ML-DSA", "BC");
        for (String line : Files.readAllLines(dir.resolve("cosigners.tsv")))
        {
            String[] f = line.split("\t");
            byte[] id = HEX.parseHex(f[0]);
            SubjectPublicKeyInfo spki = new SubjectPublicKeyInfo(new AlgorithmIdentifier(NISTObjectIdentifiers.id_ml_dsa_44), HEX.parseHex(f[1]));
            PublicKey key = mlDsa.generatePublic(new X509EncodedKeySpec(spki.getEncoded()));
            verifiers.addCosigner(id, key);
            ids.add(id);
        }
        byte[] caId = ids.get(0);

        // The CA certificate.
        X509CertificateHolder caCert = new X509CertificateHolder(Files.readAllBytes(dir.resolve("ca.der")));
        same("the CA certificate's CA ID", MTCCertificationAuthorityCertificate.extractCaId(caCert), caId);
        var authority = MTCCertificationAuthorityCertificate.extractAuthorityInfo(caCert);
        if (!authority.getMinSerial().equals(BigInteger.ONE.shiftLeft(48)) || !authority.getMaxSerial().equals(BigInteger.ONE.shiftLeft(64).subtract(BigInteger.ONE)))
        {
            fail("the CA certificate's serial range: " + authority.getMinSerial() + " to " + authority.getMaxSerial());
        }

        // The IDs.
        for (String line : Files.readAllLines(dir.resolve("ids.tsv")))
        {
            String[] f = line.split("\t");
            switch (f[0])
            {
            case "log": same("the log ID", TrustAnchorIDs.logId(caId, 1), HEX.parseHex(f[1])); break;
            case "landmark": same("the landmark ID", TrustAnchorIDs.landmarkId(caId, 1, 1), HEX.parseHex(f[1])); break;
            case "group": same("the landmark group ID", TrustAnchorIDs.landmarkGroupId(caId, 1, 1), HEX.parseHex(f[1])); break;
            default:
                if (!TrustAnchorIDs.certSerial(1, 5).equals(new BigInteger(f[1], 16)))
                {
                    fail("the serial of entry 5 of log 1: Bouncy Castle " + TrustAnchorIDs.certSerial(1, 5).toString(16) + ", /ca " + f[1]);
                }
            }
        }

        // The trusted subtrees, and the landmarks they come from.
        List<MerkleTreeCertificateValidator.TrustedSubtree> trusted = new ArrayList<>();
        List<String> trustedText = new ArrayList<>();
        for (String line : Files.readAllLines(dir.resolve("trusted.tsv")))
        {
            String[] f = line.split("\t");
            trusted.add(new MerkleTreeCertificateValidator.TrustedSubtree(Long.parseLong(f[0]), Long.parseLong(f[1]), Long.parseLong(f[2]), HEX.parseHex(f[3])));
            trustedText.add("[" + f[1] + ", " + f[2] + ")");
        }
        long now = Long.parseLong(Files.readString(dir.resolve("now.txt")).trim());
        LandmarkSequence landmarks = LandmarkSequence.parse(Files.readString(dir.resolve("landmarks.txt"), StandardCharsets.US_ASCII), now);
        List<String> first = new ArrayList<>();
        for (long[] s : landmarks.landmarkSubtrees(1))
        {
            if (s[0] != s[1])
            {
                first.add("[" + s[0] + ", " + s[1] + ")");
            }
        }
        if (!first.equals(trustedText))
        {
            fail("landmark 1's subtrees: Bouncy Castle " + first + ", /ca's relying party trusts " + trustedText);
        }

        // The relying party: the CA and one of the two witnesses, the trusted subtrees, the CA certificate's range.
        CosignerRequirement policy = CosignerRequirement.allOf(CosignerRequirement.issuingCA(),
            CosignerRequirement.atLeast(1, CosignerRequirement.cosigner(ids.get(1)), CosignerRequirement.cosigner(ids.get(2))));
        MerkleTreeCertificateValidator.ValidationParams params = new MerkleTreeCertificateValidator.ValidationParams(
            verifiers.build(), trusted, new ArrayList<>(), 0, hash, authority).requireCosigners(policy);

        int verified = 0, refused = 0, bySubtree = 0, known = 0;
        for (String line : Files.readAllLines(dir.resolve("cases.tsv")))
        {
            String[] f = line.split("\t", -1);
            String label = f[0], kind = f[1], expected = f[2];
            byte[] der = Files.readAllBytes(dir.resolve(label + ".der"));
            X509CertificateHolder cert = new X509CertificateHolder(der);
            if (!f[3].isEmpty())
            {
                MTCProof proof = new MTCProof(cert.getSignature());
                same(label + ": the MTCProof, decoded and encoded again", proof.encode(), cert.getSignature());
                same(label + ": the entry hash", MerkleTreeCertificateValidator.computeEntryHash(cert, proof.getExtensionsWire(), hash), HEX.parseHex(f[3]));
                if (!f[4].isEmpty())
                {
                    byte[] subtreeHash = HEX.parseHex(f[4].substring(f[4].length() - 64));
                    same(label + ": the CosignedSubtree the CA signs", MTCCosignedSubtree.encode(TrustAnchorIDs.logId(caId, 1), proof.getStart(), proof.getEnd(), subtreeHash, caId), HEX.parseHex(f[4]));
                }
            }
            String verdict;
            try
            {
                MerkleTreeCertificateValidator.validateCertificate(cert, params);
                verdict = "ok";
            }
            catch (Exception e)
            {
                verdict = e.getClass().getSimpleName() + ": " + e.getMessage();
            }
            boolean bcAccepts = verdict.equals("ok");
            if (f.length > 5 && f[5].equals("bc-step-3"))
            {
                // Refused by both, Bouncy Castle at its step 3, which asks for a positive serial: it must still be so.
                if (verdict.equals(BC_STEP_3))
                {
                    known++;
                    System.out.println("known difference " + label + ": /ca refuses it at step " + expected + ", Bouncy Castle at its step 3 (" + verdict + ")");
                }
                else
                {
                    fail(label + ": recorded as refused by Bouncy Castle at its step 3, which now gives " + verdict + ": update the record");
                }
                continue;
            }
            if (f.length > 5 && f[5].equals("bc-accepts"))
            {
                // A difference recorded, not a disagreement: it must still be there, or the record is out of date.
                if (bcAccepts)
                {
                    known++;
                    System.out.println("known difference " + label + ": /ca refuses it at step " + expected + ", Bouncy Castle accepts it");
                }
                else
                {
                    fail(label + ": recorded as accepted by Bouncy Castle, which now refuses it (" + verdict + "): update the record");
                }
                continue;
            }
            if (bcAccepts != expected.equals("ok"))
            {
                fail(label + " (" + kind + "): /ca says " + expected + ", Bouncy Castle " + verdict);
            }
            else if (bcAccepts)
            {
                verified++;
                if (kind.equals("landmark-relative"))
                {
                    bySubtree++;
                }
            }
            else
            {
                refused++;
                System.out.println("refused " + label + " (/ca: step " + expected + "): " + verdict);
            }
        }
        if (failures > 0)
        {
            System.out.println(failures + " disagreements");
            System.exit(1);
        }
        System.out.println("Bouncy Castle 1.87 agrees with /ca's Merkle Tree certificates: " + verified + " verified (" + bySubtree
            + " by a trusted landmark subtree), " + refused + " refused where /ca refuses them, and the CA certificate, IDs, landmarks,"
            + " MTCProofs, entry hashes and cosigned subtrees the same; " + known + (known == 1 ? " known difference" : " known differences"));
    }
}
