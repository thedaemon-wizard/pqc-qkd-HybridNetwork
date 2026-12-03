/*
 * The OpenPGP lab's objects (RFC 9980 on RFC 9580's version 6 keys) read by Bouncy Castle 1.87 (bcprov, bcutil and
 * bcpg, built from source in the CI job enterprise-pki), and Bouncy Castle's own made for the lab to read: checklist
 * row 4.4i.6. Run as a single file: java -cp <the jars> PgpAgrees.java <PGP_EXPORT_DIR>/pgp <out-dir>, where
 * src/lib/pgp/pgpExport.test.ts wrote the first directory.
 *
 * It checks, each with Bouncy Castle's own code and, where it has both, with its lightweight (Bc) and JCA operators:
 *   each certificate   Alice's, Bob's and Carol's: a version 6 primary key of algorithm 30 and a subkey of 35, with the
 *                      fingerprints the page gave, and the direct key and subkey binding signatures verifying;
 *   the secret keys    Alice's and Bob's unencrypted secret keys give private keys;
 *   the message        a version 6 PKESK of algorithm 35 naming Bob's subkey, which Alice's key ring cannot open; the
 *                      session key Bob's key unwraps is the one the page used; the decrypted data is a one-pass
 *                      signature, the literal text and Alice's signature, which verifies; the integrity check passes;
 *   the detached       Alice's signature over the text verifies, and not with Carol's key or over another text;
 *   each broken file   a message the page broke is refused, and a detached signature the page broke does not verify.
 * Then it makes a key of its own (api.generateKey: ML-DSA-65+Ed25519 with an ML-KEM-768+X25519 subkey), a message
 * encrypted to the page's Bob and signed with that key, and a detached signature, for
 * src/lib/pgp/pgpFromBouncyCastle.test.ts to read. Exit status 1 if any check fails.
 */
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.Security;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.Iterator;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.bouncycastle.bcpg.ArmoredInputStream;
import org.bouncycastle.bcpg.ArmoredOutputStream;
import org.bouncycastle.bcpg.BCPGInputStream;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openpgp.PGPEncryptedDataList;
import org.bouncycastle.openpgp.PGPKeyPair;
import org.bouncycastle.openpgp.PGPLiteralData;
import org.bouncycastle.openpgp.PGPObjectFactory;
import org.bouncycastle.openpgp.PGPOnePassSignature;
import org.bouncycastle.openpgp.PGPOnePassSignatureList;
import org.bouncycastle.openpgp.PGPPrivateKey;
import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPPublicKeyEncryptedData;
import org.bouncycastle.openpgp.PGPPublicKeyRing;
import org.bouncycastle.openpgp.PGPSecretKey;
import org.bouncycastle.openpgp.PGPSecretKeyRing;
import org.bouncycastle.openpgp.PGPSessionKey;
import org.bouncycastle.openpgp.PGPSignature;
import org.bouncycastle.openpgp.PGPSignatureList;
import org.bouncycastle.openpgp.api.OpenPGPApi;
import org.bouncycastle.openpgp.api.OpenPGPCertificate;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.bouncycastle.openpgp.api.OpenPGPMessageGenerator;
import org.bouncycastle.openpgp.api.OpenPGPSignature;
import org.bouncycastle.openpgp.api.bc.BcOpenPGPApi;
import org.bouncycastle.openpgp.bc.BcPGPObjectFactory;
import org.bouncycastle.openpgp.operator.PGPContentVerifierBuilderProvider;
import org.bouncycastle.openpgp.operator.PublicKeyDataDecryptorFactory;
import org.bouncycastle.openpgp.operator.bc.BcPGPContentVerifierBuilderProvider;
import org.bouncycastle.openpgp.operator.bc.BcPublicKeyDataDecryptorFactory;
import org.bouncycastle.openpgp.operator.jcajce.JcaPGPContentVerifierBuilderProvider;
import org.bouncycastle.openpgp.operator.jcajce.JcePublicKeyDataDecryptorFactoryBuilder;
import org.bouncycastle.util.encoders.Hex;
import org.bouncycastle.util.io.Streams;

public class PgpAgrees
{
    private static int failures = 0;
    private static int checks = 0;

    private static void check(boolean ok, String what)
    {
        checks++;
        if (ok)
        {
            System.out.println("ok   " + what);
        }
        else
        {
            System.out.println("FAIL " + what);
            failures++;
        }
    }

    /**
     * The first object of an armored file. The file is read into memory and the stream left open: Bouncy Castle reads an
     * encrypted packet's data lazily, after nextObject() returns, so closing the stream here made every message unreadable.
     */
    private static Object read(Path file)
        throws IOException
    {
        InputStream in = new ArmoredInputStream(new ByteArrayInputStream(Files.readAllBytes(file)));
        return new BcPGPObjectFactory(new BCPGInputStream(in)).nextObject();
    }

    private static String field(String json, String pattern)
    {
        Matcher m = Pattern.compile(pattern, Pattern.DOTALL).matcher(json);
        if (!m.find())
        {
            throw new IllegalStateException("expect.json has no " + pattern);
        }
        return m.group(1);
    }

    private static PGPContentVerifierBuilderProvider verifiers(boolean bc)
    {
        return bc ? new BcPGPContentVerifierBuilderProvider() : new JcaPGPContentVerifierBuilderProvider().setProvider("BC");
    }

    private static List<PGPPublicKey> keys(PGPPublicKeyRing ring)
    {
        List<PGPPublicKey> out = new ArrayList<>();
        for (Iterator<PGPPublicKey> it = ring.getPublicKeys(); it.hasNext(); )
        {
            out.add(it.next());
        }
        return out;
    }

    /** A certificate the page made: two version 6 keys of algorithms 30 and 35, the page's fingerprints, both self-signatures. */
    private static PGPPublicKeyRing certificate(Path dir, String name, String json)
        throws Exception
    {
        PGPPublicKeyRing ring = (PGPPublicKeyRing)read(dir.resolve(name + ".cert.asc"));
        List<PGPPublicKey> ks = keys(ring);
        PGPPublicKey primary = ks.get(0);
        check(ks.size() == 2, name + "'s certificate holds two keys");
        check(primary.getVersion() == 6 && primary.getAlgorithm() == 30, name + "'s primary key is version 6, algorithm 30 (ML-DSA-65+Ed25519)");
        check(Hex.toHexString(primary.getFingerprint()).equals(field(json, "\"" + name + "\"\\s*:\\s*\\{\\s*\"primary\"\\s*:\\s*\"([0-9a-f]+)\"")),
            name + "'s primary fingerprint is the page's");
        if (ks.size() > 1)
        {
            PGPPublicKey sub = ks.get(1);
            check(sub.getVersion() == 6 && sub.getAlgorithm() == 35 && sub.isEncryptionKey(),
                name + "'s subkey is version 6, algorithm 35 (ML-KEM-768+X25519), an encryption key");
            if (!name.equals("carol"))
            {
                check(Hex.toHexString(sub.getFingerprint()).equals(field(json, "\"" + name + "\".*?\"subkey\"\\s*:\\s*\"([0-9a-f]+)\"")),
                    name + "'s subkey fingerprint is the page's");
            }
            for (boolean bc : new boolean[]{true, false})
            {
                int n = 0;
                for (Iterator<PGPSignature> it = sub.getSignaturesOfType(PGPSignature.SUBKEY_BINDING); it.hasNext(); n++)
                {
                    PGPSignature s = it.next();
                    s.init(verifiers(bc), primary);
                    check(s.verifyCertification(primary, sub), name + "'s subkey binding signature verifies (" + (bc ? "Bc" : "JCA") + ")");
                }
                check(n == 1, name + "'s subkey has one binding signature");
            }
        }
        for (boolean bc : new boolean[]{true, false})
        {
            int n = 0;
            for (Iterator<PGPSignature> it = primary.getSignaturesOfType(PGPSignature.DIRECT_KEY); it.hasNext(); n++)
            {
                PGPSignature s = it.next();
                s.init(verifiers(bc), primary);
                check(s.verifyCertification(primary), name + "'s direct key signature verifies (" + (bc ? "Bc" : "JCA") + ")");
            }
            check(n == 1, name + "'s primary key has one direct key signature");
        }
        return ring;
    }

    /** Bob's read of a message: null if it decrypts to the text with Alice's signature verifying, else why it was refused. */
    private static String readMessage(Path file, PGPSecretKeyRing bob, PGPPublicKeyRing alice, byte[] text, boolean bc, String[] sessionKey)
    {
        try
        {
            PGPEncryptedDataList list = (PGPEncryptedDataList)read(file);
            PGPPublicKeyEncryptedData enc = (PGPPublicKeyEncryptedData)list.get(0);
            PGPSecretKey sk = bob.getSecretKey(enc.getKeyIdentifier());
            if (sk == null)
            {
                return "no key of Bob's for the PKESK";
            }
            PGPPrivateKey priv = sk.extractPrivateKey(null);
            PublicKeyDataDecryptorFactory decryptor = bc ? new BcPublicKeyDataDecryptorFactory(new PGPKeyPair(sk.getPublicKey(), priv))
                : new JcePublicKeyDataDecryptorFactoryBuilder().setProvider("BC").build(priv);
            if (sessionKey != null)
            {
                PGPSessionKey s = enc.getSessionKey(decryptor);
                sessionKey[0] = Hex.toHexString(s.getKey());
                enc = (PGPPublicKeyEncryptedData)((PGPEncryptedDataList)read(file)).get(0);
            }
            PGPObjectFactory plain = new BcPGPObjectFactory(enc.getDataStream(decryptor));
            Object o = plain.nextObject();
            if (!(o instanceof PGPOnePassSignatureList))
            {
                return "no one-pass signature, but " + o;
            }
            PGPOnePassSignature ops = ((PGPOnePassSignatureList)o).get(0);
            PGPPublicKey signer = alice.getPublicKey(ops.getKeyIdentifier());
            if (signer == null || ops.getKeyAlgorithm() != 30)
            {
                return "the one-pass signature names no key of Alice's";
            }
            ops.init(verifiers(bc), signer);
            PGPLiteralData lit = (PGPLiteralData)plain.nextObject();
            byte[] data = Streams.readAll(lit.getDataStream());
            ops.update(data);
            PGPSignatureList sigs = (PGPSignatureList)plain.nextObject();
            if (!Arrays.equals(data, text))
            {
                return "the literal data is not the text";
            }
            if (!ops.verify(sigs.get(0)))
            {
                return "Alice's signature does not verify";
            }
            if (!enc.verify())
            {
                return "the integrity check fails";
            }
            return null;
        }
        catch (Exception e)
        {
            // The whole chain: Bouncy Castle wraps the reason (an AES key wrap or OCB check) in two layers.
            StringBuilder why = new StringBuilder();
            for (Throwable t = e; t != null; t = t.getCause())
            {
                why.append(why.length() == 0 ? "" : " / ").append(t.getClass().getSimpleName()).append(": ").append(t.getMessage());
            }
            return why.toString();
        }
    }

    private static boolean verifies(Path file, PGPPublicKey key, byte[] data, boolean bc)
    {
        try
        {
            PGPSignature s = ((PGPSignatureList)read(file)).get(0);
            s.init(verifiers(bc), key);
            s.update(data);
            return s.verify();
        }
        catch (Exception e)
        {
            System.out.println("     (" + file.getFileName() + ": " + e.getClass().getSimpleName() + ": " + e.getMessage() + ")");
            return false;
        }
    }

    private static String armor(byte[] encoded)
        throws IOException
    {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (ArmoredOutputStream a = new ArmoredOutputStream(out))
        {
            a.write(encoded);
        }
        return out.toString(StandardCharsets.US_ASCII);
    }

    public static void main(String[] args)
        throws Exception
    {
        Security.addProvider(new BouncyCastleProvider());
        Path dir = Path.of(args[0]);
        Path out = Path.of(args[1]);
        String json = Files.readString(dir.resolve("expect.json"));
        byte[] text = Files.readAllBytes(dir.resolve("text.txt"));

        PGPPublicKeyRing alice = certificate(dir, "alice", json);
        PGPPublicKeyRing bob = certificate(dir, "bob", json);
        PGPPublicKeyRing carol = certificate(dir, "carol", json);
        PGPSecretKeyRing aliceSecret = (PGPSecretKeyRing)read(dir.resolve("alice.key.asc"));
        PGPSecretKeyRing bobSecret = (PGPSecretKeyRing)read(dir.resolve("bob.key.asc"));
        for (PGPSecretKeyRing ring : new PGPSecretKeyRing[]{aliceSecret, bobSecret})
        {
            for (Iterator<PGPSecretKey> it = ring.getSecretKeys(); it.hasNext(); )
            {
                PGPSecretKey sk = it.next();
                check(sk.extractPrivateKey(null) != null, "the secret key " + Hex.toHexString(sk.getFingerprint()).substring(0, 16)
                    + "… gives a private key (no passphrase)");
            }
        }

        PGPEncryptedDataList list = (PGPEncryptedDataList)read(dir.resolve("message.asc"));
        PGPPublicKeyEncryptedData enc = (PGPPublicKeyEncryptedData)list.get(0);
        check(list.size() == 1 && enc.getVersion() == 6 && enc.getAlgorithm() == 35, "the message has one version 6 PKESK of algorithm 35");
        check(bobSecret.getSecretKey(enc.getKeyIdentifier()) != null, "the PKESK names Bob's subkey");
        check(aliceSecret.getSecretKey(enc.getKeyIdentifier()) == null, "Alice's key ring has no key for it");
        for (boolean bc : new boolean[]{true, false})
        {
            String[] sessionKey = new String[1];
            String refused = readMessage(dir.resolve("message.asc"), bobSecret, alice, text, bc, sessionKey);
            check(refused == null, "Bob decrypts the message to the text, Alice's signature verifying, integrity passing ("
                + (bc ? "Bc" : "JCA") + ")" + (refused == null ? "" : ": " + refused));
            check(field(json, "\"session_key\"\\s*:\\s*\"([0-9a-f]+)\"").equals(sessionKey[0]),
                "the session key Bob unwraps is the one the page used (" + (bc ? "Bc" : "JCA") + ")");
        }

        PGPPublicKey alicePrimary = alice.getPublicKey();
        for (boolean bc : new boolean[]{true, false})
        {
            String how = " (" + (bc ? "Bc" : "JCA") + ")";
            check(verifies(dir.resolve("detached.asc"), alicePrimary, text, bc), "Alice's detached signature verifies over the text" + how);
            check(!verifies(dir.resolve("detached.asc"), carol.getPublicKey(), text, bc), "it does not verify with Carol's key" + how);
            check(!verifies(dir.resolve("detached.asc"), alicePrimary, (new String(text, StandardCharsets.UTF_8) + "!").getBytes(StandardCharsets.UTF_8), bc),
                "it does not verify over another text" + how);
        }

        int brokenMessages = 0;
        int brokenSignatures = 0;
        try (DirectoryStream<Path> files = Files.newDirectoryStream(dir, "broken-*.asc"))
        {
            for (Path f : files)
            {
                String name = f.getFileName().toString();
                for (boolean bc : new boolean[]{true, false})
                {
                    String how = " (" + (bc ? "Bc" : "JCA") + ")";
                    if (name.startsWith("broken-message-"))
                    {
                        // A changed key share or wrapped key fails AES key wrap's integrity check (RFC 3394); a changed
                        // octet of the encrypted data fails OCB's tag (RFC 7253).
                        String because = name.equals("broken-message-seipd.asc") ? "mac check in OCB failed" : "checksum failed";
                        String refused = readMessage(f, bobSecret, alice, text, bc, null);
                        check(refused != null && refused.contains(because), name + " is refused, " + because + how
                            + (refused == null ? "" : ": " + refused));
                        brokenMessages++;
                    }
                    else
                    {
                        check(!verifies(f, alicePrimary, text, bc), name + " does not verify" + how);
                        brokenSignatures++;
                    }
                }
            }
        }
        check(brokenMessages == 8 && brokenSignatures == 6, "four broken messages and three broken detached signatures were read, each both ways");

        // Bouncy Castle's own, for the page to read.
        Files.createDirectories(out);
        OpenPGPApi api = new BcOpenPGPApi();
        Date now = new Date((System.currentTimeMillis() / 1000) * 1000);
        OpenPGPKey key = api.generateKey(now).mlDsa65Ed25519MlKem768X25519Key(null).build();
        Files.writeString(out.resolve("bc.cert.asc"), key.toCertificate().toAsciiArmoredString());
        byte[] bcText = "Signed by Bouncy Castle 1.87\n".getBytes(StandardCharsets.UTF_8);
        Files.write(out.resolve("bc.text.txt"), bcText);
        OpenPGPCertificate bobCert = api.readKeyOrCertificate().parseCertificate(bob.getEncoded());
        OpenPGPMessageGenerator gen = api.signAndOrEncryptMessage().setArmored(true).addEncryptionCertificate(bobCert)
            .addSigningKey(key).setAllowPadding(false);
        ByteArrayOutputStream message = new ByteArrayOutputStream();
        OutputStream msgOut = gen.open(message);
        msgOut.write(bcText);
        msgOut.close();
        Files.write(out.resolve("bc.message.asc"), message.toByteArray());
        List<OpenPGPSignature.OpenPGPDocumentSignature> detached = api.createDetachedSignature().addSigningKey(key)
            .sign(new ByteArrayInputStream(bcText));
        Files.writeString(out.resolve("bc.detached.asc"), armor(detached.get(0).getSignature().getEncoded()));
        check(true, "Bouncy Castle wrote its certificate, a message to Bob and a detached signature to " + out);

        System.out.println(checks + " checks, " + failures + " failed");
        if (failures == 0)
        {
            System.out.println("Bouncy Castle 1.87 agrees with the OpenPGP lab: three certificates and two secret keys read, the message "
                + "decrypted with the page's session key and Alice's signature verifying, the detached signature, and seven broken files "
                + "refused; it made a key, a message to Bob and a detached signature for the lab to read");
        }
        System.exit(failures == 0 ? 0 : 1);
    }
}
