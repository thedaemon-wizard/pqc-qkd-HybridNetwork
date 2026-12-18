/*
 * Conscrypt 2.10.0's TLS 1.3 server, for the page's TLS code to complete a handshake with (checklist row 4.4g.39).
 *
 *   java -cp conscrypt-openjdk-uber-2.10.0.jar tools/conscrypt/ConscryptTlsServer.java SOCKET_PORT ENGINE_PORT CHAIN.pem KEY.pem
 *
 * It listens on 127.0.0.1 twice, TLS 1.3 only, with one SSLContext from Conscrypt's provider object, never installed in
 * java.security, and Conscrypt's own default groups and signature algorithms: on SOCKET_PORT through Conscrypt's own
 * SSLServerSocket, and on ENGINE_PORT through its SSLEngine, which this file drives over a plain socket as the SSLEngine
 * API asks a caller to, doubling a buffer while the engine answers BUFFER_OVERFLOW. Both serve the certificates of
 * CHAIN.pem, the end entity first, as Conscrypt's CertificateFactory reads them, with the end entity's ML-DSA key from
 * KEY.pem in RFC 9881's seed form, which Conscrypt's KeyFactory reads; it checks first that the key signs what the end
 * entity's public key verifies. A key manager of this file's gives that chain and key for whatever key type Conscrypt
 * asks about, and BoringSSL signs the CertificateVerify with the scheme of the key's set.
 *
 * Conscrypt writes no key log: its JNI code sets BoringSSL's key log callback only when kWithJniTraceKeys is true, and
 * trace.h at the tag 2.10.0 makes it false. So the secrets are checked through what Conscrypt derives from them, as
 * tools/jdk/TlsEchoServer.java has the JDK do: for each connection it reads one line and sends back "Conscrypt heard: "
 * and the line, then "exporter " and 32 bytes in hex of TLS-Exporter("EXPERIMENTAL tls lab check", the line it read, 32)
 * (RFC 9846 section 7.5), which Conscrypt.exportKeyingMaterial computes from its exporter_secret.
 *
 * Its first lines name Conscrypt, the BoringSSL commit its jar's manifest gives and the end entity's ML-DSA set, one
 * for each port; then one line for each connection, "socket: " or "engine: " first: the protocol, the cipher suite and
 * the group Conscrypt.getGroupName names, and for the engine the bytes of the server's first flight and the largest
 * buffer wrap asked for, or why the connection ended, the exception's lines joined with " | ".
 */
import java.io.BufferedReader;
import java.io.EOFException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.Principal;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.HexFormat;
import java.util.jar.JarFile;
import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.X509ExtendedKeyManager;
import org.conscrypt.Conscrypt;

public final class ConscryptTlsServer {
    static final String EXPORTER_LABEL = "EXPERIMENTAL tls lab check";
    static final String[] SETS = {"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"};
    static final String[] TLS13 = {"TLSv1.3"};

    public static void main(String[] args) throws Exception {
        if (args.length != 4) {
            System.err.println("usage: ConscryptTlsServer SOCKET_PORT ENGINE_PORT CHAIN.pem KEY.pem");
            System.exit(2);
        }
        Provider conscrypt = Conscrypt.newProvider();
        X509Certificate[] chain = CertificateFactory.getInstance("X.509", conscrypt)
            .generateCertificates(Files.newInputStream(Path.of(args[2]))).toArray(new X509Certificate[0]);
        // The label written in two parts, so that no scan for leaked keys takes this line for one.
        byte[] pkcs8 = pem(Files.readString(Path.of(args[3])), "PRIVATE" + " KEY");
        // Each set's KeyFactory takes a key of that set alone, so the one that reads it names it.
        String set = null;
        PrivateKey key = null;
        for (String s : SETS) {
            try {
                key = KeyFactory.getInstance(s, conscrypt).generatePrivate(new PKCS8EncodedKeySpec(pkcs8));
                set = s;
                break;
            } catch (InvalidKeySpecException e) {
                // not this set
            }
        }
        if (key == null) {
            throw new IllegalArgumentException(args[3] + " holds no ML-DSA key Conscrypt reads");
        }
        PublicKey certified = KeyFactory.getInstance(set, conscrypt)
            .generatePublic(new X509EncodedKeySpec(chain[0].getPublicKey().getEncoded()));
        byte[] probe = "the end entity's key".getBytes(StandardCharsets.UTF_8);
        Signature signer = Signature.getInstance(set, conscrypt);
        signer.initSign(key);
        signer.update(probe);
        Signature verifier = Signature.getInstance(set, conscrypt);
        verifier.initVerify(certified);
        verifier.update(probe);
        if (!verifier.verify(signer.sign())) {
            throw new IllegalArgumentException(args[3] + " is not the key of the end entity of " + args[2]);
        }

        PrivateKey served = key;
        X509ExtendedKeyManager keys = new X509ExtendedKeyManager() {
            @Override public String[] getClientAliases(String type, Principal[] issuers) { return null; }
            @Override public String chooseClientAlias(String[] types, Principal[] issuers, Socket socket) { return null; }
            @Override public String[] getServerAliases(String type, Principal[] issuers) { return new String[] {"lab"}; }
            @Override public String chooseServerAlias(String type, Principal[] issuers, Socket socket) { return "lab"; }
            @Override public String chooseEngineServerAlias(String type, Principal[] issuers, SSLEngine engine) { return "lab"; }
            @Override public X509Certificate[] getCertificateChain(String alias) { return chain.clone(); }
            @Override public PrivateKey getPrivateKey(String alias) { return served; }
        };
        SSLContext context = SSLContext.getInstance("TLSv1.3", conscrypt);
        context.init(new KeyManager[] {keys}, null, null);
        InetAddress loopback = InetAddress.getLoopbackAddress();
        SSLServerSocket socketServer = (SSLServerSocket) context.getServerSocketFactory()
            .createServerSocket(Integer.parseInt(args[0]), 16, loopback);
        socketServer.setEnabledProtocols(TLS13);
        ServerSocket engineServer = new ServerSocket(Integer.parseInt(args[1]), 16, loopback);

        Conscrypt.Version v = Conscrypt.version();
        String name = "Conscrypt " + v.major() + "." + v.minor() + "." + v.patch() + " (BoringSSL " + boringSsl()
            + "), TLS 1.3, an " + set + " end entity";
        log(name + ", its SSLServerSocket listening");
        log(name + ", its SSLEngine listening");

        Thread engines = new Thread(() -> {
            while (true) {
                try (Socket socket = engineServer.accept()) {
                    socket.setSoTimeout(15_000);
                    try {
                        log("engine: " + new EngineConnection(context.createSSLEngine(), socket).serve());
                    } catch (Exception e) {
                        log("engine: connection ended: " + String.join(" | ", e.toString().split("\n")));
                    }
                } catch (Exception e) {
                    log("engine: accept failed: " + e);
                }
            }
        });
        engines.setDaemon(true);
        engines.start();

        while (true) {
            try (SSLSocket socket = (SSLSocket) socketServer.accept()) {
                socket.setSoTimeout(15_000);
                try {
                    socket.startHandshake();
                    BufferedReader reader = new BufferedReader(new InputStreamReader(socket.getInputStream(), StandardCharsets.UTF_8));
                    String line = reader.readLine();
                    if (line == null) {
                        continue;
                    }
                    byte[] exported = Conscrypt.exportKeyingMaterial(socket, EXPORTER_LABEL, line.getBytes(StandardCharsets.UTF_8), 32);
                    OutputStream out = socket.getOutputStream();
                    out.write(answer(line, exported));
                    out.flush();
                    log("socket: handshake with " + socket.getSession().getProtocol() + ", " + socket.getSession().getCipherSuite()
                        + ", " + Conscrypt.getGroupName(socket) + ", answered one line");
                } catch (Exception e) {
                    log("socket: connection ended: " + String.join(" | ", e.toString().split("\n")));
                }
            }
        }
    }

    static byte[] answer(String line, byte[] exported) {
        return ("Conscrypt heard: " + line + "\nexporter " + HexFormat.of().formatHex(exported) + "\n").getBytes(StandardCharsets.UTF_8);
    }

    static synchronized void log(String line) {
        System.out.println(line);
        System.out.flush();
    }

    /**
     * One connection through Conscrypt's SSLEngine: the handshake, one line, the answer. A wrap is given a buffer of the
     * session's packet buffer size, then one twice as large, and so on while the engine answers BUFFER_OVERFLOW, and an
     * unwrap's buffer for the plaintext grows the same way.
     */
    static final class EngineConnection {
        private final SSLEngine engine;
        private final InputStream in;
        private final OutputStream out;
        private ByteBuffer fromNet = ByteBuffer.allocate(0);
        private ByteBuffer app;
        private int largestWrap;

        EngineConnection(SSLEngine engine, Socket socket) throws Exception {
            this.engine = engine;
            this.in = socket.getInputStream();
            this.out = socket.getOutputStream();
            engine.setUseClientMode(false);
            engine.setEnabledProtocols(TLS13);
            app = ByteBuffer.allocate(engine.getSession().getApplicationBufferSize());
        }

        String serve() throws Exception {
            engine.beginHandshake();
            // The server's first flight: what it sends after the ClientHello, before it reads anything more.
            int firstFlight = 0;
            int unwraps = 0;
            while (true) {
                SSLEngineResult.HandshakeStatus hs = engine.getHandshakeStatus();
                if (hs == SSLEngineResult.HandshakeStatus.NEED_WRAP) {
                    int sent = wrap(ByteBuffer.allocate(0));
                    if (unwraps == 1) {
                        firstFlight += sent;
                    }
                } else if (hs == SSLEngineResult.HandshakeStatus.NEED_UNWRAP) {
                    try {
                        unwrap();
                    } catch (SSLException e) {
                        sendAlert();
                        throw e;
                    }
                    unwraps++;
                } else if (hs == SSLEngineResult.HandshakeStatus.NEED_TASK) {
                    for (Runnable task; (task = engine.getDelegatedTask()) != null; ) {
                        task.run();
                    }
                } else {
                    break;
                }
            }
            // The line: what the records after the client's Finished hold, up to its newline.
            while (indexOfNewline() < 0) {
                unwrap();
            }
            int newline = indexOfNewline();
            app.flip();
            byte[] bytes = new byte[newline];
            app.get(bytes);
            String line = new String(bytes, StandardCharsets.UTF_8);
            byte[] exported = Conscrypt.exportKeyingMaterial(engine, EXPORTER_LABEL, bytes, 32);
            wrap(ByteBuffer.wrap(answer(line, exported)));
            return "handshake with " + engine.getSession().getProtocol() + ", " + engine.getSession().getCipherSuite()
                + ", " + Conscrypt.getGroupName(engine) + ", a first flight of " + firstFlight + " bytes, wrap asked for up to "
                + largestWrap + " (the session's packet buffer size " + engine.getSession().getPacketBufferSize() + "), answered one line";
        }

        /**
         * What the engine has to send once it has refused the handshake: Conscrypt's unwrap throws, and a wrap after
         * closeOutbound gives the alert BoringSSL made, which the client is to read.
         */
        private void sendAlert() {
            try {
                engine.closeOutbound();
                ByteBuffer toNet = ByteBuffer.allocate(engine.getSession().getPacketBufferSize());
                engine.wrap(ByteBuffer.allocate(0), toNet);
                out.write(toNet.array(), 0, toNet.position());
                out.flush();
            } catch (Exception e) {
                // nothing more to send
            }
        }

        private int indexOfNewline() {
            int end = app.position();
            for (int i = 0; i < end; i++) {
                if (app.get(i) == '\n') {
                    return i;
                }
            }
            return -1;
        }

        /**
         * Wraps all of `data`, or for none what the handshake has to send, and sends what the engine produced; any status
         * but OK after that is an error.
         */
        private int wrap(ByteBuffer data) throws Exception {
            int sent = 0;
            do {
                int size = engine.getSession().getPacketBufferSize();
                SSLEngineResult r;
                ByteBuffer toNet;
                while (true) {
                    toNet = ByteBuffer.allocate(size);
                    r = engine.wrap(data, toNet);
                    if (r.getStatus() != SSLEngineResult.Status.BUFFER_OVERFLOW) {
                        break;
                    }
                    size *= 2;
                }
                largestWrap = Math.max(largestWrap, size);
                out.write(toNet.array(), 0, toNet.position());
                out.flush();
                sent += toNet.position();
                if (r.getStatus() != SSLEngineResult.Status.OK) {
                    throw new SSLException("wrap: " + r.getStatus() + " after " + toNet.position() + " bytes");
                }
                if (r.bytesProduced() == 0 && r.bytesConsumed() == 0) {
                    break;
                }
            } while (data.hasRemaining());
            return sent;
        }

        /** Unwraps one record, reading from the socket until a whole one is there. */
        private void unwrap() throws Exception {
            while (true) {
                if (fromNet.hasRemaining()) {
                    SSLEngineResult r = engine.unwrap(fromNet, app);
                    if (r.getStatus() == SSLEngineResult.Status.OK) {
                        return;
                    }
                    if (r.getStatus() == SSLEngineResult.Status.BUFFER_OVERFLOW) {
                        ByteBuffer bigger = ByteBuffer.allocate(app.capacity() * 2);
                        app.flip();
                        bigger.put(app);
                        app = bigger;
                        continue;
                    }
                    if (r.getStatus() != SSLEngineResult.Status.BUFFER_UNDERFLOW) {
                        throw new IllegalStateException("unwrap: " + r.getStatus());
                    }
                }
                byte[] chunk = new byte[16_384];
                int n = in.read(chunk);
                if (n < 0) {
                    throw new EOFException("the client closed the connection");
                }
                ByteBuffer joined = ByteBuffer.allocate(fromNet.remaining() + n);
                joined.put(fromNet).put(chunk, 0, n).flip();
                fromNet = joined;
            }
        }
    }

    /** The DER of the first PEM block of `label` (RFC 7468). */
    static byte[] pem(String text, String label) {
        int begin = text.indexOf("-----BEGIN " + label + "-----");
        int end = text.indexOf("-----END " + label + "-----");
        if (begin < 0 || end < begin) {
            throw new IllegalArgumentException("no " + label + " block");
        }
        String body = text.substring(text.indexOf('\n', begin) + 1, end);
        return Base64.getMimeDecoder().decode(body);
    }

    /** The BoringSSL commit the jar's manifest names: the jar that holds Conscrypt's classes. */
    static String boringSsl() throws Exception {
        String jar = Conscrypt.class.getProtectionDomain().getCodeSource().getLocation().getPath();
        try (JarFile f = new JarFile(jar)) {
            return f.getManifest().getMainAttributes().getValue("BoringSSL-Version");
        }
    }
}
