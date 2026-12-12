/*
 * The JDK's own TLS 1.3 server (SunJSSE), for the page's TLS code to complete a handshake with (checklist row 4.4g.32).
 *
 *   JDK_KEYSTORE_PASS=... java tools/jdk/TlsEchoServer.java PORT KEYSTORE.p12
 *
 * It listens on 127.0.0.1:PORT, TLS 1.3 only, and takes the three hybrids of RFC 10024 and no other group
 * (SSLParameters.setNamedGroups: X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024, which JEP 527 added).
 * SunJSSE has no ML-DSA SignatureScheme (draft-ietf-tls-mldsa), so it authenticates with the ECDSA P-256 key and
 * certificate of the PKCS #12 keystore, which keytool makes for the run (tools/jdk/tls_server.sh), and signs with
 * ecdsa_secp256r1_sha256, the one scheme it is allowed (SSLParameters.setSignatureSchemes).
 *
 * The JDK writes no key log (SSLKEYLOGFILE): nothing in SunJSSE writes one. So the secrets are checked through what
 * the JDK derives from them. For each connection it reads one line, and sends back "JDK heard: " and the line, then
 * "exporter " and 32 bytes in hex of TLS-Exporter("EXPERIMENTAL tls lab check", the line it read, 32) (RFC 9846
 * section 7.5), which ExtendedSSLSession.exportKeyingMaterialData computes from its exporter_secret. The page's TLS
 * code computes the same from its own exporter_secret; one is the other only if both key schedules agree through the
 * server's Finished. The handshake and application traffic secrets are checked by the records: the client opens the
 * JDK's flight and Finished with the keys it derived, the JDK opens the client's Finished and line, and the client
 * opens the answer.
 *
 * Its first line names the JDK (JEP 322's version elements, and its builder) and the groups it takes.
 */
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.io.FileInputStream;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.util.HexFormat;
import javax.net.ssl.ExtendedSSLSession;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;

public final class TlsEchoServer {
    static final String[] GROUPS = {"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"};
    static final String EXPORTER_LABEL = "EXPERIMENTAL tls lab check";

    public static void main(String[] args) throws Exception {
        if (args.length != 2) {
            System.err.println("usage: JDK_KEYSTORE_PASS=... TlsEchoServer PORT KEYSTORE.p12");
            System.exit(2);
        }
        char[] pass = System.getenv("JDK_KEYSTORE_PASS").toCharArray();
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (FileInputStream in = new FileInputStream(args[1])) {
            ks.load(in, pass);
        }
        KeyManagerFactory kmf = KeyManagerFactory.getInstance("PKIX");
        kmf.init(ks, pass);
        SSLContext context = SSLContext.getInstance("TLSv1.3");
        context.init(kmf.getKeyManagers(), null, null);

        SSLServerSocket server = (SSLServerSocket) context.getServerSocketFactory()
            .createServerSocket(Integer.parseInt(args[0]), 16, InetAddress.getLoopbackAddress());
        SSLParameters params = server.getSSLParameters();
        params.setProtocols(new String[] {"TLSv1.3"});
        params.setNamedGroups(GROUPS);
        params.setSignatureSchemes(new String[] {"ecdsa_secp256r1_sha256"});
        server.setSSLParameters(params);

        Runtime.Version v = Runtime.version();
        System.out.println("JDK " + v.feature() + "." + v.interim() + "." + v.update() + " patch " + v.patch()
            + ", build " + v.build().orElse(0) + " (" + System.getProperty("java.vendor") + "), TLS 1.3 with "
            + String.join(", ", server.getSSLParameters().getNamedGroups()) + ", listening");
        System.out.flush();

        while (true) {
            try (SSLSocket socket = (SSLSocket) server.accept()) {
                socket.setSoTimeout(15_000);
                try {
                    socket.startHandshake();
                    BufferedReader reader = new BufferedReader(new InputStreamReader(socket.getInputStream(), StandardCharsets.UTF_8));
                    String line = reader.readLine();
                    if (line == null) {
                        continue;
                    }
                    ExtendedSSLSession session = (ExtendedSSLSession) socket.getSession();
                    byte[] exported = session.exportKeyingMaterialData(EXPORTER_LABEL, line.getBytes(StandardCharsets.UTF_8), 32);
                    OutputStream out = socket.getOutputStream();
                    out.write(("JDK heard: " + line + "\nexporter " + HexFormat.of().formatHex(exported) + "\n")
                        .getBytes(StandardCharsets.UTF_8));
                    out.flush();
                    System.out.println("handshake with " + session.getProtocol() + ", " + session.getCipherSuite()
                        + ", answered one line");
                } catch (Exception e) {
                    System.out.println("connection ended: " + e);
                }
                System.out.flush();
            }
        }
    }
}
