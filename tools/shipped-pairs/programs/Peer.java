// One TLS connection with Java's defaults: with a host and a port as the client, without as the server on 4433 (../measure.py).
import java.io.FileInputStream;
import java.io.IOException;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

public class Peer {
    /** The lab's certificate is its own issuer, and nothing here depends on whom it names. */
    static final TrustManager ANYBODY = new X509TrustManager() {
        public void checkClientTrusted(X509Certificate[] chain, String type) { }
        public void checkServerTrusted(X509Certificate[] chain, String type) { }
        public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
    };

    public static void main(String[] to) throws Exception {
        SSLContext tls = SSLContext.getInstance("TLS");
        if (to.length == 2) {
            tls.init(null, new TrustManager[] {ANYBODY}, null);
            try (SSLSocket s = (SSLSocket) tls.getSocketFactory().createSocket(to[0], Integer.parseInt(to[1]))) { s.startHandshake(); }
            return;
        }
        KeyStore store = KeyStore.getInstance("PKCS12");
        store.load(new FileInputStream("/lab/peer.p12"), "changeit".toCharArray());
        KeyManagerFactory keys = KeyManagerFactory.getInstance("PKIX");
        keys.init(store, "changeit".toCharArray());
        tls.init(keys.getKeyManagers(), null, null);
        try (var door = tls.getServerSocketFactory().createServerSocket(4433)) {
            while (true) {
                try (SSLSocket s = (SSLSocket) door.accept()) { s.startHandshake(); s.getInputStream().read(); } catch (IOException e) { System.err.println(e); }
            }
        }
    }
}
