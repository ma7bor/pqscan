// Java side of the TLS interop matrix: JSSE (SunJSSE), with the JDK's own providers.
//
// Usage: java Tls.java {server,client} <alg> <port> <keydir>
// <alg> is "default", "group:<TLS group>" or "cert:mldsa65". Exits 3 when this JDK does not know <alg>.

import java.io.FileInputStream;
import java.net.Socket;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;

public class Tls {
    public static void main(String[] args) throws Exception {
        String mode = args[0], alg = args[1];
        int port = Integer.parseInt(args[2]);
        Path dir = Path.of(args[3]);
        String prefix = "";
        String group = null;
        if (alg.startsWith("group:")) {
            String wanted = alg.substring("group:".length());
            for (String known : SSLContext.getDefault().getSupportedSSLParameters().getNamedGroups()) {
                if (known.equalsIgnoreCase(wanted)) {
                    group = known; // JSSE spells some groups in lower case, such as x25519
                }
            }
            if (group == null) {
                unsupported(alg);
            }
        } else if (alg.equals("cert:mldsa65")) {
            String[] schemes = SSLContext.getDefault().getSupportedSSLParameters().getSignatureSchemes();
            if (schemes == null || !java.util.List.of(schemes).contains("mldsa65")) {
                unsupported(alg); // the JDK may have ML-DSA keys without the TLS signature scheme
            }
            prefix = "mldsa-";
        } else if (!alg.equals("default")) {
            unsupported(alg);
        }
        if (mode.equals("server")) {
            server(group, port, dir.resolve(prefix + "server.p12"), alg);
        } else {
            client(group, port, dir.resolve(prefix + "ca.pem"));
        }
    }

    static void unsupported(String alg) {
        System.err.println("unsupported: " + alg);
        System.exit(3);
    }

    static SSLParameters params(SSLParameters p, String group) {
        p.setProtocols(new String[] {"TLSv1.3"});
        if (group != null) {
            p.setNamedGroups(new String[] {group});
        }
        return p;
    }

    static void server(String group, int port, Path p12, String alg) throws Exception {
        SSLContext ctx = SSLContext.getInstance("TLS");
        try {
            KeyStore ks = KeyStore.getInstance("PKCS12");
            try (FileInputStream in = new FileInputStream(p12.toFile())) {
                ks.load(in, "test".toCharArray());
            }
            KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            kmf.init(ks, "test".toCharArray());
            ctx.init(kmf.getKeyManagers(), null, null);
        } catch (Exception e) {
            System.err.println(e);
            unsupported(alg);
        }
        try (SSLServerSocket ss = (SSLServerSocket) ctx.getServerSocketFactory().createServerSocket()) {
            ss.bind(new java.net.InetSocketAddress("127.0.0.1", port));
            while (true) {
                try (SSLSocket s = (SSLSocket) ss.accept()) {
                    s.setSSLParameters(params(s.getSSLParameters(), group));
                    s.startHandshake();
                } catch (Exception e) {
                    System.err.println("handshake: " + e);
                }
            }
        }
    }

    static void client(String group, int port, Path ca) throws Exception {
        KeyStore trust = KeyStore.getInstance("PKCS12");
        trust.load(null, null);
        try (FileInputStream in = new FileInputStream(ca.toFile())) {
            trust.setCertificateEntry("ca", CertificateFactory.getInstance("X.509").generateCertificate(in));
        }
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(trust);
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(null, tmf.getTrustManagers(), null);
        Socket plain = new Socket("127.0.0.1", port);
        try (SSLSocket s = (SSLSocket) ctx.getSocketFactory().createSocket(plain, "localhost", port, true)) {
            SSLParameters p = params(s.getSSLParameters(), group);
            p.setEndpointIdentificationAlgorithm("HTTPS");
            s.setSSLParameters(p);
            s.startHandshake();
        }
    }
}
