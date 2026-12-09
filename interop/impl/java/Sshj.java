// sshj side of the SSH interop matrix: a client only.
//
// Usage: java -cp <sshj jars> Sshj.java client <alg> <port> <keydir>
// <alg> is "default", "kex:<SSH kex>" or "hostkey:<SSH host key>". Exits 3 when sshj does not know <alg>.

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import net.schmizz.sshj.DefaultConfig;
import net.schmizz.sshj.SSHClient;
import net.schmizz.sshj.common.Buffer;
import net.schmizz.sshj.common.Factory;

public class Sshj {
    public static void main(String[] args) throws Exception {
        String alg = args[1];
        int port = Integer.parseInt(args[2]);
        Path dir = Path.of(args[3]);
        DefaultConfig config = new DefaultConfig();
        if (alg.startsWith("kex:")) {
            config.setKeyExchangeFactories(only(config.getKeyExchangeFactories(), alg.substring(4), alg));
        } else if (alg.startsWith("hostkey:")) {
            config.setKeyAlgorithms(only(config.getKeyAlgorithms(), alg.substring(8), alg));
        } else if (!alg.equals("default")) {
            unsupported(alg);
        }
        String[] hostLine = Files.readString(dir.resolve("hostpub")).trim().split(" ");
        PublicKey host = new Buffer.PlainBuffer(Base64.getDecoder().decode(hostLine[1])).readPublicKey();
        try (SSHClient client = new SSHClient(config)) {
            client.addHostKeyVerifier(new net.schmizz.sshj.transport.verification.HostKeyVerifier() {
                public boolean verify(String hostname, int p, PublicKey key) {
                    return key.equals(host);
                }

                public List<String> findExistingAlgorithms(String hostname, int p) {
                    return List.of();
                }
            });
            client.connect("127.0.0.1", port);
            client.authPublickey(System.getenv("USER"), client.loadKeys(dir.resolve("user_ed25519").toString()));
            if (!client.isAuthenticated()) {
                throw new IllegalStateException("not authenticated");
            }
        }
    }

    static <T> List<Factory.Named<T>> only(List<Factory.Named<T>> all, String name, String alg) {
        List<Factory.Named<T>> found = new ArrayList<>();
        for (Factory.Named<T> f : all) {
            if (f.getName().equals(name)) {
                found.add(f);
            }
        }
        if (found.isEmpty()) {
            unsupported(alg);
        }
        return found;
    }

    static void unsupported(String alg) {
        System.err.println("unsupported: " + alg);
        System.exit(3);
    }
}
