import java.security.*;
import javax.crypto.*;

class Keys {
    KeyPair rsa() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(2048);
        return g.generateKeyPair();
    }
    Signature sign() throws Exception { return Signature.getInstance("SHA256withECDSA"); }
    KEM kem() throws Exception { return KEM.getInstance("ML-KEM"); }
    SecretKey aes() throws Exception { return KeyGenerator.getInstance("AES").generateKey(); }
}
