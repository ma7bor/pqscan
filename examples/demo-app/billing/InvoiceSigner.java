package billing;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;

public class InvoiceSigner {
    private final KeyPair keys;

    public InvoiceSigner() throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
        gen.initialize(3072);
        keys = gen.generateKeyPair();
    }

    public byte[] sign(byte[] invoice) throws Exception {
        Signature s = Signature.getInstance("SHA256withRSA");
        s.initSign(keys.getPrivate());
        s.update(invoice);
        return s.sign();
    }
}
