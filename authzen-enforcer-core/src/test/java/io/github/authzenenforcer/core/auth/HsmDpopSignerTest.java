package io.github.authzenenforcer.core.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.authzenenforcer.core.DpopException;

import java.security.InvalidKeyException;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.ProviderException;
import java.security.PublicKey;
import java.security.Security;
import java.security.Signature;
import java.security.SignatureException;
import java.security.SignatureSpi;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * Keys that never leave a hardware module: the private key has no encoding, and only the module's
 * provider can sign with it.
 */
public class HsmDpopSignerTest {

    private static final String PROVIDER = "AuthZenTestHsm";

    @BeforeAll
    static void installProvider() {
        Security.addProvider(new HsmProvider());
    }

    @AfterAll
    static void removeProvider() {
        Security.removeProvider(PROVIDER);
    }

    @Test
    void signsWithAKeyWhoseValueCannotBeRead() throws Exception {
        KeyPair keyPair = DpopSignerTest.ecKeyPair("secp256r1");
        HsmKey key = new HsmKey(keyPair.getPrivate());
        DpopSigner signer = DpopSigner.of(new KeyPair(keyPair.getPublic(), key));
        byte[] input = "header.payload".getBytes();

        byte[] signature = signer.sign(input);

        assertTrue(DpopSignerTest.verify("ES256", keyPair.getPublic(), input, signature));
        assertTrue(key.signatures > 0);
    }

    @Test
    void reportsAFailingModuleAsDpopException() throws Exception {
        KeyPair keyPair = DpopSignerTest.ecKeyPair("secp256r1");
        HsmKey key = new HsmKey(keyPair.getPrivate());
        DpopSigner signer = DpopSigner.of(new KeyPair(keyPair.getPublic(), key));
        key.removed = true;

        DpopException e = assertThrows(DpopException.class, () -> signer.sign(new byte[] {1}));

        assertEquals("Signing the DPoP proof with ES256 failed", e.getMessage());
        assertInstanceOf(ProviderException.class, e.getCause());
    }

    @Test
    void rejectsAnEcKeyWithoutCurve() throws Exception {
        KeyPair keyPair = DpopSignerTest.ecKeyPair("secp256r1");
        ECPublicKey real = (ECPublicKey) keyPair.getPublic();
        PublicKey noCurve = new ECPublicKey() {
            private static final long serialVersionUID = 1L;

            @Override
            public ECPoint getW() {
                return real.getW();
            }

            @Override
            public ECParameterSpec getParams() {
                return null;
            }

            @Override
            public String getAlgorithm() {
                return "EC";
            }

            @Override
            public String getFormat() {
                return null;
            }

            @Override
            public byte[] getEncoded() {
                return null;
            }
        };
        KeyPair pair = new KeyPair(noCurve, keyPair.getPrivate());

        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> DpopSigner.of(pair));
        assertEquals("The EC key names no curve; use P-256 or P-384", e.getMessage());
    }

    /** A private key that only the test module can use. */
    static final class HsmKey implements PrivateKey {

        private static final long serialVersionUID = 1L;

        private final transient PrivateKey inside;
        volatile boolean removed;
        volatile int signatures;

        HsmKey(PrivateKey inside) {
            this.inside = inside;
        }

        @Override
        public String getAlgorithm() {
            return "EC";
        }

        @Override
        public String getFormat() {
            return null;
        }

        @Override
        public byte[] getEncoded() {
            return null;
        }
    }

    /** The module's provider: signs only with {@link HsmKey}. */
    public static final class HsmProvider extends Provider {

        private static final long serialVersionUID = 1L;

        HsmProvider() {
            super(PROVIDER, "1.0", "Test hardware module");
            put("Signature.SHA256withECDSA", HsmSignature.class.getName());
            put("Signature.SHA256withECDSA SupportedKeyClasses", HsmKey.class.getName());
        }
    }

    /** Signs inside the module and fails like a removed token. */
    public static final class HsmSignature extends SignatureSpi {

        private HsmKey key;
        private Signature inside;

        public HsmSignature() {
        }

        @Override
        protected void engineInitSign(PrivateKey privateKey) throws InvalidKeyException {
            if (!(privateKey instanceof HsmKey hsm)) {
                throw new InvalidKeyException("not a module key");
            }
            try {
                key = hsm;
                inside = Signature.getInstance("SHA256withECDSA", "SunEC");
                inside.initSign(hsm.inside);
            } catch (java.security.GeneralSecurityException e) {
                throw new InvalidKeyException(e);
            }
        }

        @Override
        protected void engineInitVerify(PublicKey publicKey) throws InvalidKeyException {
            throw new InvalidKeyException("the module only signs");
        }

        @Override
        protected void engineUpdate(byte b) throws SignatureException {
            inside.update(b);
        }

        @Override
        protected void engineUpdate(byte[] b, int off, int len) throws SignatureException {
            inside.update(b, off, len);
        }

        @Override
        protected byte[] engineSign() throws SignatureException {
            if (key.removed) {
                throw new ProviderException("token removed");
            }
            key.signatures++;
            return inside.sign();
        }

        @Override
        protected boolean engineVerify(byte[] sigBytes) {
            return false;
        }

        @Override
        @Deprecated
        protected void engineSetParameter(String param, Object value) {
            throw new UnsupportedOperationException();
        }

        @Override
        @Deprecated
        protected Object engineGetParameter(String param) {
            throw new UnsupportedOperationException();
        }
    }
}
