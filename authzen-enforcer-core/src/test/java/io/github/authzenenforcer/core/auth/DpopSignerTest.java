package io.github.authzenenforcer.core.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.authzenenforcer.core.DpopException;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.AlgorithmParameters;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.security.spec.RSAPublicKeySpec;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class DpopSignerTest {

    static KeyPair ecKeyPair(String curve) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec(curve));
        return generator.generateKeyPair();
    }

    static KeyPair rsaKeyPair(int bits) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(bits);
        return generator.generateKeyPair();
    }

    /** Rebuilds the public key from the JWK, so that the JWK itself is checked. */
    static PublicKey publicKey(Map<String, ?> jwk) throws Exception {
        Base64.Decoder decoder = Base64.getUrlDecoder();
        if ("EC".equals(jwk.get("kty"))) {
            String curve = "P-256".equals(jwk.get("crv")) ? "secp256r1" : "secp384r1";
            AlgorithmParameters parameters = AlgorithmParameters.getInstance("EC");
            parameters.init(new ECGenParameterSpec(curve));
            ECPoint point = new ECPoint(new BigInteger(1, decoder.decode((String) jwk.get("x"))),
                    new BigInteger(1, decoder.decode((String) jwk.get("y"))));
            return KeyFactory.getInstance("EC").generatePublic(
                    new ECPublicKeySpec(point, parameters.getParameterSpec(ECParameterSpec.class)));
        }
        return KeyFactory.getInstance("RSA").generatePublic(new RSAPublicKeySpec(
                new BigInteger(1, decoder.decode((String) jwk.get("n"))),
                new BigInteger(1, decoder.decode((String) jwk.get("e")))));
    }

    /** Verifies a JWS signature with the JDK, independently of the code under test. */
    static boolean verify(String algorithm, PublicKey key, byte[] input, byte[] signature) throws Exception {
        Signature verifier = switch (algorithm) {
            case "ES256" -> Signature.getInstance("SHA256withECDSAinP1363Format");
            case "ES384" -> Signature.getInstance("SHA384withECDSAinP1363Format");
            case "RS256" -> Signature.getInstance("SHA256withRSA");
            case "PS256" -> {
                Signature pss = Signature.getInstance("RSASSA-PSS");
                pss.setParameter(new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1));
                yield pss;
            }
            default -> throw new IllegalArgumentException(algorithm);
        };
        verifier.initVerify(key);
        verifier.update(input);
        return verifier.verify(signature);
    }

    @ParameterizedTest
    @CsvSource({"secp256r1, ES256, P-256, 64", "secp384r1, ES384, P-384, 96"})
    void signsWithEcKeys(String curve, String algorithm, String crv, int signatureLength) throws Exception {
        KeyPair keyPair = ecKeyPair(curve);
        DpopSigner signer = DpopSigner.of(keyPair);
        byte[] input = "header.payload".getBytes(StandardCharsets.US_ASCII);

        byte[] signature = signer.sign(input);

        assertEquals(algorithm, signer.algorithm());
        assertEquals(List.of("kty", "crv", "x", "y"), List.copyOf(signer.publicJwk().keySet()));
        assertEquals("EC", signer.publicJwk().get("kty"));
        assertEquals(crv, signer.publicJwk().get("crv"));
        assertEquals(signatureLength, signature.length);
        assertEquals(keyPair.getPublic(), publicKey(signer.publicJwk()));
        assertTrue(verify(algorithm, keyPair.getPublic(), input, signature));
        assertEquals(algorithm, DpopSigner.of(keyPair, algorithm).algorithm());
    }

    @ParameterizedTest
    @CsvSource({"RS256", "PS256"})
    void signsWithRsaKeys(String algorithm) throws Exception {
        KeyPair keyPair = rsaKeyPair(2048);
        DpopSigner signer = DpopSigner.of(keyPair, algorithm);
        byte[] input = "header.payload".getBytes(StandardCharsets.US_ASCII);

        byte[] signature = signer.sign(input);

        assertEquals(algorithm, signer.algorithm());
        assertEquals(List.of("kty", "n", "e"), List.copyOf(signer.publicJwk().keySet()));
        assertEquals("AQAB", signer.publicJwk().get("e"));
        assertEquals(keyPair.getPublic(), publicKey(signer.publicJwk()));
        assertTrue(verify(algorithm, keyPair.getPublic(), input, signature));
    }

    @Test
    void defaultsToRs256ForRsaKeys() throws Exception {
        assertEquals("RS256", DpopSigner.of(rsaKeyPair(2048)).algorithm());
    }

    @Test
    void signatureCompletesAsynchronouslyByDefault() throws Exception {
        DpopSigner signer = DpopSigner.of(ecKeyPair("secp256r1"));

        byte[] signature = signer.signAsync(new byte[] {1}).toCompletableFuture().join();

        assertEquals(64, signature.length);
    }

    @Test
    void rejectsUnsupportedCurves() throws Exception {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> DpopSigner.of(ecKeyPair("secp521r1")));
        assertEquals("Unsupported EC curve; use P-256 or P-384", e.getMessage());
    }

    @Test
    void rejectsShortRsaKeys() throws Exception {
        KeyPair keyPair = rsaKeyPair(1024);
        assertThrows(IllegalArgumentException.class, () -> DpopSigner.of(keyPair));
    }

    @Test
    void rejectsOtherKeyTypes() throws Exception {
        KeyPair keyPair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        assertThrows(IllegalArgumentException.class, () -> DpopSigner.of(keyPair));
    }

    @Test
    void rejectsAlgorithmsThatDoNotFitTheKey() throws Exception {
        KeyPair p256 = ecKeyPair("secp256r1");
        KeyPair rsa = rsaKeyPair(2048);

        assertThrows(IllegalArgumentException.class, () -> DpopSigner.of(p256, "ES384"));
        assertThrows(IllegalArgumentException.class, () -> DpopSigner.of(p256, "RS256"));
        assertThrows(IllegalArgumentException.class, () -> DpopSigner.of(rsa, "ES256"));
        assertThrows(IllegalArgumentException.class, () -> DpopSigner.of(rsa, "HS256"));
        assertThrows(IllegalArgumentException.class, () -> DpopSigner.of(rsa, "none"));
        assertThrows(IllegalArgumentException.class, () -> DpopSigner.of(rsa, "rs256"));
        assertThrows(NullPointerException.class, () -> DpopSigner.of(rsa, null));
    }

    @Test
    void rejectsKeysThatDoNotBelongTogether() throws Exception {
        KeyPair mixed = new KeyPair(ecKeyPair("secp256r1").getPublic(), ecKeyPair("secp256r1").getPrivate());

        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> DpopSigner.of(mixed));
        assertEquals("The private key does not belong to the public key", e.getMessage());
    }

    @Test
    void rejectsAPrivateKeyOfAnotherType() throws Exception {
        KeyPair mixed = new KeyPair(ecKeyPair("secp256r1").getPublic(), rsaKeyPair(2048).getPrivate());

        assertThrows(IllegalArgumentException.class, () -> DpopSigner.of(mixed));
    }

    @Test
    void rejectsMissingKeys() throws Exception {
        PublicKey publicKey = ecKeyPair("secp256r1").getPublic();
        PrivateKey privateKey = ecKeyPair("secp256r1").getPrivate();

        assertThrows(NullPointerException.class, () -> DpopSigner.of(null));
        assertThrows(NullPointerException.class, () -> DpopSigner.of(new KeyPair(publicKey, null)));
        assertThrows(NullPointerException.class, () -> DpopSigner.of(new KeyPair(null, privateKey)));
    }

    @Test
    void doesNotRevealKeyMaterial() throws Exception {
        DpopSigner signer = DpopSigner.of(ecKeyPair("secp256r1"));

        assertEquals("KeyPairDpopSigner{alg=ES256, kty=EC}", signer.toString());
        assertFalse(signer.publicJwk().containsKey("d"));
        assertThrows(UnsupportedOperationException.class, () -> signer.publicJwk().put("d", "x"));
    }

    @Test
    void rejectsNullSigningInput() throws Exception {
        DpopSigner signer = DpopSigner.of(ecKeyPair("secp256r1"));

        assertThrows(NullPointerException.class, () -> signer.sign(null));
    }

    @Test
    void dpopExceptionIsAnAuthZenException() {
        assertTrue(io.github.authzenenforcer.core.AuthZenException.class.isAssignableFrom(DpopException.class));
    }
}
