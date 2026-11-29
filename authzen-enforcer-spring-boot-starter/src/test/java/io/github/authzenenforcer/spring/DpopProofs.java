package io.github.authzenenforcer.spring;

import tools.jackson.databind.json.JsonMapper;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;
import java.util.Map;

/** Reads and verifies the DPoP proofs (RFC 9449) that the tests receive. */
public final class DpopProofs {

    private static final JsonMapper JSON = JsonMapper.builder().build();

    private DpopProofs() {
    }

    /**
     * Creates an EC key pair on P-256, which signs with ES256.
     *
     * @return the key pair
     */
    public static KeyPair newKeyPair() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
            generator.initialize(new ECGenParameterSpec("secp256r1"));
            return generator.generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * Returns the JOSE header of a proof.
     *
     * @param proof the proof
     * @return the header
     */
    public static Map<String, Object> header(String proof) {
        return part(proof, 0);
    }

    /**
     * Returns the claims of a proof.
     *
     * @param proof the proof
     * @return the claims
     */
    public static Map<String, Object> claims(String proof) {
        return part(proof, 1);
    }

    /**
     * Tells whether an ES256 proof is signed with the private key of {@code key}.
     *
     * @param proof the proof
     * @param key   the public key
     * @return whether the signature verifies
     */
    public static boolean verifies(String proof, PublicKey key) {
        String[] parts = proof.split("\\.");
        try {
            // JWS carries the R || S form, which this algorithm of the JDK reads
            Signature signature = Signature.getInstance("SHA256withECDSAinP1363Format");
            signature.initVerify(key);
            signature.update((parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII));
            return signature.verify(Base64.getUrlDecoder().decode(parts[2]));
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> part(String proof, int index) {
        return JSON.readValue(Base64.getUrlDecoder().decode(proof.split("\\.")[index]), Map.class);
    }
}
