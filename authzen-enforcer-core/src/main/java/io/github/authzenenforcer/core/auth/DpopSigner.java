package io.github.authzenenforcer.core.auth;

import io.github.authzenenforcer.core.internal.dpop.KeyPairDpopSigner;

import java.security.KeyPair;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;

/**
 * Signs DPoP proofs (RFC 9449) with the key that the PEP's access token is bound to.
 *
 * <p>{@link #of(KeyPair)} signs with a JDK key pair. Implement this interface to keep the private
 * key in an HSM or a key management service; {@link SignerDpopProofProvider} builds the proofs
 * around the signatures.
 *
 * <p>A signer always uses the same key: {@link #algorithm()} and {@link #publicJwk()} must not
 * change. To rotate the key, the application obtains a new token bound to the new key and
 * supplies both together, with a new signer.
 *
 * <p>Implementations must be thread-safe.
 */
public interface DpopSigner {

    /**
     * Returns the JWS algorithm of the signatures, such as {@code ES256}. It must be an asymmetric
     * algorithm (RFC 9449 section 4.2).
     *
     * @return the algorithm name
     */
    String algorithm();

    /**
     * Returns the public key as a JSON Web Key (RFC 7517), for example the members {@code kty},
     * {@code crv}, {@code x} and {@code y} of an EC key. It must not contain private key members.
     *
     * @return the public JWK
     */
    Map<String, String> publicJwk();

    /**
     * Signs the JWS signing input.
     *
     * <p>The result is the JWS signature itself, not an encoding of it: for ECDSA the
     * concatenation {@code R || S} (RFC 7518 section 3.4), not the DER form that the JDK's
     * {@code SHA256withECDSA} returns.
     *
     * @param signingInput the ASCII bytes of {@code BASE64URL(header) || '.' || BASE64URL(payload)}
     * @return the signature
     * @throws RuntimeException if signing fails; the request is then not sent
     */
    byte[] sign(byte[] signingInput);

    /**
     * Signs the JWS signing input asynchronously, for a key whose signatures come from a remote
     * service. The default returns the result of {@link #sign(byte[])} as a completed stage.
     *
     * @param signingInput the ASCII bytes of {@code BASE64URL(header) || '.' || BASE64URL(payload)}
     * @return a stage completed with the signature, as {@link #sign(byte[])} returns it
     * @throws RuntimeException if signing cannot start; the request is then not sent
     */
    default CompletionStage<byte[]> signAsync(byte[] signingInput) {
        return CompletableFuture.completedFuture(sign(signingInput));
    }

    /**
     * Returns a signer for a JDK key pair, with the default algorithm of the key: ES256 for an EC
     * key on P-256, ES384 for an EC key on P-384, RS256 for an RSA key of at least 2048 bits.
     *
     * <p>The private key may be one whose value cannot be read, such as a PKCS#11 key, as long as
     * a JDK provider can sign with it. The signer checks once that the keys belong together.
     *
     * @param keyPair the key pair
     * @return the signer
     * @throws IllegalArgumentException if the key is not supported or the keys do not belong
     *                                  together
     */
    static DpopSigner of(KeyPair keyPair) {
        return KeyPairDpopSigner.create(keyPair, null);
    }

    /**
     * Returns a signer for a JDK key pair with the given algorithm: {@code ES256} for an EC key on
     * P-256, {@code ES384} for an EC key on P-384, {@code RS256} or {@code PS256} for an RSA key
     * of at least 2048 bits.
     *
     * @param keyPair   the key pair
     * @param algorithm the JWS algorithm
     * @return the signer
     * @throws IllegalArgumentException if the key or the algorithm is not supported, the algorithm
     *                                  does not fit the key, or the keys do not belong together
     */
    static DpopSigner of(KeyPair keyPair, String algorithm) {
        if (algorithm == null) {
            throw new NullPointerException("algorithm must not be null");
        }
        return KeyPairDpopSigner.create(keyPair, algorithm);
    }
}
