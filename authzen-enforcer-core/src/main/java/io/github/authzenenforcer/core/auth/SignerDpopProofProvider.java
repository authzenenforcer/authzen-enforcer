package io.github.authzenenforcer.core.auth;

import io.github.authzenenforcer.core.DpopException;
import io.github.authzenenforcer.core.internal.dpop.Jose;
import io.github.authzenenforcer.core.internal.json.JsonWriter;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Clock;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;

/**
 * Creates DPoP proofs (RFC 9449 section 4.2) with a {@link DpopSigner}.
 *
 * <p>Every proof has the header {@code typ=dpop+jwt}, the signer's {@code alg} and public
 * {@code jwk}, and the claims {@code jti} (128 random bits), {@code htm}, {@code htu}, {@code iat}
 * and, when the parameters contain them, {@code ath} and {@code nonce}.
 *
 * <p>The provider also creates proofs without {@code ath}, so an application can use the same
 * signer for the token request that binds its access token to the key.
 *
 * <p>Instances are immutable and thread-safe.
 */
public final class SignerDpopProofProvider implements DpopProofProvider {

    // The asymmetric JWS algorithms of the IANA registry: RFC 7518 section 3.1, RFC 8037, RFC 8812
    // and the fully specified ones of RFC 9864; "none", HMAC and JWE names are not among them
    private static final Set<String> ASYMMETRIC_ALGORITHMS = Set.of(
            "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "ES256K",
            "EdDSA", "Ed25519", "Ed448");
    // RFC 7518 section 6 and RFC 8037: members that would reveal a private or symmetric key
    private static final Set<String> PRIVATE_MEMBERS = Set.of("d", "p", "q", "dp", "dq", "qi", "oth", "k");
    private static final int JTI_BYTES = 16;

    private static final JsonWriter JSON = new JsonWriter();
    private static final SecureRandom RANDOM = new SecureRandom();

    private final DpopSigner signer;
    private final String encodedHeader;
    private final Clock clock;

    SignerDpopProofProvider(DpopSigner signer, Clock clock) {
        this.signer = Objects.requireNonNull(signer, "signer must not be null");
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
        Map<String, Object> header = new LinkedHashMap<>();
        header.put("typ", "dpop+jwt");
        header.put("alg", checkAlgorithm(signer.algorithm()));
        header.put("jwk", checkJwk(signer.publicJwk()));
        this.encodedHeader = encode(header);
    }

    /**
     * Returns a provider that signs proofs with the given signer.
     *
     * <p>The signer's algorithm and public key are read once, here.
     *
     * @param signer the signer
     * @return the provider
     * @throws IllegalArgumentException if the algorithm is not one of the asymmetric JWS
     *                                  algorithms {@code RS256}, {@code RS384}, {@code RS512},
     *                                  {@code PS256}, {@code PS384}, {@code PS512}, {@code ES256},
     *                                  {@code ES384}, {@code ES512}, {@code ES256K}, {@code EdDSA},
     *                                  {@code Ed25519} or {@code Ed448}, or the JWK has no
     *                                  {@code kty} or contains private key members
     */
    public static SignerDpopProofProvider of(DpopSigner signer) {
        return new SignerDpopProofProvider(signer, Clock.systemUTC());
    }

    /**
     * Creates and signs a proof with {@link DpopSigner#sign(byte[])}.
     *
     * @param parameters the values the proof is made for
     * @return the proof, a compact JWS
     * @throws DpopException        if the signer returns no signature
     * @throws NullPointerException if {@code parameters} is {@code null}
     */
    @Override
    public String proof(DpopProofParameters parameters) {
        String signingInput = signingInput(parameters);
        return complete(signingInput, signer.sign(ascii(signingInput)));
    }

    /**
     * Creates a proof and signs it with {@link DpopSigner#signAsync(byte[])}.
     *
     * <p>Every failure of the signer completes the stage exceptionally, also one that
     * {@code signAsync} throws, so callers handle a single shape.
     *
     * @param parameters the values the proof is made for
     * @return a stage completed with the proof, or exceptionally with the signer's failure or with
     *         a {@link DpopException} if the signer returns no signature
     * @throws NullPointerException if {@code parameters} is {@code null}
     */
    @Override
    public CompletionStage<String> proofAsync(DpopProofParameters parameters) {
        String signingInput = signingInput(parameters);
        CompletionStage<byte[]> signature;
        try {
            signature = signer.signAsync(ascii(signingInput));
        } catch (RuntimeException e) {
            return CompletableFuture.failedFuture(e);
        }
        if (signature == null) {
            return CompletableFuture.failedFuture(new DpopException("DPoP signer returned no signature"));
        }
        return signature.thenApply(bytes -> complete(signingInput, bytes));
    }

    /**
     * Returns a description without key material.
     */
    @Override
    public String toString() {
        return "SignerDpopProofProvider{signer=" + signer + "}";
    }

    private String signingInput(DpopProofParameters parameters) {
        Objects.requireNonNull(parameters, "parameters must not be null");
        byte[] jti = new byte[JTI_BYTES];
        RANDOM.nextBytes(jti);
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("jti", Jose.base64url(jti));
        claims.put("htm", parameters.getHtm());
        claims.put("htu", parameters.getHtu().toString());
        claims.put("iat", clock.instant().getEpochSecond());
        parameters.getAth().ifPresent(ath -> claims.put("ath", ath));
        parameters.getNonce().ifPresent(nonce -> claims.put("nonce", nonce));
        return encodedHeader + "." + encode(claims);
    }

    private static String complete(String signingInput, byte[] signature) {
        if (signature == null || signature.length == 0) {
            throw new DpopException("DPoP signer returned no signature");
        }
        return signingInput + "." + Jose.base64url(signature);
    }

    private static String checkAlgorithm(String algorithm) {
        Objects.requireNonNull(algorithm, "signer algorithm must not be null");
        if (!ASYMMETRIC_ALGORITHMS.contains(algorithm)) {
            throw new IllegalArgumentException("DPoP proofs need an asymmetric JWS algorithm, one of "
                    + new TreeSet<>(ASYMMETRIC_ALGORITHMS));
        }
        return algorithm;
    }

    private static Map<String, String> checkJwk(Map<String, String> jwk) {
        Objects.requireNonNull(jwk, "signer publicJwk must not be null");
        Map<String, String> copy = new LinkedHashMap<>();
        jwk.forEach((name, value) -> {
            Objects.requireNonNull(name, "JWK member names must not be null");
            Objects.requireNonNull(value, "JWK member values must not be null");
            if (PRIVATE_MEMBERS.contains(name)) {
                throw new IllegalArgumentException("The DPoP JWK must not contain the private key member " + name);
            }
            copy.put(name, value);
        });
        if (!copy.containsKey("kty")) {
            throw new IllegalArgumentException("The DPoP JWK must contain kty");
        }
        return Collections.unmodifiableMap(copy);
    }

    private static String encode(Map<String, Object> object) {
        return Jose.base64url(JSON.write(object).getBytes(StandardCharsets.UTF_8));
    }

    private static byte[] ascii(String text) {
        return text.getBytes(StandardCharsets.US_ASCII);
    }
}
