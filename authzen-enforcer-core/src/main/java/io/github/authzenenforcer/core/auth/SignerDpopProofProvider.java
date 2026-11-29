package io.github.authzenenforcer.core.auth;

import io.github.authzenenforcer.core.DpopException;
import io.github.authzenenforcer.core.internal.dpop.Jose;
import io.github.authzenenforcer.core.internal.json.JsonWriter;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Clock;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.CompletionStage;
import java.util.regex.Pattern;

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

    // RFC 7518 section 3.1 names, and names of the same shape; "none" and HMAC are excluded below
    private static final Pattern ALGORITHM = Pattern.compile("[A-Za-z0-9+._-]{1,32}");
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
     * @throws IllegalArgumentException if the algorithm is not an asymmetric JWS algorithm, or the
     *                                  JWK is empty, has no {@code kty} or contains private key
     *                                  members
     */
    public static SignerDpopProofProvider of(DpopSigner signer) {
        return new SignerDpopProofProvider(signer, Clock.systemUTC());
    }

    /**
     * Creates and signs a proof with {@link DpopSigner#sign(byte[])}.
     *
     * @param parameters the values the proof is made for
     * @return the proof, a compact JWS
     * @throws DpopException if the signer returns no signature
     */
    @Override
    public String proof(DpopProofParameters parameters) {
        String signingInput = signingInput(parameters);
        return complete(signingInput, signer.sign(ascii(signingInput)));
    }

    /**
     * Creates a proof and signs it with {@link DpopSigner#signAsync(byte[])}.
     *
     * @param parameters the values the proof is made for
     * @return a stage completed with the proof, or exceptionally with a {@link DpopException} if
     *         the signer returns no signature
     */
    @Override
    public CompletionStage<String> proofAsync(DpopProofParameters parameters) {
        String signingInput = signingInput(parameters);
        CompletionStage<byte[]> signature = signer.signAsync(ascii(signingInput));
        if (signature == null) {
            throw new DpopException("DPoP signer returned no signature");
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
        String upper = algorithm.toUpperCase(Locale.ROOT);
        if (!ALGORITHM.matcher(algorithm).matches() || upper.equals("NONE") || upper.startsWith("HS")) {
            throw new IllegalArgumentException("DPoP proofs need an asymmetric JWS algorithm");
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
