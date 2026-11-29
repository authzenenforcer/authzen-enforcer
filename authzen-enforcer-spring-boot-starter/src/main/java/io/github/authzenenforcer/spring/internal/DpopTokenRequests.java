package io.github.authzenenforcer.spring.internal;

import io.github.authzenenforcer.core.DpopException;
import io.github.authzenenforcer.core.auth.DpopProofParameters;
import io.github.authzenenforcer.core.auth.DpopProofProvider;
import io.github.authzenenforcer.core.spi.JsonCodec;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.atomic.AtomicReference;
import java.util.regex.Pattern;

/**
 * The DPoP proofs of the PEP's token requests to the authorization server (RFC 9449 sections 5 and
 * 8), shared by the servlet and the reactive token clients.
 *
 * <p>Every token request gets a new proof without {@code ath}, so that the server binds the token to
 * the key of the proofs. The last nonce the server sent in a {@code DPoP-Nonce} header goes into the
 * proof of the next token request. A {@code 400} response with {@code error="use_dpop_nonce"} is
 * repeated once, and only if it carries a nonce other than the one the request sent.
 *
 * <p>Instances are thread-safe. Neither the proofs nor the nonces are logged.
 */
public final class DpopTokenRequests {

    /** The request and response header of the proof and of the nonce. */
    static final String DPOP = "DPoP";
    static final String DPOP_NONCE = "DPoP-Nonce";

    /** The longest error response body that is read to find {@code use_dpop_nonce}. */
    static final int MAX_ERROR_BODY = 16 * 1024;

    // As the core client: the server's nonce goes into every later proof
    private static final int MAX_NONCE_LENGTH = 1024;

    // A compact JWS of three base64url parts; it also stops header injection
    private static final Pattern COMPACT_JWS = Pattern.compile("[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+");

    private final DpopProofProvider proofs;
    private final AtomicReference<String> nonce = new AtomicReference<>();

    /**
     * Creates the proofs of the token requests.
     *
     * @param proofs creates the proofs, with the key the tokens are bound to
     */
    public DpopTokenRequests(DpopProofProvider proofs) {
        this.proofs = Objects.requireNonNull(proofs, "proofs must not be null");
    }

    /**
     * Returns the provider that creates the proofs.
     *
     * @return the provider
     */
    public DpopProofProvider proofs() {
        return proofs;
    }

    /** The nonce for the next token request, or {@code null} if the server sent none. */
    String nonce() {
        return nonce.get();
    }

    /**
     * Creates the proof of one token request.
     *
     * @param method the HTTP method of the request
     * @param uri    the URI of the request
     * @param sent   the nonce to put into the proof, or {@code null}
     * @return the proof
     * @throws DpopException if the proof cannot be created or is not a compact JWS
     */
    String proof(String method, URI uri, String sent) {
        String proof;
        try {
            proof = proofs.proof(parameters(method, uri, sent));
        } catch (DpopException e) {
            throw e;
        } catch (RuntimeException e) {
            throw failed(e);
        }
        return checked(proof);
    }

    /**
     * Creates the proof of one token request without blocking the calling thread, for a signer in a
     * remote service.
     *
     * @param method the HTTP method of the request
     * @param uri    the URI of the request
     * @param sent   the nonce to put into the proof, or {@code null}
     * @return a stage completed with the proof, or with a {@link DpopException} if the proof cannot be
     *         created or is not a compact JWS
     */
    CompletableFuture<String> proofAsync(String method, URI uri, String sent) {
        CompletionStage<String> stage;
        try {
            stage = proofs.proofAsync(parameters(method, uri, sent));
            if (stage == null) {
                throw new DpopException("The DPoP proof provider of the PEP's token request returned no proof");
            }
        } catch (RuntimeException e) {
            return CompletableFuture.failedFuture(e instanceof DpopException ? e : failed(e));
        }
        return stage.toCompletableFuture().handle((proof, failure) -> {
            if (failure == null) {
                return checked(proof);
            }
            Throwable cause = failure instanceof CompletionException && failure.getCause() != null
                    ? failure.getCause()
                    : failure;
            throw cause instanceof DpopException dpop ? dpop : failed(cause);
        });
    }

    private static DpopProofParameters parameters(String method, URI uri, String sent) {
        try {
            return DpopProofParameters.builder().htm(method).htu(uri).nonce(sent).build();
        } catch (IllegalArgumentException e) {
            throw new DpopException("The token request of the PEP cannot carry a DPoP proof", e);
        }
    }

    private static DpopException failed(Throwable cause) {
        return new DpopException("Creating the DPoP proof of the PEP's token request failed", cause);
    }

    private static String checked(String proof) {
        if (proof == null || !COMPACT_JWS.matcher(proof).matches()) {
            throw new DpopException("The DPoP proof of the PEP's token request is not a compact JWS");
        }
        return proof;
    }

    /**
     * Takes the nonce of a response for the next token request.
     *
     * @param header the {@code DPoP-Nonce} header, or {@code null}
     * @return the nonce, or {@code null} if the response carries no valid one
     */
    String accept(String header) {
        String valid = valid(header);
        if (valid != null) {
            nonce.set(valid);
        }
        return valid;
    }

    /**
     * Tells whether a response asks for the request again with a new nonce.
     *
     * @param status   the status of the response
     * @param received the valid nonce of the response, or {@code null}
     * @param sent     the nonce the request sent, or {@code null}
     * @param body     the start of the response body
     * @return whether the request is to be repeated with {@code received}
     */
    static boolean asksForNonce(int status, String received, String sent, byte[] body) {
        // A nonce the request already sent would only be refused again
        return status == 400 && received != null && !received.equals(sent) && "use_dpop_nonce".equals(error(body));
    }

    private static String valid(String header) {
        if (header == null || header.isEmpty() || header.length() > MAX_NONCE_LENGTH) {
            return null;
        }
        try {
            DpopProofParameters.builder().nonce(header);
            return header;
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    // The error member of an OAuth 2.0 error response (RFC 6749 section 5.2)
    private static String error(byte[] body) {
        try {
            Object parsed = JsonCodec.defaultCodec().read(new String(body, StandardCharsets.UTF_8));
            return parsed instanceof Map<?, ?> map && map.get("error") instanceof String error ? error : null;
        } catch (RuntimeException e) {
            return null;
        }
    }
}
