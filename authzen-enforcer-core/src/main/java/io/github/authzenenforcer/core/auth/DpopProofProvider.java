package io.github.authzenenforcer.core.auth;

import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;

/**
 * Creates DPoP proofs (RFC 9449) for requests to the PDP.
 *
 * <p>The client asks for a new proof for every HTTP exchange, including a repeated one, and
 * decides which values it is made for. {@link SignerDpopProofProvider} creates proofs from a
 * {@link DpopSigner}; implement this interface to create them with a DPoP library of your own.
 *
 * <p>Every proof must be new: a fresh {@code jti}, the current {@code iat}, and exactly the
 * {@code htm}, {@code htu}, {@code ath} and {@code nonce} of the parameters. It must be signed with
 * the key the access token is bound to.
 *
 * <p>Implementations must be thread-safe.
 */
@FunctionalInterface
public interface DpopProofProvider {

    /**
     * Creates a proof.
     *
     * <p>The default {@link #proofAsync(DpopProofParameters)} calls this on the thread that starts
     * or repeats the request, which may be a thread of the HTTP client, so it should not block.
     * Override {@link #proofAsync(DpopProofParameters)} if signing needs a remote service.
     *
     * @param parameters the values the proof is made for
     * @return the proof, a compact JWS
     * @throws RuntimeException if no proof can be created; the request is then not sent
     */
    String proof(DpopProofParameters parameters);

    /**
     * Creates a proof asynchronously. The default returns the result of
     * {@link #proof(DpopProofParameters)} as a completed stage.
     *
     * @param parameters the values the proof is made for
     * @return a stage completed with the proof, a compact JWS
     * @throws RuntimeException if no proof can be created; the request is then not sent
     */
    default CompletionStage<String> proofAsync(DpopProofParameters parameters) {
        return CompletableFuture.completedFuture(proof(parameters));
    }
}
