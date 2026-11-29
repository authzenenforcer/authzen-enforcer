package io.github.authzenenforcer.core.auth;

import java.util.Objects;

/**
 * A credential the PEP presents to the PDP.
 *
 * <p>Credentials are obtained from a {@link CredentialProvider} before every request. Their
 * {@code toString()} never reveals the secret.
 *
 * <p>A {@link Bearer} token is presented as it is. A {@link Dpop} token is bound to a key (RFC
 * 9449), and every request carries a new proof that the PEP holds that key, so a stolen token
 * alone is useless. More kinds of credentials may be added; code that handles every kind, for
 * example a {@code switch} over the permitted subclasses, should not rely on these being the only
 * ones.
 */
public sealed interface AccessCredential permits AccessCredential.Bearer, AccessCredential.Dpop {

    /**
     * Creates a bearer credential, sent as {@code Authorization: Bearer <token>}.
     *
     * @param token the access token
     * @return the credential
     * @throws IllegalArgumentException if the token is not a valid RFC 6750 {@code b64token}
     */
    static Bearer bearer(String token) {
        return new Bearer(token);
    }

    /**
     * Creates a DPoP-bound credential, sent as {@code Authorization: DPoP <token>} with a new
     * {@code DPoP} proof from {@code proofs} for every request.
     *
     * <p>The token must be bound to the key the proofs are signed with. The application obtains
     * both together and supplies them together, so that a new token never meets an old key.
     *
     * @param token  the DPoP-bound access token
     * @param proofs creates the proofs
     * @return the credential
     * @throws IllegalArgumentException if the token is not a valid {@code token68} (RFC 9449
     *                                  section 7.1)
     */
    static Dpop dpop(String token, DpopProofProvider proofs) {
        return new Dpop(token, proofs);
    }

    /**
     * Creates a DPoP-bound credential whose proofs a {@link SignerDpopProofProvider} signs with
     * {@code signer}.
     *
     * <pre>{@code
     * DpopSigner signer = DpopSigner.of(keyPair);
     * // the application obtains a token bound to the key, for example with the client credentials grant
     * AccessCredential credential = AccessCredential.dpop(token, signer);
     * }</pre>
     *
     * <p>Create the credential once per token and reuse it: the provider reads the signer's
     * algorithm and key when it is created.
     *
     * @param token  the DPoP-bound access token
     * @param signer signs with the key the token is bound to
     * @return the credential
     * @throws IllegalArgumentException if the token is not a valid {@code token68}, or the signer
     *                                  is not suitable for {@link SignerDpopProofProvider}
     */
    static Dpop dpop(String token, DpopSigner signer) {
        Objects.requireNonNull(signer, "signer must not be null");
        return new Dpop(token, SignerDpopProofProvider.of(signer));
    }

    /**
     * An OAuth 2.0 bearer token (RFC 6750). Instances are immutable and thread-safe.
     */
    final class Bearer implements AccessCredential {

        private final String token;

        private Bearer(String token) {
            this.token = TokenSyntax.check(token, "Bearer token contains characters not allowed by RFC 6750");
        }

        /**
         * Returns the access token.
         *
         * @return the token
         */
        public String getToken() {
            return token;
        }

        /**
         * Returns a description without the token.
         */
        @Override
        public String toString() {
            return "Bearer{token=***}";
        }
    }

    /**
     * A DPoP-bound access token (RFC 9449) and the provider of its proofs. Instances are immutable
     * and thread-safe.
     */
    final class Dpop implements AccessCredential {

        private final String token;
        private final DpopProofProvider proofs;

        private Dpop(String token, DpopProofProvider proofs) {
            this.token = TokenSyntax.check(token, "DPoP token contains characters not allowed by RFC 9449");
            this.proofs = Objects.requireNonNull(proofs, "proofs must not be null");
        }

        /**
         * Returns the access token.
         *
         * @return the token
         */
        public String getToken() {
            return token;
        }

        /**
         * Returns the provider of the proofs.
         *
         * @return the provider
         */
        public DpopProofProvider getProofProvider() {
            return proofs;
        }

        /**
         * Returns a description without the token.
         */
        @Override
        public String toString() {
            return "Dpop{token=***}";
        }
    }
}
