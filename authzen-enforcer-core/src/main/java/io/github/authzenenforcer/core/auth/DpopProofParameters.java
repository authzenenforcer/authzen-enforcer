package io.github.authzenenforcer.core.auth;

import java.net.URI;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * The values a DPoP proof (RFC 9449 section 4.2) is made for: the HTTP method, the target URI,
 * the hash of the access token and the server's nonce. The proof provider adds {@code jti} and
 * {@code iat} itself.
 *
 * <p>Instances are immutable and thread-safe.
 */
public final class DpopProofParameters {

    // RFC 9110 section 5.6.2
    private static final Pattern TOKEN = Pattern.compile("[!#$%&'*+\\-.^_`|~0-9A-Za-z]+");
    // RFC 9449 section 8.1: nonce = 1*NQCHAR
    private static final Pattern NONCE_SYNTAX = Pattern.compile("[\\x21\\x23-\\x5B\\x5D-\\x7E]+");
    // base64url of a SHA-256 hash: 32 bytes, 43 characters without padding
    private static final Pattern SHA256_BASE64URL = Pattern.compile("[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]");

    private final String htm;
    private final URI htu;
    private final String ath;
    private final String nonce;

    private DpopProofParameters(Builder builder) {
        this.htm = Objects.requireNonNull(builder.htm, "htm must not be null");
        this.htu = Objects.requireNonNull(builder.htu, "htu must not be null");
        this.ath = builder.ath;
        this.nonce = builder.nonce;
    }

    /**
     * Returns a new builder.
     *
     * @return the builder
     */
    public static Builder builder() {
        return new Builder();
    }

    /**
     * Returns the HTTP method of the request, the {@code htm} claim.
     *
     * @return the method, such as {@code POST}
     */
    public String getHtm() {
        return htm;
    }

    /**
     * Returns the target URI of the request without query and fragment, the {@code htu} claim.
     *
     * @return the URI
     */
    public URI getHtu() {
        return htu;
    }

    /**
     * Returns the base64url-encoded SHA-256 hash of the access token, the {@code ath} claim. It is
     * present for requests to a resource server such as the PDP, and absent for token requests.
     *
     * @return the hash, if any
     */
    public Optional<String> getAth() {
        return Optional.ofNullable(ath);
    }

    /**
     * Returns the nonce the server supplied, the {@code nonce} claim.
     *
     * @return the nonce, if the server supplied one
     */
    public Optional<String> getNonce() {
        return Optional.ofNullable(nonce);
    }

    @Override
    public boolean equals(Object other) {
        if (this == other) {
            return true;
        }
        if (!(other instanceof DpopProofParameters that)) {
            return false;
        }
        return htm.equals(that.htm) && htu.equals(that.htu) && Objects.equals(ath, that.ath)
                && Objects.equals(nonce, that.nonce);
    }

    @Override
    public int hashCode() {
        return Objects.hash(htm, htu, ath, nonce);
    }

    /**
     * Returns a description that tells whether a token hash and a nonce are present, without
     * their values.
     */
    @Override
    public String toString() {
        return "DpopProofParameters{htm=" + htm + ", htu=" + htu + ", ath=" + (ath != null ? "***" : "none")
                + ", nonce=" + (nonce != null ? "***" : "none") + "}";
    }

    /**
     * Builds {@link DpopProofParameters}. {@code htm} and {@code htu} are required.
     */
    public static final class Builder {

        private String htm;
        private URI htu;
        private String ath;
        private String nonce;

        private Builder() {
        }

        /**
         * Sets the HTTP method.
         *
         * @param htm the method, such as {@code POST}
         * @return this builder
         * @throws IllegalArgumentException if the method is not an HTTP token
         */
        public Builder htm(String htm) {
            Objects.requireNonNull(htm, "htm must not be null");
            if (!TOKEN.matcher(htm).matches()) {
                throw new IllegalArgumentException("htm must be an HTTP method");
            }
            this.htm = htm;
            return this;
        }

        /**
         * Sets the target URI. Its query and fragment are removed (RFC 9449 section 4.2), and
         * non-ASCII characters are percent-encoded as in the request line. Scheme, host and port
         * are kept as given; the PDP normalizes them before comparing (RFC 9449 section 4.3), so
         * pass the URI the request is sent to.
         *
         * @param htu an absolute {@code https} or {@code http} URI without user info
         * @return this builder
         * @throws IllegalArgumentException if the URI is not such a URI
         */
        public Builder htu(URI htu) {
            Objects.requireNonNull(htu, "htu must not be null");
            String scheme = htu.getScheme() == null ? null : htu.getScheme().toLowerCase(Locale.ROOT);
            if (!htu.isAbsolute() || htu.isOpaque() || htu.getHost() == null
                    || !("https".equals(scheme) || "http".equals(scheme))) {
                throw new IllegalArgumentException("htu must be an absolute https or http URI");
            }
            if (htu.getRawUserInfo() != null) {
                throw new IllegalArgumentException("htu must not contain user info");
            }
            // The ASCII form, as the request line carries it; non-ASCII characters are percent-encoded
            String text = htu.toASCIIString();
            int end = text.length();
            int query = text.indexOf('?');
            int fragment = text.indexOf('#');
            if (query >= 0) {
                end = query;
            }
            if (fragment >= 0 && fragment < end) {
                end = fragment;
            }
            this.htu = URI.create(text.substring(0, end));
            return this;
        }

        /**
         * Sets the hash of the access token.
         *
         * @param ath the base64url-encoded SHA-256 hash of the ASCII access token, or {@code null}
         *            for none
         * @return this builder
         * @throws IllegalArgumentException if the value is not the unpadded base64url encoding of
         *                                  a SHA-256 hash, 43 characters
         */
        public Builder ath(String ath) {
            if (ath != null && !SHA256_BASE64URL.matcher(ath).matches()) {
                throw new IllegalArgumentException("ath must be the unpadded base64url SHA-256 hash of the access token");
            }
            this.ath = ath;
            return this;
        }

        /**
         * Sets the nonce the server supplied.
         *
         * @param nonce the nonce, or {@code null} for none
         * @return this builder
         * @throws IllegalArgumentException if the value is not a valid nonce (RFC 9449 section 8.1)
         */
        public Builder nonce(String nonce) {
            if (nonce != null && !NONCE_SYNTAX.matcher(nonce).matches()) {
                throw new IllegalArgumentException("nonce contains characters not allowed by RFC 9449");
            }
            this.nonce = nonce;
            return this;
        }

        /**
         * Builds the parameters.
         *
         * @return the parameters
         * @throws NullPointerException if {@code htm} or {@code htu} is missing
         */
        public DpopProofParameters build() {
            return new DpopProofParameters(this);
        }
    }
}
