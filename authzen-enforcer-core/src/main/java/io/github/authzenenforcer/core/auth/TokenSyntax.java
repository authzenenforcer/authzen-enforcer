package io.github.authzenenforcer.core.auth;

import java.util.Objects;
import java.util.regex.Pattern;

/**
 * The syntax of access tokens in an {@code Authorization} header: RFC 6750 section 2.1
 * {@code b64token} for Bearer and RFC 9449 section 7.1 {@code token68} for DPoP, which are the
 * same.
 */
final class TokenSyntax {

    // 1*( ALPHA / DIGIT / "-" / "." / "_" / "~" / "+" / "/" ) *"="
    private static final Pattern TOKEN = Pattern.compile("[A-Za-z0-9\\-._~+/]+=*");

    private TokenSyntax() {
    }

    /**
     * Checks a token. This also stops header injection; the message must not contain the token.
     *
     * @param token   the token
     * @param message the message of the exception for an invalid token
     * @return the token
     * @throws IllegalArgumentException if the token does not follow the syntax
     */
    static String check(String token, String message) {
        Objects.requireNonNull(token, "token must not be null");
        if (!TOKEN.matcher(token).matches()) {
            throw new IllegalArgumentException(message);
        }
        return token;
    }
}
