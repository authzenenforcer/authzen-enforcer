package io.github.authzenenforcer.core.internal.http;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Parses {@code WWW-Authenticate} header values into challenges (RFC 9110 section 11.6.1).
 *
 * <p>A value may hold several challenges, and a challenge either a {@code token68} or
 * comma-separated parameters whose values are tokens or quoted strings. Parameter names are
 * compared case-insensitively and stored in lower case. A value that does not follow the grammar
 * yields the challenges parsed before the error, so a malformed header never names a challenge it
 * does not contain.
 */
final class Challenges {

    /** One challenge: its scheme and parameters. */
    record Challenge(String scheme, Map<String, String> parameters) {
    }

    private static final int MAX_LENGTH = 8 * 1024;

    private final String text;
    private int position;

    private Challenges(String text) {
        this.text = text;
    }

    /**
     * Returns whether one of the values holds a challenge of {@code scheme} with the parameter
     * {@code error} set to {@code error}.
     *
     * @param values the header values
     * @param scheme the authentication scheme, compared case-insensitively
     * @param error  the error code, compared exactly
     * @return whether such a challenge is present
     */
    static boolean hasError(List<String> values, String scheme, String error) {
        for (String value : values) {
            for (Challenge challenge : parse(value)) {
                if (challenge.scheme().equalsIgnoreCase(scheme) && error.equals(challenge.parameters().get("error"))) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * Parses one header value.
     *
     * @param value the value
     * @return the challenges, possibly empty
     */
    static List<Challenge> parse(String value) {
        List<Challenge> challenges = new ArrayList<>();
        if (value == null || value.length() > MAX_LENGTH) {
            return challenges;
        }
        Challenges parser = new Challenges(value);
        try {
            parser.challenges(challenges);
        } catch (IllegalArgumentException e) {
            // Keeps what parsed before the malformed part
        }
        return challenges;
    }

    private void challenges(List<Challenge> challenges) {
        skipListSeparators();
        while (position < text.length()) {
            String scheme = token();
            Map<String, String> parameters = new LinkedHashMap<>();
            if (skipSpaces() && position < text.length() && text.charAt(position) != ',') {
                if (!parameters(parameters)) {
                    token68();
                }
            }
            challenges.add(new Challenge(scheme, Collections.unmodifiableMap(parameters)));
            skipListSeparators();
        }
    }

    // Reads auth-params up to the next challenge; false if the challenge has a token68 instead
    private boolean parameters(Map<String, String> parameters) {
        int start = position;
        if (!isParameterAhead()) {
            position = start;
            return false;
        }
        while (position < text.length()) {
            int before = position;
            if (!isParameterAhead()) {
                // The next challenge starts here
                position = before;
                return true;
            }
            position = before;
            String name = token().toLowerCase(Locale.ROOT);
            skipSpaces();
            expect('=');
            skipSpaces();
            String value = position < text.length() && text.charAt(position) == '"' ? quoted() : token();
            parameters.putIfAbsent(name, value);
            skipSpaces();
            if (position < text.length()) {
                expect(',');
                skipListSeparators();
            }
        }
        return true;
    }

    // token BWS "=" BWS (token / quoted-string), without consuming input. A token68 such as
    // "abc==" also starts with a token and "=", but no value follows its padding
    private boolean isParameterAhead() {
        int start = position;
        try {
            token();
            skipSpaces();
            if (position >= text.length() || text.charAt(position) != '=') {
                return false;
            }
            position++;
            skipSpaces();
            return position < text.length() && (text.charAt(position) == '"' || isTokenChar(text.charAt(position)));
        } catch (IllegalArgumentException e) {
            return false;
        } finally {
            position = start;
        }
    }

    private void token68() {
        int start = position;
        while (position < text.length() && isToken68Char(text.charAt(position))) {
            position++;
        }
        while (position < text.length() && text.charAt(position) == '=') {
            position++;
        }
        if (position == start) {
            throw new IllegalArgumentException("token68 expected");
        }
        skipSpaces();
    }

    private String token() {
        int start = position;
        while (position < text.length() && isTokenChar(text.charAt(position))) {
            position++;
        }
        if (position == start) {
            throw new IllegalArgumentException("token expected");
        }
        return text.substring(start, position);
    }

    private String quoted() {
        expect('"');
        StringBuilder value = new StringBuilder();
        while (position < text.length()) {
            char c = text.charAt(position++);
            if (c == '"') {
                return value.toString();
            }
            if (c == '\\') {
                if (position >= text.length()) {
                    break;
                }
                c = text.charAt(position++);
            }
            if (c < 0x20 && c != '\t' || c == 0x7F) {
                throw new IllegalArgumentException("control character in quoted string");
            }
            value.append(c);
        }
        throw new IllegalArgumentException("unterminated quoted string");
    }

    private void expect(char c) {
        if (position >= text.length() || text.charAt(position) != c) {
            throw new IllegalArgumentException("'" + c + "' expected");
        }
        position++;
    }

    // Returns true if anything follows
    private boolean skipSpaces() {
        while (position < text.length() && (text.charAt(position) == ' ' || text.charAt(position) == '\t')) {
            position++;
        }
        return position < text.length();
    }

    private void skipListSeparators() {
        while (position < text.length()
                && (text.charAt(position) == ',' || text.charAt(position) == ' ' || text.charAt(position) == '\t')) {
            position++;
        }
    }

    private static boolean isTokenChar(char c) {
        return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
                || "!#$%&'*+-.^_`|~".indexOf(c) >= 0;
    }

    private static boolean isToken68Char(char c) {
        return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || "-._~+/".indexOf(c) >= 0;
    }
}
