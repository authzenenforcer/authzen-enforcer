package io.github.authzenenforcer.core.internal.enforce;

import io.github.authzenenforcer.core.enforce.InferenceException;
import io.github.authzenenforcer.core.internal.text.LogText;

import java.util.Map;

/**
 * The checks of the path variables that become part of an evaluation request.
 */
final class PathVariables {

    private PathVariables() {
    }

    /**
     * Returns the value of a path variable that the route must have.
     *
     * @param pattern   the route pattern
     * @param name      the name of the variable
     * @param variables the path variables of the request
     * @return the value
     * @throws InferenceException if there is none
     */
    static String required(String pattern, String name, Map<String, String> variables) {
        String value = variables.get(name);
        if (value == null) {
            throw new InferenceException("Route " + LogText.of(pattern) + " has no value for path variable " + name, true);
        }
        return value;
    }

    /**
     * Returns a value that the PDP can be asked about.
     *
     * @param pattern   the route pattern
     * @param name      the name of the variable
     * @param value     its value
     * @param maxLength the longest value accepted
     * @return the value
     * @throws InferenceException if it is empty, too long or has a control character
     */
    static String checked(String pattern, String name, String value, int maxLength) {
        if (value.isEmpty()) {
            throw invalid(pattern, name, "is empty");
        }
        if (value.length() > maxLength) {
            throw invalid(pattern, name, "is longer than " + maxLength + " characters");
        }
        if (value.codePoints().anyMatch(c -> Character.getType(c) == Character.CONTROL)) {
            throw invalid(pattern, name, "contains a control character");
        }
        return value;
    }

    // The value is left out of the message, since callers control it
    private static InferenceException invalid(String pattern, String name, String problem) {
        return new InferenceException("Path variable " + name + " of route " + LogText.of(pattern) + " " + problem, false);
    }
}
