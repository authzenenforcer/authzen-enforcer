package io.github.authzenenforcer.spring.internal;

/**
 * The checks that the core does on path variables, for ids that reach it as explicit values.
 */
final class ResourceIds {

    private ResourceIds() {
    }

    /**
     * Returns what is wrong with an id that comes from a request.
     *
     * @param id        the id
     * @param maxLength the longest id accepted
     * @return the problem, which does not quote the id, or {@code null} if there is none
     */
    static String problem(String id, int maxLength) {
        if (id.isEmpty()) {
            return "empty";
        }
        if (id.length() > maxLength) {
            return "longer than " + maxLength + " characters";
        }
        return id.codePoints().anyMatch(c -> Character.getType(c) == Character.CONTROL)
                ? "invalid: it contains a control character"
                : null;
    }
}
