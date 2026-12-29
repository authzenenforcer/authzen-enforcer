package io.github.authzenenforcer.core.internal.enforce;

import io.github.authzenenforcer.core.enforce.InferenceException;
import io.github.authzenenforcer.core.enforce.PermissionSpec;
import io.github.authzenenforcer.core.enforce.RequestDescription;
import io.github.authzenenforcer.core.internal.text.LogText;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * The values of a route override that a request gives: a resource id, or a string in the resource
 * properties or the context, that is exactly one path variable in braces, such as {@code {id}}.
 */
public final class RouteValues {

    private RouteValues() {
    }

    /**
     * Checks the values of a route when they are configured, so that a value that can only be meant
     * as a path variable is never sent as it is written.
     *
     * @param pattern the route pattern
     * @param spec    the values
     * @throws IllegalArgumentException if a value names a variable that the pattern does not have or
     *                                  has more than once, combines a variable with other text, or is
     *                                  a variable where only a literal is possible
     */
    public static void check(String pattern, PermissionSpec spec) {
        Map<String, Integer> variables = variables(pattern);
        checkLiteral(pattern, "action", spec.getAction(), variables);
        checkLiteral(pattern, "resource type", spec.getResourceType(), variables);
        checkLiteral(pattern, "subject type", spec.getSubjectType(), variables);
        spec.getResourceId().ifPresent(id -> check(pattern, "resource id", id, variables));
        spec.getResourceProperties().forEach((name, value) ->
                check(pattern, "resource property " + name, value, variables));
        spec.getContext().forEach((name, value) -> check(pattern, "context member " + name, value, variables));
    }

    /**
     * Returns the values for a request, with the path variables that they name.
     *
     * <p>If a value names one, every path variable of the request is checked as the inference checks
     * an id: the inference does not check them on a route that it cannot infer from.
     *
     * @param spec        the values as they were configured
     * @param request     the request
     * @param maxIdLength the longest value accepted
     * @return the values
     * @throws InferenceException if a path variable is missing or invalid
     */
    public static PermissionSpec resolve(PermissionSpec spec, RequestDescription request, int maxIdLength) {
        if (!namesVariable(spec)) {
            return spec;
        }
        String pattern = request.getRoutePattern();
        Map<String, String> variables = request.getPathVariables();
        variables.forEach((name, value) -> PathVariables.checked(pattern, name, value, maxIdLength));
        PermissionSpec.Builder resolved = PermissionSpec.builder();
        spec.getResourceId().ifPresent(id -> resolved.resourceId((String) resolve(id, pattern, variables)));
        spec.getResourceProperties().forEach((name, value) ->
                resolved.resourceProperty(name, resolve(value, pattern, variables)));
        spec.getContext().forEach((name, value) -> resolved.context(name, resolve(value, pattern, variables)));
        // The action and the types are literal
        return resolved.build().orElse(spec);
    }

    private static boolean namesVariable(PermissionSpec spec) {
        return spec.getResourceId().flatMap(RouteValues::variable).isPresent()
                || namesVariable(spec.getResourceProperties())
                || namesVariable(spec.getContext());
    }

    private static boolean namesVariable(Object value) {
        if (value instanceof Map<?, ?> map) {
            return map.values().stream().anyMatch(RouteValues::namesVariable);
        }
        if (value instanceof List<?> list) {
            return list.stream().anyMatch(RouteValues::namesVariable);
        }
        return value instanceof String text && variable(text).isPresent();
    }

    // The value of a variable is taken as it is, also if it looks like a variable itself
    private static Object resolve(Object value, String pattern, Map<String, String> variables) {
        if (value instanceof Map<?, ?> map) {
            Map<Object, Object> resolved = new LinkedHashMap<>();
            map.forEach((name, member) -> resolved.put(name, resolve(member, pattern, variables)));
            return resolved;
        }
        if (value instanceof List<?> list) {
            List<Object> resolved = new ArrayList<>();
            list.forEach(element -> resolved.add(resolve(element, pattern, variables)));
            return resolved;
        }
        Optional<String> name = value instanceof String text ? variable(text) : Optional.empty();
        return name.isEmpty() ? value : PathVariables.required(pattern, name.get(), variables);
    }

    private static void checkLiteral(String pattern, String place, Optional<String> value,
            Map<String, Integer> variables) {
        value.ifPresent(text -> {
            check(pattern, place, text, variables);
            if (variable(text).isPresent()) {
                throw invalid(pattern, place, "cannot be a path variable; set a literal value");
            }
        });
    }

    private static void check(String pattern, String place, Object value, Map<String, Integer> variables) {
        if (value instanceof Map<?, ?> map) {
            map.values().forEach(member -> check(pattern, place, member, variables));
        } else if (value instanceof List<?> list) {
            list.forEach(element -> check(pattern, place, element, variables));
        } else if (value instanceof String text) {
            Optional<String> name = variable(text);
            if (name.isPresent()) {
                int count = variables.getOrDefault(name.get(), 0);
                if (count != 1) {
                    throw invalid(pattern, place, "names the path variable " + LogText.of(name.get()) + ", which the route "
                            + (count == 0 ? "does not have" : "has more than once"));
                }
                return;
            }
            // Any other text is literal, but this can only be meant as the variable
            for (String variable : variables.keySet()) {
                if (text.contains("{" + variable + "}")) {
                    throw invalid(pattern, place, "combines the path variable " + LogText.of(variable)
                            + " with other text; a value is either literal or one path variable");
                }
            }
        }
    }

    // The name in braces if the text is nothing else
    private static Optional<String> variable(String text) {
        if (text.length() < 3 || text.charAt(0) != '{' || text.charAt(text.length() - 1) != '}') {
            return Optional.empty();
        }
        String name = text.substring(1, text.length() - 1);
        // The characters that Spring and JAX-RS allow in a name, so that text such as {"a":1} is literal
        return name.codePoints().allMatch(c -> Character.isJavaIdentifierPart(c) || c == '.' || c == '-')
                ? Optional.of(name)
                : Optional.empty();
    }

    // How often each variable occurs. Unlike RoutePattern, it accepts patterns that cannot be inferred
    // from: those are what explicit values are for
    private static Map<String, Integer> variables(String pattern) {
        Map<String, Integer> names = new HashMap<>();
        int depth = 0;
        int start = 0;
        for (int i = 0; i < pattern.length(); i++) {
            char c = pattern.charAt(i);
            // Braces inside a variable belong to its regular expression, as in {code:[a-z]{2}}
            if (c == '{' && depth++ == 0) {
                start = i + 1;
            } else if (c == '}' && depth > 0 && --depth == 0) {
                names.merge(variableName(pattern.substring(start, i)), 1, Integer::sum);
            }
        }
        return names;
    }

    // The name in {name}, {name:regex} and {*name}, the rest of the path
    private static String variableName(String variable) {
        int regex = variable.indexOf(':');
        String name = (regex < 0 ? variable : variable.substring(0, regex)).trim();
        return name.startsWith("*") ? name.substring(1) : name;
    }

    // Without the value, which may be sensitive
    private static IllegalArgumentException invalid(String pattern, String place, String problem) {
        return new IllegalArgumentException("The " + place + " of route " + LogText.of(pattern) + " " + problem);
    }
}
