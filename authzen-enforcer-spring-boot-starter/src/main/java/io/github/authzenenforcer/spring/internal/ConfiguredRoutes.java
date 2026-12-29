package io.github.authzenenforcer.spring.internal;

import io.github.authzenenforcer.core.enforce.PermissionSpec;
import io.github.authzenenforcer.core.enforce.RouteOverrides;
import io.github.authzenenforcer.spring.AuthZenProperties;

import org.springframework.boot.context.properties.bind.Bindable;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.core.ResolvableType;
import org.springframework.core.env.Environment;

import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The explicit values of single routes from {@code authzen.enforcer.routes}. They lose to the values
 * of a handler's annotation, and win over everything else.
 *
 * <p>A resource id, a resource property or a context value that is exactly a name in braces, such as
 * <code>&#123;id&#125;</code>, is the value of that path variable in the request; any other value is
 * literal. The variables stay in the values as they are written until a request gives them, which is
 * also how a {@linkplain io.github.authzenenforcer.core.enforce.RoutePreview preview} shows them.
 */
public final class ConfiguredRoutes {

    /** The property, for messages. */
    static final String PROPERTY = "authzen.enforcer.routes";

    private static final ConfiguredRoutes NONE = new ConfiguredRoutes(RouteOverrides.none(), 0);
    private static final Pattern VARIABLE = Pattern.compile("\\{([^{}\\s]+)}");
    // The names of an entry, without the dashes that relaxed binding allows to leave out
    private static final Set<String> NAMES = Set.of("pattern", "methods", "action", "resourcetype", "resourceid",
            "subjecttype", "resourceproperties", "context");
    private static final Set<String> TEXT_NAMES = Set.of("pattern", "action", "resourcetype", "resourceid",
            "subjecttype");
    private static final Bindable<List<Map<String, Object>>> RAW = Bindable.of(ResolvableType.forClassWithGenerics(
            List.class, ResolvableType.forClassWithGenerics(Map.class, String.class, Object.class)));

    private final RouteOverrides routes;
    private final int maxIdLength;

    private ConfiguredRoutes(RouteOverrides routes, int maxIdLength) {
        this.routes = routes;
        this.maxIdLength = maxIdLength;
    }

    /**
     * Returns no values for any route.
     *
     * @return the empty routes
     */
    static ConfiguredRoutes none() {
        return NONE;
    }

    /**
     * Reads the routes.
     *
     * @param properties  the properties
     * @param environment the environment they are bound from, to find names that binding ignores
     * @return the routes
     * @throws IllegalStateException if an entry is invalid, has no value or repeats another one
     */
    public static ConfiguredRoutes of(AuthZenProperties properties, Environment environment) {
        List<AuthZenProperties.Route> configured = properties.getEnforcer().getRoutes();
        checkNames(environment, configured);
        if (configured.isEmpty()) {
            return NONE;
        }
        int maxIdLength = properties.getEnforcer().getResource().getMaxIdLength();
        RouteOverrides.Builder routes = RouteOverrides.builder();
        Set<String> seen = new HashSet<>();
        for (int i = 0; i < configured.size(); i++) {
            add(routes, seen, new Entry(PROPERTY + "[" + i + "]", configured.get(i), maxIdLength));
        }
        return new ConfiguredRoutes(routes.build(), maxIdLength);
    }

    private static void add(RouteOverrides.Builder routes, Set<String> seen, Entry entry) {
        String pattern = entry.pattern();
        PermissionSpec spec = entry.spec();
        List<String> methods = entry.methods();
        if (methods.isEmpty()) {
            entry.require(seen.add(" " + pattern), "is the second entry for every method of " + pattern);
            routes.route(pattern, spec);
        }
        for (String method : methods) {
            entry.require(seen.add(method + " " + pattern), "is the second entry for " + method + " " + pattern);
            routes.route(method, pattern, spec);
        }
    }

    // Binding ignores a name it does not know, and drops a YAML value such as {id} without quotes,
    // which is a map. The route would be left to inference without notice
    private static void checkNames(Environment environment, List<AuthZenProperties.Route> configured) {
        Binder binder = Binder.get(environment);
        // An empty list, [] in YAML, is an empty text, which is no map
        if (!environment.containsProperty(PROPERTY)) {
            binder.bind(PROPERTY, Bindable.mapOf(String.class, Object.class)).orElseGet(Map::of).keySet().stream()
                    .filter(key -> !key.chars().allMatch(Character::isDigit))
                    .findFirst()
                    .ifPresent(key -> {
                        throw new IllegalStateException(PROPERTY + " must be a list, but has the key " + key);
                    });
        }
        List<Map<String, Object>> entries = binder.bind(PROPERTY, RAW).orElseGet(List::of);
        for (int i = 0; i < entries.size(); i++) {
            String entry = PROPERTY + "[" + i + "]";
            // Without the entry, there is nothing that a value could have been bound to
            AuthZenProperties.Route route = i < configured.size() ? configured.get(i) : new AuthZenProperties.Route();
            entries.get(i).forEach((name, value) -> {
                if (value instanceof Map<?, ?> nested && isBoundWithoutDashes(name, nested, route)) {
                    return;
                }
                String uniform = name.replace("-", "").replace("_", "").toLowerCase(Locale.ROOT);
                if (!NAMES.contains(uniform)) {
                    throw new IllegalStateException(entry + " has the unknown property " + name);
                }
                if (TEXT_NAMES.contains(uniform) && value instanceof Map) {
                    throw new IllegalStateException(entry + "." + name + " must be a single value; in YAML, quote a"
                            + " path variable: \"{id}\"");
                }
            });
        }
    }

    // The environment variable ..._ROUTES_0_RESOURCE_TYPE sets resource-type, but reads as the type of resource
    private static boolean isBoundWithoutDashes(String name, Map<?, ?> nested, AuthZenProperties.Route route) {
        return nested.entrySet().stream().allMatch(value -> {
            String bound = switch (name + "-" + value.getKey()) {
                case "resource-type" -> route.getResourceType();
                case "resource-id" -> route.getResourceId();
                case "subject-type" -> route.getSubjectType();
                default -> null;
            };
            return bound != null && bound.equals(String.valueOf(value.getValue()));
        });
    }

    /**
     * Returns whether no route has values.
     *
     * @return {@code true} if there are none
     */
    public boolean isEmpty() {
        return routes.getEntries().isEmpty();
    }

    /**
     * Returns the entries, one for each method that an entry of the property names.
     *
     * @return the entries
     */
    List<RouteOverrides.Entry> getEntries() {
        return routes.getEntries();
    }

    /**
     * Returns the values of a route before any request, with path variables as they are written.
     *
     * @param method       the HTTP method
     * @param routePattern the route pattern
     * @return the values, or an empty spec
     */
    PermissionSpec forCheck(String method, String routePattern) {
        return routes.forRoute(method, routePattern);
    }

    /**
     * Returns whether the resource id is that of a path variable.
     *
     * @param spec values from {@link #forCheck}
     * @return {@code true} if a request chooses it
     */
    static boolean takesResourceIdFromRequest(PermissionSpec spec) {
        return spec.getResourceId().flatMap(ConfiguredRoutes::variable).isPresent();
    }

    /**
     * Returns the values of a route for a request.
     *
     * <p>Every path variable is checked as the inference checks an id, whether a value uses it or
     * not: the inference does not check them on a route that it cannot infer from, where an explicit
     * type and id replace the whole resource.
     *
     * @param method        the HTTP method
     * @param routePattern  the route pattern
     * @param pathVariables the path variables of the request
     * @return the values, or an empty spec
     * @throws InvalidVariable if a path variable is missing, empty, too long or has a control
     *                         character
     */
    PermissionSpec forRequest(String method, String routePattern, Map<String, String> pathVariables) {
        PermissionSpec written = routes.forRoute(method, routePattern);
        if (written.isEmpty()) {
            return written;
        }
        pathVariables.forEach((name, value) -> {
            String problem = ResourceIds.problem(value, maxIdLength);
            if (problem != null) {
                throw new InvalidVariable("The path variable " + name + " of a request to " + routePattern + " is "
                        + problem);
            }
        });
        PermissionSpec.Builder resolved = PermissionSpec.builder();
        written.getResourceId().ifPresent(id -> resolved.resourceId((String) resolve(id, routePattern, pathVariables)));
        written.getResourceProperties().forEach((name, value) ->
                resolved.resourceProperty(name, resolve(value, routePattern, pathVariables)));
        written.getContext().forEach((name, value) ->
                resolved.context(name, resolve(value, routePattern, pathVariables)));
        // What is not resolved, the action and the types, comes from the written values
        return resolved.build().orElse(written);
    }

    private static Object resolve(Object value, String routePattern, Map<String, String> pathVariables) {
        Optional<String> name = value instanceof String text ? variable(text) : Optional.empty();
        if (name.isEmpty()) {
            return value;
        }
        String resolved = pathVariables.get(name.get());
        if (resolved == null) {
            throw new InvalidVariable("A request to " + routePattern + " has no path variable " + name.get());
        }
        return resolved;
    }

    private static Optional<String> variable(String value) {
        Matcher matcher = VARIABLE.matcher(value);
        return matcher.matches() ? Optional.of(matcher.group(1)) : Optional.empty();
    }

    @Override
    public String toString() {
        return "ConfiguredRoutes" + routes.getEntries();
    }

    /** A path variable of a request that cannot be asked about; the request is refused. */
    static final class InvalidVariable extends RuntimeException {

        private static final long serialVersionUID = 1L;

        InvalidVariable(String message) {
            super(message);
        }
    }

    // One entry of the property, checked before any request; name is its place, for messages
    private record Entry(String name, AuthZenProperties.Route route, int maxIdLength) {

        void require(boolean condition, String problem) {
            if (!condition) {
                throw new IllegalStateException(name + " " + problem);
            }
        }

        String pattern() {
            return text("pattern", route.getPattern())
                    .orElseThrow(() -> new IllegalStateException(name + " has no pattern"));
        }

        List<String> methods() {
            if (route.getMethods() == null) {
                return List.of();
            }
            // An empty list would apply the entry to every method, the opposite of what it says
            require(!route.getMethods().isEmpty(), "names no method in methods; leave methods out for every method");
            return route.getMethods().stream()
                    .map(method -> text("methods", method).orElse("").toUpperCase(Locale.ROOT))
                    .toList();
        }

        PermissionSpec spec() {
            Set<String> variables = variables(pattern());
            PermissionSpec.Builder spec = PermissionSpec.builder();
            literal("action", route.getAction()).ifPresent(spec::action);
            literal("resource-type", route.getResourceType()).ifPresent(spec::resourceType);
            literal("subject-type", route.getSubjectType()).ifPresent(spec::subjectType);
            text("resource-id", route.getResourceId()).ifPresent(id -> {
                checkVariables("resource-id", id, variables);
                String problem = ResourceIds.problem(id, maxIdLength);
                require(problem == null, "has a resource-id that is " + problem);
                spec.resourceId(id);
            });
            route.getResourceProperties().forEach((key, value) ->
                    spec.resourceProperty(key, scalar("resource-properties", key, value, variables)));
            route.getContext().forEach((key, value) -> spec.context(key, scalar("context", key, value, variables)));
            PermissionSpec built;
            try {
                built = spec.build();
            } catch (IllegalArgumentException e) {
                // The message names the type or kind of the value, never the value
                throw new IllegalStateException(name + " has a value that is not JSON-compatible: " + e.getMessage(), e);
            }
            require(!built.isEmpty(), "sets no value for " + pattern());
            return built;
        }

        private Object scalar(String property, String key, Object value, Set<String> variables) {
            String place = property + "[" + key + "]";
            require(value instanceof String || value instanceof Number || value instanceof Boolean,
                    "." + place + " must be a string, a number or a boolean; write a name with a dot in brackets,"
                            + " such as \"[cerbos.roles]\", and quote a path variable in YAML: \"{id}\"");
            if (value instanceof String string) {
                text(place, string);
                checkVariables(place, string, variables);
            }
            return value;
        }

        private Optional<String> literal(String property, String value) {
            Optional<String> text = text(property, value);
            require(text.flatMap(ConfiguredRoutes::variable).isEmpty(), "." + property
                    + " cannot be a path variable; give the route a literal value");
            return text;
        }

        // An empty or padded value would ask the PDP about something else than what it seems to say
        private Optional<String> text(String property, String value) {
            require(value == null || (!value.isBlank() && value.strip().equals(value)), "." + property
                    + " must not be blank, or start or end with whitespace");
            return Optional.ofNullable(value);
        }

        private void checkVariables(String property, String value, Set<String> variables) {
            Optional<String> whole = variable(value);
            if (whole.isPresent()) {
                require(variables.contains(whole.get()), "." + property + " names the path variable " + whole.get()
                        + ", which " + pattern() + " does not have");
                return;
            }
            // Anything else is literal, but this can only be meant as the variable
            for (String variable : variables) {
                require(!value.contains("{" + variable + "}"), "." + property + " combines the path variable "
                        + variable + " with other text; a value is either a literal or one path variable");
            }
        }

        private Set<String> variables(String pattern) {
            Set<String> names = new HashSet<>();
            int depth = 0;
            int start = 0;
            for (int i = 0; i < pattern.length(); i++) {
                char c = pattern.charAt(i);
                // Braces inside a variable belong to its regular expression, as in {code:[a-z]{2}}
                if (c == '{' && depth++ == 0) {
                    start = i + 1;
                } else if (c == '}' && --depth == 0) {
                    names.add(variableName(pattern.substring(start, i)));
                }
                require(depth >= 0, "has an invalid pattern: " + pattern);
            }
            require(depth == 0, "has an invalid pattern: " + pattern);
            return names;
        }

        // The name in {name}, {name:regex} and {*name}, the rest of the path
        private static String variableName(String variable) {
            int regex = variable.indexOf(':');
            String declared = regex < 0 ? variable : variable.substring(0, regex);
            return declared.startsWith("*") ? declared.substring(1) : declared;
        }
    }
}
