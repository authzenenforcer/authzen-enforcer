package io.github.authzenenforcer.core.enforce;

import io.github.authzenenforcer.core.internal.enforce.RouteValues;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * Explicit values configured per route, for example from application properties. They win over
 * inference and lose to the explicit values of the endpoint itself.
 *
 * <p>A route is identified by its pattern exactly as the framework declares it, such as
 * {@code /documents/{id}}, and optionally by an HTTP method. Values for a method win over values for
 * every method of the same route. Values for {@code GET} also apply to {@code HEAD}, which frameworks
 * serve with the {@code GET} handler; values for {@code HEAD} win over them.
 *
 * <p>A resource id, or a string in the resource properties or the context, that is exactly one path
 * variable of the route in braces, such as <code>&#123;id&#125;</code>, stands for the value of that
 * variable in the request, which the {@link RequestInferrer} fills in. Every other value is literal,
 * as are the action and the types. For example, these values make a route enforceable whose resource
 * cannot be inferred:
 * <pre>{@code
 * RouteOverrides.builder()
 *         .route("/{tenant}/reports/{id}", PermissionSpec.builder()
 *                 .resourceType("report")
 *                 .resourceId("{id}")
 *                 .resourceProperty("tenant", "{tenant}")
 *                 .build())
 *         .build();
 * }</pre>
 *
 * <p>Instances are immutable and thread-safe.
 */
public final class RouteOverrides {

    private static final RouteOverrides NONE = new Builder().build();
    // Stands for every method; no HTTP method is empty
    private static final String ANY_METHOD = "";

    private final Map<String, Map<String, PermissionSpec>> routes;
    private final List<Entry> entries;

    private RouteOverrides(Builder builder) {
        Map<String, Map<String, PermissionSpec>> copy = new HashMap<>();
        List<Entry> all = new ArrayList<>();
        builder.routes.forEach((pattern, methods) -> {
            copy.put(pattern, Map.copyOf(methods));
            methods.forEach((method, spec) -> all.add(new Entry(method, pattern, spec)));
        });
        this.routes = Map.copyOf(copy);
        this.entries = List.copyOf(all);
    }

    /**
     * Returns overrides without any route.
     *
     * @return the empty overrides
     */
    public static RouteOverrides none() {
        return NONE;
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
     * Returns the values configured for a request.
     *
     * @param method       the HTTP method
     * @param routePattern the route pattern
     * @return the values for the method combined with those for every method, or an empty spec; for
     *         {@code HEAD}, the values for {@code GET} come between the two. Path variables are in
     *         them as they were given, not as values of a request
     */
    public PermissionSpec forRoute(String method, String routePattern) {
        Objects.requireNonNull(method, "method must not be null");
        Objects.requireNonNull(routePattern, "routePattern must not be null");
        Map<String, PermissionSpec> methods = routes.get(routePattern);
        if (methods == null) {
            return PermissionSpec.none();
        }
        String name = method.toUpperCase(Locale.ROOT);
        PermissionSpec values = methods.getOrDefault(name, PermissionSpec.none());
        // The GET handler runs for HEAD too, so the PDP must be asked the same question
        if (name.equals("HEAD")) {
            values = values.orElse(methods.getOrDefault("GET", PermissionSpec.none()));
        }
        return values.orElse(methods.getOrDefault(ANY_METHOD, PermissionSpec.none()));
    }

    /**
     * Returns the entries, so that a framework integration can check at startup that each one
     * {@linkplain Entry#appliesTo(String, String) applies to} a route of the application. An entry
     * that applies to none, for example because its pattern has a typo, has no effect.
     *
     * @return an unmodifiable list, in the order in which the routes were added, with the entries of
     *         one route together; empty if there are none
     */
    public List<Entry> getEntries() {
        return entries;
    }

    @Override
    public String toString() {
        return "RouteOverrides" + entries;
    }

    /**
     * The values set for one route, for one HTTP method or for every method.
     *
     * <p>Instances are immutable and thread-safe.
     */
    public static final class Entry {

        private final String method;
        private final String routePattern;
        private final PermissionSpec spec;

        private Entry(String method, String routePattern, PermissionSpec spec) {
            this.method = method;
            this.routePattern = routePattern;
            this.spec = spec;
        }

        /**
         * Returns the HTTP method the values are set for.
         *
         * @return the method in upper case, or empty if the values are for every method
         */
        public Optional<String> getMethod() {
            return method.equals(ANY_METHOD) ? Optional.empty() : Optional.of(method);
        }

        /**
         * Returns the route pattern the values are set for.
         *
         * @return the route pattern, as it was given
         */
        public String getRoutePattern() {
            return routePattern;
        }

        /**
         * Returns the values.
         *
         * @return the values, without those of other entries for the same route
         */
        public PermissionSpec getSpec() {
            return spec;
        }

        /**
         * Returns whether {@link RouteOverrides#forRoute(String, String)} takes this entry into
         * account for a request. An entry for {@code GET} also applies to {@code HEAD}. An entry that
         * applies may still have no effect on the request, where entries with higher precedence set
         * the same values.
         *
         * @param method       the HTTP method, in any case
         * @param routePattern the route pattern, as the framework declares it
         * @return {@code true} if the entry is for the route, and for the method or every method
         */
        public boolean appliesTo(String method, String routePattern) {
            Objects.requireNonNull(method, "method must not be null");
            Objects.requireNonNull(routePattern, "routePattern must not be null");
            if (!this.routePattern.equals(routePattern)) {
                return false;
            }
            String name = method.toUpperCase(Locale.ROOT);
            return this.method.equals(ANY_METHOD) || this.method.equals(name)
                    || (name.equals("HEAD") && this.method.equals("GET"));
        }

        @Override
        public boolean equals(Object o) {
            if (this == o) {
                return true;
            }
            return o instanceof Entry other
                    && method.equals(other.method)
                    && routePattern.equals(other.routePattern)
                    && spec.equals(other.spec);
        }

        @Override
        public int hashCode() {
            return Objects.hash(method, routePattern, spec);
        }

        /**
         * Returns a description for logging. Context and resource property values are masked, as in
         * {@link PermissionSpec#toString()}.
         */
        @Override
        public String toString() {
            return "Entry{" + (method.equals(ANY_METHOD) ? "" : method + " ") + routePattern + ", " + spec + "}";
        }
    }

    /**
     * Builder for {@link RouteOverrides}. Not thread-safe.
     */
    public static final class Builder {

        // Insertion-ordered, so that the entries have the order in which they were added
        private final Map<String, Map<String, PermissionSpec>> routes = new LinkedHashMap<>();

        private Builder() {
        }

        /**
         * Sets the values for every method of a route, replacing earlier ones.
         *
         * @param routePattern the route pattern, as the framework declares it
         * @param spec         the values
         * @return this builder
         * @throws IllegalArgumentException if a value names a path variable that the pattern does not
         *                                  have or has more than once, combines one with other text, or
         *                                  is one where only a literal is possible
         */
        public Builder route(String routePattern, PermissionSpec spec) {
            return put(ANY_METHOD, routePattern, spec);
        }

        /**
         * Sets the values for one method of a route, replacing earlier ones. Values for {@code GET}
         * also apply to {@code HEAD}, unless there are values for {@code HEAD}, which win one by one.
         *
         * @param method       the HTTP method, in any case
         * @param routePattern the route pattern, as the framework declares it
         * @param spec         the values
         * @return this builder
         * @throws IllegalArgumentException if the method is empty, or for a value as in
         *                                  {@link #route(String, PermissionSpec)}
         */
        public Builder route(String method, String routePattern, PermissionSpec spec) {
            Objects.requireNonNull(method, "method must not be null");
            if (method.isEmpty()) {
                throw new IllegalArgumentException("method must not be empty");
            }
            return put(method.toUpperCase(Locale.ROOT), routePattern, spec);
        }

        private Builder put(String method, String routePattern, PermissionSpec spec) {
            Objects.requireNonNull(routePattern, "routePattern must not be null");
            Objects.requireNonNull(spec, "spec must not be null");
            RouteValues.check(routePattern, spec);
            routes.computeIfAbsent(routePattern, pattern -> new LinkedHashMap<>()).put(method, spec);
            return this;
        }

        /**
         * Builds the overrides.
         *
         * @return the overrides
         */
        public RouteOverrides build() {
            return new RouteOverrides(this);
        }
    }
}
