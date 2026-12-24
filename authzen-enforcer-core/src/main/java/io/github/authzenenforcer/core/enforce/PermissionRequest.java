package io.github.authzenenforcer.core.enforce;

import io.github.authzenenforcer.core.internal.text.LogText;
import io.github.authzenenforcer.core.model.Resource;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * A permission check without a route: whether the caller may perform every one of some actions on
 * a resource, for frameworks whose security model checks named permissions rather than routes.
 *
 * <p>The framework integration names the resource and the actions; nothing is inferred from an
 * HTTP request. The subject comes from the claims as for a route, see
 * {@link Enforcer#enforce(PermissionRequest)}. Without claims the caller is anonymous.
 *
 * <p>Instances are immutable and thread-safe.
 */
public final class PermissionRequest {

    private final Map<String, Object> claims;
    private final Resource resource;
    private final List<String> actions;

    private PermissionRequest(Builder builder) {
        this.resource = Objects.requireNonNull(builder.resource, "resource is required");
        if (builder.actions.isEmpty()) {
            throw new IllegalStateException("at least one action is required");
        }
        this.actions = List.copyOf(builder.actions);
        this.claims = builder.claims != null ? Collections.unmodifiableMap(new LinkedHashMap<>(builder.claims)) : null;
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
     * Returns the claims of the authenticated caller.
     *
     * @return an unmodifiable map, or empty if the caller is anonymous
     */
    public Optional<Map<String, Object>> getClaims() {
        return Optional.ofNullable(claims);
    }

    /**
     * Returns the resource the actions are performed on.
     *
     * @return the resource
     */
    public Resource getResource() {
        return resource;
    }

    /**
     * Returns the actions, every one of which must be permitted.
     *
     * @return an unmodifiable list in the order they were added, never empty
     */
    public List<String> getActions() {
        return actions;
    }

    /**
     * Returns a description for logging. The resource id and the claims are masked, since they may
     * hold personal data; claim names are shown, the resource type and the actions are escaped.
     */
    @Override
    public String toString() {
        List<String> escaped = new ArrayList<>();
        actions.forEach(action -> escaped.add(LogText.of(action)));
        return "PermissionRequest{resourceType=" + LogText.of(resource.getType()) + ", actions=" + escaped
                + ", claims=" + (claims != null ? claims.keySet() : "anonymous") + "}";
    }

    /**
     * Builder for {@link PermissionRequest}. Not thread-safe.
     */
    public static final class Builder {

        private Map<String, ?> claims;
        private Resource resource;
        private final List<String> actions = new ArrayList<>();

        private Builder() {
        }

        /**
         * Sets the claims of the authenticated caller. Without claims the caller is anonymous. The
         * map is copied, its values are not, so they must not change afterwards.
         *
         * @param claims the claims
         * @return this builder
         */
        public Builder claims(Map<String, ?> claims) {
            this.claims = Objects.requireNonNull(claims, "claims must not be null");
            return this;
        }

        /**
         * Sets the resource. Required.
         *
         * @param resource the resource
         * @return this builder
         */
        public Builder resource(Resource resource) {
            this.resource = Objects.requireNonNull(resource, "resource must not be null");
            return this;
        }

        /**
         * Adds an action. At least one is required.
         *
         * @param action the action name, as the PDP knows it
         * @return this builder
         * @throws IllegalArgumentException if the name is blank or was added before
         */
        public Builder action(String action) {
            Objects.requireNonNull(action, "action must not be null");
            if (action.isBlank()) {
                throw new IllegalArgumentException("action must not be blank");
            }
            if (actions.contains(action)) {
                throw new IllegalArgumentException("action " + LogText.of(action) + " was added before");
            }
            actions.add(action);
            return this;
        }

        /**
         * Adds actions, in order.
         *
         * @param actions the action names
         * @return this builder
         * @throws IllegalArgumentException if a name is blank or was added before
         */
        public Builder actions(List<String> actions) {
            Objects.requireNonNull(actions, "actions must not be null").forEach(this::action);
            return this;
        }

        /**
         * Builds the request.
         *
         * @return the request
         * @throws NullPointerException  if the resource is missing
         * @throws IllegalStateException if no action was added
         */
        public PermissionRequest build() {
            return new PermissionRequest(this);
        }
    }
}
