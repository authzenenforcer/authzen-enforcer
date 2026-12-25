package io.github.authzenenforcer.core.enforce;

import io.github.authzenenforcer.core.model.Resource;

import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * What a {@link RequestInferrer} will make of the requests to a route, known before any request
 * arrives; see {@link RequestInferrer#preview(String, String, PermissionSpec)}.
 *
 * <p>A preview has no subject, which depends on the caller. The id of the resource and of its
 * enclosing resources is the path variable as a placeholder, such as <code>&#123;id&#125;</code>, unless it is
 * set explicitly.
 *
 * <p>Instances are immutable and thread-safe.
 */
public final class RoutePreview {

    /** How the requests to a route are handled. */
    public enum Kind {

        /** The PDP is asked about each request. */
        EVALUATE,

        /**
         * The requests are let through without asking the PDP: the action mapper exempts the method
         * and no action is set explicitly.
         */
        NOT_ENFORCED,

        /**
         * The requests are denied without asking the PDP; {@link #getReason()} says why.
         */
        REFUSED
    }

    private static final RoutePreview NOT_ENFORCED =
            new RoutePreview(Kind.NOT_ENFORCED, null, null, null, false, List.of(), null);

    private final Kind kind;
    private final String action;
    private final String resourceType;
    private final String resourceId;
    private final boolean collection;
    private final List<Resource> ancestors;
    private final String reason;

    private RoutePreview(Kind kind, String action, String resourceType, String resourceId, boolean collection,
            List<Resource> ancestors, String reason) {
        this.kind = kind;
        this.action = action;
        this.resourceType = resourceType;
        this.resourceId = resourceId;
        this.collection = collection;
        this.ancestors = ancestors;
        this.reason = reason;
    }

    static RoutePreview evaluate(String action, Resource resource, boolean collection, List<Resource> ancestors) {
        return new RoutePreview(Kind.EVALUATE, Objects.requireNonNull(action, "action must not be null"),
                resource.getType(), resource.getId(), collection, List.copyOf(ancestors), null);
    }

    // The route is enforced, but the resource inferrer does not accept the placeholders
    static RoutePreview evaluateUnknownResource(Optional<String> action) {
        return new RoutePreview(Kind.EVALUATE, action.orElse(null), null, null, false, List.of(), null);
    }

    static RoutePreview notEnforced() {
        return NOT_ENFORCED;
    }

    static RoutePreview refused(String reason) {
        return new RoutePreview(Kind.REFUSED, null, null, null, false, List.of(),
                Objects.requireNonNull(reason, "reason must not be null"));
    }

    /**
     * Returns how the requests to the route are handled.
     *
     * @return the kind
     */
    public Kind getKind() {
        return kind;
    }

    /**
     * Returns the action that the PDP is asked about, explicit or inferred.
     *
     * @return the action for {@link Kind#EVALUATE}, otherwise empty; empty also when the action
     *         depends on the resource and the resource inferrer does not accept placeholders
     */
    public Optional<String> getAction() {
        return Optional.ofNullable(action);
    }

    /**
     * Returns the type of the resource that the PDP is asked about.
     *
     * @return the type for {@link Kind#EVALUATE}, otherwise empty; empty also when the resource
     *         inferrer does not accept placeholders, as one that only accepts UUIDs does not
     */
    public Optional<String> getResourceType() {
        return Optional.ofNullable(resourceType);
    }

    /**
     * Returns the id of the resource that the PDP is asked about: an explicit value, the path
     * variable as a placeholder, such as <code>&#123;id&#125;</code>, or for a collection its name.
     *
     * @return the id for {@link Kind#EVALUATE}, otherwise empty; empty also when the resource
     *         inferrer does not accept placeholders
     */
    public Optional<String> getResourceId() {
        return Optional.ofNullable(resourceId);
    }

    /**
     * Returns whether the resource is a collection, which the action is inferred from.
     *
     * @return {@code true} for a collection
     */
    public boolean isCollection() {
        return collection;
    }

    /**
     * Returns the resources that enclose the resource in a nested route, from the outermost in, with
     * their ids as placeholders, as the inference puts them in the resource property
     * {@code ancestors}.
     *
     * @return the enclosing resources, empty for a route that is not nested
     */
    public List<Resource> getAncestors() {
        return ancestors;
    }

    /**
     * Returns why the requests are denied without asking the PDP.
     *
     * @return the reason for {@link Kind#REFUSED}, otherwise empty
     */
    public Optional<String> getReason() {
        return Optional.ofNullable(reason);
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) {
            return true;
        }
        if (!(o instanceof RoutePreview other)) {
            return false;
        }
        return kind == other.kind && collection == other.collection && Objects.equals(action, other.action)
                && Objects.equals(resourceType, other.resourceType) && Objects.equals(resourceId, other.resourceId)
                && ancestors.equals(other.ancestors) && Objects.equals(reason, other.reason);
    }

    @Override
    public int hashCode() {
        return Objects.hash(kind, action, resourceType, resourceId, collection, ancestors, reason);
    }

    @Override
    public String toString() {
        return "RoutePreview{" + kind + (action != null ? ", action=" + action : "")
                + (resourceType != null ? ", resource=" + resourceType + ":" + resourceId : "")
                + (collection ? ", collection" : "") + (ancestors.isEmpty() ? "" : ", ancestors=" + ancestors)
                + (reason != null ? ", " + reason : "") + "}";
    }
}
