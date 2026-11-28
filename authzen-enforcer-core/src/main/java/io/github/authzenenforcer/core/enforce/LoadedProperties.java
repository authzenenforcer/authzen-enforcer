package io.github.authzenenforcer.core.enforce;

import io.github.authzenenforcer.core.internal.json.JsonValues;

import java.util.Map;
import java.util.Objects;

/**
 * What a {@link ResourcePropertyLoader} found for the resource of a request: the properties to
 * add, nothing to add, or that the resource does not exist.
 *
 * <p>Instances are immutable and thread-safe.
 */
public final class LoadedProperties {

    private static final LoadedProperties NONE = new LoadedProperties(Map.of(), true);
    private static final LoadedProperties NOT_FOUND = new LoadedProperties(Map.of(), false);

    private final Map<String, Object> properties;
    private final boolean found;

    private LoadedProperties(Map<String, Object> properties, boolean found) {
        this.properties = properties;
        this.found = found;
    }

    /**
     * Returns properties to add to the resource. Each one replaces the inferred property with the
     * same name, such as {@code parent}, unless the endpoint sets that property explicitly.
     *
     * @param properties the properties, with JSON-compatible values; deep-copied
     * @return the result
     * @throws IllegalArgumentException if a value is not JSON-compatible
     */
    public static LoadedProperties of(Map<String, ?> properties) {
        Objects.requireNonNull(properties, "properties must not be null");
        return properties.isEmpty() ? NONE : new LoadedProperties(JsonValues.copyObject(properties), true);
    }

    /**
     * Returns a result that adds nothing: the resource is asked about as it was inferred, such as
     * one that a {@code PUT} creates.
     *
     * @return the result
     */
    public static LoadedProperties none() {
        return NONE;
    }

    /**
     * Returns a result for a resource that does not exist. The request is then denied with
     * {@value EnforcementResult#FORBIDDEN}, like a request that the PDP denies, without asking the
     * PDP, so that the status of the answer does not tell callers which resources exist. Its timing
     * can: the answer comes without the exchange with the PDP that a denial of the PDP takes.
     *
     * @return the result
     */
    public static LoadedProperties notFound() {
        return NOT_FOUND;
    }

    /**
     * Returns whether the resource exists.
     *
     * @return {@code false} only for {@link #notFound()}
     */
    public boolean isFound() {
        return found;
    }

    /**
     * Returns the properties to add.
     *
     * @return an unmodifiable map, empty for {@link #none()} and {@link #notFound()}
     */
    public Map<String, Object> getProperties() {
        return properties;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) {
            return true;
        }
        return o instanceof LoadedProperties other && found == other.found && properties.equals(other.properties);
    }

    @Override
    public int hashCode() {
        return Objects.hash(properties, found);
    }

    /**
     * Returns a description for logging. Values are masked; names are shown.
     */
    @Override
    public String toString() {
        return found ? "LoadedProperties" + properties.keySet() : "LoadedProperties{notFound}";
    }
}
