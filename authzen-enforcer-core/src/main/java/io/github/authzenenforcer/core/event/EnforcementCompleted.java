package io.github.authzenenforcer.core.event;

import io.github.authzenenforcer.core.enforce.EnforcementResult;
import io.github.authzenenforcer.core.internal.text.LogText;

import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.Optional;

/**
 * A request that an {@link io.github.authzenenforcer.core.enforce.Enforcer} has handled, or whose
 * caller cancelled it.
 *
 * <p>The event carries no subject, resource or PDP response: the
 * {@link CallCompleted} event of the client reports the evaluation, masked as its
 * {@link EventContent} says. The route pattern is the one the framework matched, so the number of
 * routes is bounded; the method is the caller's and may be any token.
 *
 * <p>A {@linkplain Kind#PERMISSION permission check} has no route: its method and route pattern are
 * empty unless the integration sets them. It names no permission either, since the name of a
 * permission is the id of its resource.
 *
 * <p>Instances are immutable and thread-safe. The SDK creates them; the builder lets tests of a
 * listener create their own.
 */
public final class EnforcementCompleted {

    /** What was enforced. */
    public enum Kind {

        /** A request to a route; see {@link io.github.authzenenforcer.core.enforce.RequestDescription}. */
        ROUTE,

        /** A permission check without a route; see {@link io.github.authzenenforcer.core.enforce.PermissionRequest}. */
        PERMISSION
    }

    private final Kind kind;
    private final String method;
    private final String routePattern;
    private final EnforcementResult.Outcome outcome;
    private final String reason;
    private final Throwable failure;
    private final Duration duration;
    private final Instant time;

    private EnforcementCompleted(Builder builder) {
        this.kind = builder.kind;
        if (kind == Kind.ROUTE) {
            this.method = Objects.requireNonNull(builder.method, "method is required");
            this.routePattern = Objects.requireNonNull(builder.routePattern, "routePattern is required");
        } else {
            this.method = builder.method != null ? builder.method : "";
            this.routePattern = builder.routePattern != null ? builder.routePattern : "";
        }
        this.outcome = builder.outcome;
        this.reason = builder.reason;
        this.failure = builder.failure;
        this.duration = Objects.requireNonNull(builder.duration, "duration is required");
        this.time = Objects.requireNonNull(builder.time, "time is required");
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
     * Returns what was enforced.
     *
     * @return {@link Kind#ROUTE} for a request to a route, {@link Kind#PERMISSION} for a permission check
     */
    public Kind getKind() {
        return kind;
    }

    /**
     * Returns the HTTP method of the request.
     *
     * @return the method as the caller sent it; empty for a {@linkplain Kind#PERMISSION permission check}
     *         unless it was set
     */
    public String getMethod() {
        return method;
    }

    /**
     * Returns the route pattern the framework matched.
     *
     * @return the route pattern; empty for a {@linkplain Kind#PERMISSION permission check} unless it was set
     */
    public String getRoutePattern() {
        return routePattern;
    }

    /**
     * Returns how the request was handled.
     *
     * @return the outcome, or empty if the caller cancelled the request first
     */
    public Optional<EnforcementResult.Outcome> getOutcome() {
        return Optional.ofNullable(outcome);
    }

    /**
     * Returns whether the caller cancelled the request, or was interrupted, before it was decided.
     * Such a request got no result; the PDP may or may not have seen it.
     *
     * @return {@code true} if the request was cancelled
     */
    public boolean isCancelled() {
        return outcome == null;
    }

    /**
     * Returns why nothing could be inferred; see {@link EnforcementResult#getReason()}.
     *
     * @return the reason for {@link EnforcementResult.Outcome#REFUSED}, otherwise empty
     */
    public Optional<String> getReason() {
        return Optional.ofNullable(reason);
    }

    /**
     * Returns why no decision could be obtained. Its cause chain may hold messages of integrator
     * code; see {@link io.github.authzenenforcer.core.spi.PepListener}.
     *
     * @return the failure for {@link EnforcementResult.Outcome#FAILED} and
     *         {@link EnforcementResult.Outcome#FAILED_OPEN}, otherwise empty
     */
    public Optional<Throwable> getFailure() {
        return Optional.ofNullable(failure);
    }

    /**
     * Returns how long the enforcement took, from inference to the result.
     *
     * @return the duration
     */
    public Duration getDuration() {
        return duration;
    }

    /**
     * Returns when the enforcement completed, on the wall clock.
     *
     * @return the time
     */
    public Instant getTime() {
        return time;
    }

    @Override
    public String toString() {
        String what = LogText.of(method) + " " + LogText.of(routePattern);
        if (kind == Kind.PERMISSION) {
            what = method.isEmpty() && routePattern.isEmpty() ? "permission" : "permission " + what;
        }
        return "EnforcementCompleted{" + what + ", "
                + (outcome != null ? outcome : "CANCELLED")
                + (reason != null ? ", " + reason : "")
                + (failure != null ? ", failure=" + failure.getClass().getName() : "")
                + ", duration=" + duration.toMillis() + "ms}";
    }

    /**
     * Builder for {@link EnforcementCompleted}. Not thread-safe.
     */
    public static final class Builder {

        private Kind kind = Kind.ROUTE;
        private String method;
        private String routePattern;
        private EnforcementResult.Outcome outcome;
        private String reason;
        private Throwable failure;
        private Duration duration;
        private Instant time;

        private Builder() {
        }

        /**
         * Sets what was enforced. {@link Kind#ROUTE} by default.
         *
         * @param kind the kind
         * @return this builder
         */
        public Builder kind(Kind kind) {
            this.kind = Objects.requireNonNull(kind, "kind must not be null");
            return this;
        }

        /**
         * Sets the HTTP method of the request. Required for {@link Kind#ROUTE}.
         *
         * @param method the method
         * @return this builder
         */
        public Builder method(String method) {
            this.method = Objects.requireNonNull(method, "method must not be null");
            return this;
        }

        /**
         * Sets the route pattern the framework matched. Required for {@link Kind#ROUTE}.
         *
         * @param routePattern the route pattern
         * @return this builder
         */
        public Builder routePattern(String routePattern) {
            this.routePattern = Objects.requireNonNull(routePattern, "routePattern must not be null");
            return this;
        }

        /**
         * Sets how the request was handled. Not set for a cancelled request.
         *
         * @param outcome the outcome
         * @return this builder
         */
        public Builder outcome(EnforcementResult.Outcome outcome) {
            this.outcome = Objects.requireNonNull(outcome, "outcome must not be null");
            return this;
        }

        /**
         * Sets why nothing could be inferred.
         *
         * @param reason the reason, or {@code null} for none
         * @return this builder
         */
        public Builder reason(String reason) {
            this.reason = reason;
            return this;
        }

        /**
         * Sets why no decision could be obtained.
         *
         * @param failure the failure, or {@code null} for none
         * @return this builder
         */
        public Builder failure(Throwable failure) {
            this.failure = failure;
            return this;
        }

        /**
         * Sets how long the enforcement took.
         *
         * @param duration the duration
         * @return this builder
         */
        public Builder duration(Duration duration) {
            this.duration = Objects.requireNonNull(duration, "duration must not be null");
            return this;
        }

        /**
         * Sets when the enforcement completed.
         *
         * @param time the time
         * @return this builder
         */
        public Builder time(Instant time) {
            this.time = Objects.requireNonNull(time, "time must not be null");
            return this;
        }

        /**
         * Builds the event.
         *
         * @return the event
         * @throws NullPointerException if a required value is missing
         */
        public EnforcementCompleted build() {
            return new EnforcementCompleted(this);
        }
    }
}
