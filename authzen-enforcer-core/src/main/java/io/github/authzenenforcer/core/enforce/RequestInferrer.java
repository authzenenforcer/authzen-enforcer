package io.github.authzenenforcer.core.enforce;

import io.github.authzenenforcer.core.internal.enforce.RoutePattern;
import io.github.authzenenforcer.core.internal.enforce.RouteResourceInferrer;
import io.github.authzenenforcer.core.internal.enforce.RouteValues;
import io.github.authzenenforcer.core.internal.text.LogText;
import io.github.authzenenforcer.core.model.Action;
import io.github.authzenenforcer.core.model.Context;
import io.github.authzenenforcer.core.model.EvaluationRequest;
import io.github.authzenenforcer.core.model.Resource;
import io.github.authzenenforcer.core.model.Subject;

import java.lang.System.Logger.Level;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Turns a request into an AuthZEN evaluation request.
 *
 * <p>Each value comes from the first of these that has it:
 * <ol>
 *   <li>the explicit values of the endpoint, passed as a {@link PermissionSpec};</li>
 *   <li>the {@link RouteOverrides} configured for the route;</li>
 *   <li>inference: the {@link ActionMapper} for the action, the {@link ResourceInferrer} for the
 *       resource, the {@link SubjectResolver} for the subject.</li>
 * </ol>
 * An explicit resource type replaces only the type of the inferred resource, and an explicit id
 * only its id, on a collection route as on any other: with an explicit type {@code folder},
 * {@code GET /documents} is a {@code list} of {@code {type: "folder", id: "documents"}}. Whether
 * the resource is a collection, and so the action, and its enclosing resources still come from the
 * route. With both a type and an id, a route that cannot be inferred from is not refused: the
 * explicit resource is used as a single resource. On every other route, a
 * path variable that is invalid, such as one that is too long, is refused even if the explicit
 * values replace it. The properties of the inferred resource, such as
 * {@code parent} and {@code ancestors}, stay when an explicit type or id replaces its type or id;
 * an explicit resource property replaces only the property with the same name. The context holds
 * the members of the spec and the override; nothing is added by default.
 *
 * <p>Values of a route override that name a {@linkplain RouteOverrides path variable} are replaced by
 * its value in the request. Every path variable of such a request must be one that is accepted as an
 * id: not empty, without control characters, and no longer than the
 * {@linkplain ResourceInferrer.Builder#maxIdLength(int) limit} of the resource inferrer, or
 * {@value ResourceInferrer.Builder#DEFAULT_MAX_ID_LENGTH} characters with an own implementation of
 * {@link ResourceInferrer}. Values of the endpoint are used as they are.
 *
 * <p>A request is {@linkplain Inference.Kind#NOT_ENFORCED not enforced} if the action mapper
 * exempts its method and no action is set explicitly. An anonymous caller is
 * {@linkplain Inference.Kind#UNAUTHENTICATED unauthenticated} unless an
 * {@linkplain Builder#anonymousSubject(Subject) anonymous subject} is configured. Whatever cannot be
 * inferred safely is {@linkplain Inference.Kind#REFUSED refused}; a refusal caused by the endpoint's
 * configuration is logged as a warning once per reason, one caused by the request's input at debug
 * level. {@link #check(String, String, PermissionSpec)} finds misconfigured routes at startup.
 *
 * <p>Instances are immutable and thread-safe.
 */
public final class RequestInferrer {

    private static final System.Logger LOGGER = System.getLogger(RequestInferrer.class.getName());
    // Misconfiguration reasons name routes and claim names, never request input such as the method,
    // so there are only as many as there are routes; the cap only guards against a custom inferrer
    private static final int MAX_WARNED = 1000;

    private final ActionMapper actionMapper;
    private final ResourceInferrer resourceInferrer;
    private final SubjectResolver subjectResolver;
    private final RouteOverrides overrides;
    private final Subject anonymousSubject;
    private final Set<String> warned = ConcurrentHashMap.newKeySet();

    private RequestInferrer(Builder builder) {
        this.actionMapper = builder.actionMapper;
        this.resourceInferrer = builder.resourceInferrer;
        this.subjectResolver = builder.subjectResolver;
        this.overrides = builder.overrides;
        this.anonymousSubject = builder.anonymousSubject;
    }

    /**
     * Returns an inferrer with the default components and no overrides.
     *
     * @return the inferrer
     */
    public static RequestInferrer defaults() {
        return builder().build();
    }

    /**
     * Returns a new builder with the default components.
     *
     * @return the builder
     */
    public static Builder builder() {
        return new Builder();
    }

    /**
     * Infers the evaluation request for a request.
     *
     * @param request the request
     * @param spec    the explicit values of the endpoint
     * @return the inference; never throws for a request that cannot be inferred
     */
    public Inference infer(RequestDescription request, PermissionSpec spec) {
        Objects.requireNonNull(request, "request must not be null");
        Objects.requireNonNull(spec, "spec must not be null");
        String method = request.getMethod();
        PermissionSpec override = overrides.forRoute(method, request.getRoutePattern());
        // The action is never taken from a path variable
        if (spec.getAction().or(override::getAction).isEmpty() && !actionMapper.enforces(method)) {
            return Inference.notEnforced();
        }
        Optional<Map<String, Object>> claims = request.getClaims();
        if (claims.isEmpty() && anonymousSubject == null) {
            return Inference.unauthenticated();
        }
        try {
            PermissionSpec explicit = spec.orElse(RouteValues.resolve(override, request, maxIdLength()));
            InferredResource inferred = resource(request, explicit);
            String action = explicit.getAction()
                    .or(() -> actionMapper.action(method, inferred.isCollection()))
                    // The caller chooses the method, so an unknown one is invalid input
                    .orElseThrow(() -> new InferenceException(noAction(method, request.getRoutePattern()), false));
            Subject subject = claims.isPresent() ? subjectResolver.resolve(claims.get()) : anonymousSubject;
            Optional<String> subjectType = explicit.getSubjectType();
            if (subjectType.isPresent()) {
                subject = Subject.builder()
                        .type(subjectType.get())
                        .id(subject.getId())
                        .properties(subject.getProperties())
                        .build();
            }
            EvaluationRequest.Builder evaluation = EvaluationRequest.builder()
                    .subject(subject)
                    .action(Action.of(action))
                    .resource(inferred.getResource());
            if (!explicit.getContext().isEmpty()) {
                evaluation.context(Context.of(explicit.getContext()));
            }
            LOGGER.log(Level.DEBUG, () -> "Inferred action " + LogText.of(action) + " on a "
                    + LogText.of(inferred.getResource().getType()) + " for " + LogText.of(method) + " "
                    + LogText.of(request.getRoutePattern()));
            return Inference.evaluate(evaluation.build(), explicit.getResourceProperties().keySet());
        } catch (InferenceException e) {
            log(e);
            return Inference.refused(e);
        }
    }

    private int maxIdLength() {
        return resourceInferrer instanceof RouteResourceInferrer routes
                ? routes.getMaxIdLength()
                : ResourceInferrer.Builder.DEFAULT_MAX_ID_LENGTH;
    }

    // The subject of a permission check, from the same resolver and anonymous subject as a route; empty
    // for an anonymous caller without an anonymous subject. Throws what the resolver throws.
    Optional<Subject> subject(Optional<Map<String, Object>> claims) {
        if (claims.isEmpty()) {
            return Optional.ofNullable(anonymousSubject);
        }
        return Optional.of(Objects.requireNonNull(subjectResolver.resolve(claims.get()),
                "the subject resolver returned no subject"));
    }

    // Logs a permission check that the subject resolver refused, as for a route
    void refused(InferenceException e) {
        log(e);
    }

    /**
     * Checks, before any request arrives, whether requests to a route can be inferred. Framework
     * integrations call this at startup for every protected route and log what it returns. It
     * finds problems of the route itself; invalid input of a request, such as an empty path
     * variable, and claims without a subject id only show at request time. It is the
     * {@linkplain RoutePreview#getReason() reason} of the {@linkplain #preview(String, String, PermissionSpec)
     * preview} of the route.
     *
     * @param method       the HTTP method
     * @param routePattern the route pattern
     * @param spec         the explicit values of the endpoint
     * @return why requests to the route will be refused, or empty if they can be inferred
     */
    public Optional<String> check(String method, String routePattern, PermissionSpec spec) {
        return preview(method, routePattern, spec).getReason();
    }

    /**
     * Tells, before any request arrives, what requests to a route will be inferred to: whether
     * they are {@linkplain RoutePreview.Kind#NOT_ENFORCED let through without asking the PDP},
     * {@linkplain RoutePreview.Kind#REFUSED denied} and why, or the action and the resource that
     * the PDP is asked about. Path variables stand in the resource as placeholders, such as
     * <code>&#123;id&#125;</code>; the subject, which depends on the caller, is not part of it. Framework
     * integrations can call this at startup for every protected route, as for
     * {@link #check(String, String, PermissionSpec)}, and development tools can show it.
     *
     * <p>Like {@code check}, it finds problems of the route itself, not invalid input of a request.
     * Explicit values that depend on the request are not known before it: pass only the ones
     * that do not in {@code spec}; route overrides apply as for a request, with the path variables
     * they name as placeholders.
     *
     * @param method       the HTTP method
     * @param routePattern the route pattern
     * @param spec         the explicit values of the endpoint that do not depend on the request
     * @return the preview
     */
    public RoutePreview preview(String method, String routePattern, PermissionSpec spec) {
        Objects.requireNonNull(method, "method must not be null");
        Objects.requireNonNull(routePattern, "routePattern must not be null");
        Objects.requireNonNull(spec, "spec must not be null");
        PermissionSpec explicit = spec.orElse(overrides.forRoute(method, routePattern));
        if (explicit.getAction().isEmpty() && !actionMapper.enforces(method)) {
            return RoutePreview.notEnforced();
        }
        try {
            if (explicit.getResourceType().isEmpty() || explicit.getResourceId().isEmpty()) {
                resourceInferrer.check(method, routePattern, explicit.getAction().isPresent());
            }
            if (explicit.getAction().isEmpty() && actionMapper.action(method, false).isEmpty()
                    && actionMapper.action(method, true).isEmpty()) {
                return RoutePreview.refused(noAction(method, routePattern));
            }
        } catch (InferenceException e) {
            return RoutePreview.refused(e.getMessage());
        }
        return withPlaceholders(method, routePattern, explicit);
    }

    // The request that the route stands for, with each path variable as its placeholder
    private RoutePreview withPlaceholders(String method, String routePattern, PermissionSpec explicit) {
        RequestDescription.Builder request = RequestDescription.builder().method(method).routePattern(routePattern);
        List<RoutePattern.Segment> segments;
        try {
            segments = RoutePattern.parse(routePattern);
        } catch (InferenceException e) {
            // Only a route whose resource is explicit gets here; nothing of it is inferred
            segments = List.of();
        }
        for (RoutePattern.Segment segment : segments) {
            if (segment instanceof RoutePattern.Variable variable) {
                request.pathVariable(variable.name(), "{" + variable.name() + "}");
            }
        }
        InferredResource inferred;
        try {
            inferred = resource(request.build(), explicit);
        } catch (RuntimeException e) {
            // The route passed its check, so the resource inferrer refuses the placeholders, as one
            // that only accepts UUIDs does, or fails on a request without claims; requests with
            // valid values are asked about
            return RoutePreview.evaluateUnknownResource(explicit.getAction());
        }
        Optional<String> action = explicit.getAction().or(() -> actionMapper.action(method, inferred.isCollection()));
        if (action.isEmpty()) {
            // The mapper only has an action for the other shape, so every request is refused
            return RoutePreview.refused(noAction(method, routePattern));
        }
        return RoutePreview.evaluate(action.get(), inferred.getResource(), inferred.isCollection(),
                ancestors(inferred.getResource()));
    }

    private static List<Resource> ancestors(Resource resource) {
        if (!(resource.getProperties().get("ancestors") instanceof List<?> values)) {
            return List.of();
        }
        List<Resource> ancestors = new ArrayList<>();
        for (Object value : values) {
            if (!(value instanceof Map<?, ?> ancestor) || !(ancestor.get("type") instanceof String type)
                    || !(ancestor.get("id") instanceof String id)) {
                // Not the shape that the inference gives, so an explicit value of the property
                return List.of();
            }
            ancestors.add(Resource.of(type, id));
        }
        return ancestors;
    }

    private static String noAction(String method, String routePattern) {
        return "No action is known for method " + LogText.of(method) + " of route " + LogText.of(routePattern)
                + "; set the action explicitly or map the method";
    }

    // Each explicit property replaces only the inferred property with the same name
    private InferredResource resource(RequestDescription request, PermissionSpec explicit) {
        InferredResource inferred = typeAndId(request, explicit);
        Map<String, Object> explicitProperties = explicit.getResourceProperties();
        if (explicitProperties.isEmpty()) {
            return inferred;
        }
        Resource resource = inferred.getResource();
        Map<String, Object> properties = new LinkedHashMap<>(resource.getProperties());
        properties.putAll(explicitProperties);
        Resource replaced = Resource.builder()
                .type(resource.getType())
                .id(resource.getId())
                .properties(properties)
                .build();
        return inferred.isCollection() ? InferredResource.collection(replaced) : InferredResource.single(replaced);
    }

    // An explicit type or id replaces only that part; the route still tells whether the resource is
    // a collection, which the action is inferred from, and its enclosing resources
    private InferredResource typeAndId(RequestDescription request, PermissionSpec explicit) {
        Optional<String> type = explicit.getResourceType();
        Optional<String> id = explicit.getResourceId();
        boolean actionGiven = explicit.getAction().isPresent();
        if (type.isEmpty() && id.isEmpty()) {
            return resourceInferrer.infer(request, actionGiven);
        }
        InferredResource inferred;
        try {
            inferred = resourceInferrer.infer(request, actionGiven);
        } catch (InferenceException e) {
            // Nothing of the resource needs inferring from a route that cannot be inferred from. An
            // invalid path variable is the caller's input, which must not choose another request
            if (type.isEmpty() || id.isEmpty() || !e.isMisconfiguration()) {
                throw e;
            }
            return InferredResource.single(Resource.of(type.get(), id.get()));
        }
        Resource resource = inferred.getResource();
        Resource replaced = Resource.builder()
                .type(type.orElse(resource.getType()))
                .id(id.orElse(resource.getId()))
                .properties(resource.getProperties())
                .build();
        return inferred.isCollection() ? InferredResource.collection(replaced) : InferredResource.single(replaced);
    }

    private void log(InferenceException e) {
        if (!e.isMisconfiguration()) {
            LOGGER.log(Level.DEBUG, () -> "Denied without asking the PDP: " + e.getMessage());
        } else if (warned.size() < MAX_WARNED && warned.add(e.getMessage())) {
            LOGGER.log(Level.WARNING, "Denied without asking the PDP: " + e.getMessage()
                    + " (logged once; later occurrences at debug level)");
        } else {
            LOGGER.log(Level.DEBUG, () -> "Denied without asking the PDP: " + e.getMessage());
        }
    }

    @Override
    public String toString() {
        return "RequestInferrer{actionMapper=" + actionMapper + ", resourceInferrer=" + resourceInferrer
                + ", subjectResolver=" + subjectResolver + ", overrides=" + overrides
                + ", anonymousSubject=" + (anonymousSubject != null) + "}";
    }

    /**
     * Builder for {@link RequestInferrer}, starting from the default components. Not thread-safe.
     */
    public static final class Builder {

        private ActionMapper actionMapper = ActionMapper.defaults();
        private ResourceInferrer resourceInferrer = ResourceInferrer.defaults();
        private SubjectResolver subjectResolver = SubjectResolver.claims().build();
        private RouteOverrides overrides = RouteOverrides.none();
        private Subject anonymousSubject;

        private Builder() {
        }

        /**
         * Sets how the action is inferred. Defaults to {@link ActionMapper#defaults()}.
         *
         * @param actionMapper the mapper
         * @return this builder
         */
        public Builder actionMapper(ActionMapper actionMapper) {
            this.actionMapper = Objects.requireNonNull(actionMapper, "actionMapper must not be null");
            return this;
        }

        /**
         * Sets how the resource is inferred. Defaults to {@link ResourceInferrer#defaults()}.
         *
         * @param resourceInferrer the inferrer
         * @return this builder
         */
        public Builder resourceInferrer(ResourceInferrer resourceInferrer) {
            this.resourceInferrer = Objects.requireNonNull(resourceInferrer, "resourceInferrer must not be null");
            return this;
        }

        /**
         * Sets how the subject is inferred. Defaults to {@code SubjectResolver.claims().build()}.
         *
         * @param subjectResolver the resolver
         * @return this builder
         */
        public Builder subjectResolver(SubjectResolver subjectResolver) {
            this.subjectResolver = Objects.requireNonNull(subjectResolver, "subjectResolver must not be null");
            return this;
        }

        /**
         * Sets the values configured per route.
         *
         * @param overrides the overrides
         * @return this builder
         */
        public Builder overrides(RouteOverrides overrides) {
            this.overrides = Objects.requireNonNull(overrides, "overrides must not be null");
            return this;
        }

        /**
         * Asks the PDP about anonymous callers as this subject, instead of denying them without
         * asking. Not set by default.
         *
         * @param anonymousSubject the subject, such as {@code Subject.of("anonymous", "anonymous")}
         * @return this builder
         */
        public Builder anonymousSubject(Subject anonymousSubject) {
            this.anonymousSubject = Objects.requireNonNull(anonymousSubject, "anonymousSubject must not be null");
            return this;
        }

        /**
         * Builds the inferrer.
         *
         * @return the inferrer
         */
        public RequestInferrer build() {
            return new RequestInferrer(this);
        }
    }
}
