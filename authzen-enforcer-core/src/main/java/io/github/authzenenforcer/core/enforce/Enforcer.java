package io.github.authzenenforcer.core.enforce;

import io.github.authzenenforcer.core.AuthZenException;
import io.github.authzenenforcer.core.PdpCommunicationException;
import io.github.authzenenforcer.core.PdpProtocolException;
import io.github.authzenenforcer.core.client.AuthZenClient;
import io.github.authzenenforcer.core.event.EnforcementCompleted;
import io.github.authzenenforcer.core.event.EventContent;
import io.github.authzenenforcer.core.event.ListenerDrops;
import io.github.authzenenforcer.core.internal.client.CallResult;
import io.github.authzenenforcer.core.internal.concurrent.Timeouts;
import io.github.authzenenforcer.core.internal.event.EventDispatcher;
import io.github.authzenenforcer.core.internal.text.LogText;
import io.github.authzenenforcer.core.model.Action;
import io.github.authzenenforcer.core.model.EvaluationItem;
import io.github.authzenenforcer.core.model.EvaluationRequest;
import io.github.authzenenforcer.core.model.EvaluationResponse;
import io.github.authzenenforcer.core.model.EvaluationsRequest;
import io.github.authzenenforcer.core.model.EvaluationsResponse;
import io.github.authzenenforcer.core.model.EvaluationsSemantic;
import io.github.authzenenforcer.core.model.Resource;
import io.github.authzenenforcer.core.model.Subject;
import io.github.authzenenforcer.core.spi.PepListener;

import java.lang.System.Logger.Level;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Decides whether a request may proceed: infers its evaluation request with a
 * {@link RequestInferrer}, asks the PDP through an {@link AuthZenClient} and applies an
 * {@link EnforcementPolicy}.
 *
 * <pre>{@code
 * Enforcer enforcer = Enforcer.builder(client).build();
 * EnforcementResult result = enforcer.enforce(request, PermissionSpec.none());
 * if (!result.isAllowed()) {
 *     response.sendError(result.getStatus().getAsInt());
 * }
 * }</pre>
 *
 * <p>A framework whose security model checks named permissions rather than routes decides about a
 * {@link PermissionRequest} instead, with {@link #enforce(PermissionRequest)}: the resource and
 * the actions are given, and only the subject is inferred.
 *
 * <p>The enforcer fails closed. It never throws for a request that cannot be decided: a request
 * that cannot be inferred is {@linkplain EnforcementResult.Outcome#REFUSED refused}, an anonymous
 * caller is {@linkplain EnforcementResult.Outcome#UNAUTHENTICATED unauthenticated}, and a request
 * without a decision, whether the PDP failed or an inference component threw, has
 * {@linkplain EnforcementResult.Outcome#FAILED failed}; none of them is let through. Only a
 * {@linkplain EnforcementPolicy.Builder#failOpen(boolean) fail-open policy} lets a request through
 * whose call to the PDP failed because the PDP could not be reached in time.
 *
 * <p>With a {@linkplain Builder#resourcePropertyLoader resource property loader}, the enforcer
 * loads the properties of the resource before it asks the PDP, and only for requests it asks
 * about. A resource that the loader does not find is denied with
 * {@value EnforcementResult#FORBIDDEN} as {@linkplain EnforcementResult.Outcome#REFUSED refused}, like
 * a denial of the PDP; a loader that fails or does not answer in time fails the request, which is
 * never let through then, even by a fail-open policy.
 *
 * <p>A caller that gives up stops the call to the PDP: cancelling the stage of
 * {@link #enforceAsync}, or interrupting the thread that waits in {@link #enforce}, aborts the
 * exchange as described in {@link AuthZenClient#evaluateAsync}. Such a request gets no result;
 * the caller gets a {@link CancellationException} and must not let it through.
 *
 * <p>Instances are thread-safe and meant to be long-lived: create one per client and share it.
 */
public final class Enforcer {

    private static final System.Logger LOGGER = System.getLogger(Enforcer.class.getName());

    private static final String NOT_FOUND = "The resource property loader found no such resource";
    // A wait whose deadline fits into nanoTime arithmetic
    private static final long MAX_TIMEOUT_NANOS = Long.MAX_VALUE / 2;
    // Causes named in the log of a request without a decision
    private static final int MAX_CAUSES = 5;

    private final AuthZenClient client;
    private final RequestInferrer inferrer;
    private final EnforcementPolicy policy;
    private final ResourcePropertyLoader loader;
    private final long loadTimeoutNanos;
    private final EventDispatcher events;
    private final EventDispatcher.Throttle failOpenWarnings = new EventDispatcher.Throttle(System::nanoTime);
    private final EventDispatcher.Throttle componentWarnings = new EventDispatcher.Throttle(System::nanoTime);
    private final EventDispatcher.Throttle failedWarnings = new EventDispatcher.Throttle(System::nanoTime);

    private Enforcer(Builder builder) {
        this.client = builder.client;
        this.inferrer = builder.inferrer;
        this.policy = builder.policy;
        this.loader = builder.loader;
        this.loadTimeoutNanos = nanos(builder.loadTimeout);
        this.events = EventDispatcher.create(builder.listeners, builder.listenerExecutor,
                AuthZenClient.Builder.DEFAULT_LISTENER_QUEUE_CAPACITY,
                AuthZenClient.Builder.DEFAULT_LISTENER_QUEUE_MAX_BYTES, EventContent.defaults());
        if (policy.isFailOpen()) {
            LOGGER.log(Level.WARNING, "Fail-open is enabled: requests are let through without a decision"
                    + " whenever the PDP gives none");
        }
    }

    /**
     * Returns a new builder.
     *
     * @param client the client that asks the PDP
     * @return the builder
     */
    public static Builder builder(AuthZenClient client) {
        return new Builder(Objects.requireNonNull(client, "client must not be null"));
    }

    /**
     * Decides about a request, waiting for the PDP if it has to be asked.
     *
     * @param request the request
     * @param spec    the explicit values of the endpoint
     * @return the result
     * @throws CancellationException if the thread was interrupted while it waited for the PDP; the
     *                               interrupt flag stays set and the call to the PDP is stopped
     */
    public EnforcementResult enforce(RequestDescription request, PermissionSpec spec) {
        long start = System.nanoTime();
        Inferred inferred = infer(request, spec);
        Origin origin = route(request);
        if (inferred.result == null && loader != null) {
            inferred = loadAndWait(request, start, inferred);
        }
        if (inferred.result != null) {
            return publish(origin, start, inferred.result);
        }
        EvaluationRequest evaluation = inferred.evaluation;
        CompletableFuture<EvaluationResponse> call;
        try {
            call = call(evaluation);
        } catch (RuntimeException e) {
            return publish(origin, start, failed(evaluation, e));
        }
        try {
            return publish(origin, start, decided(evaluation, call.get(), null));
        } catch (InterruptedException e) {
            call.cancel(true);
            Thread.currentThread().interrupt();
            publishCancelled(origin, start);
            CancellationException cancelled = new CancellationException("Interrupted while waiting for the PDP");
            cancelled.initCause(e);
            throw cancelled;
        } catch (ExecutionException | CancellationException e) {
            // A cancel that did not come from this caller is a failure like any other
            return publish(origin, start, decided(evaluation, null, e));
        }
    }

    /**
     * Decides about a request without blocking.
     *
     * <p>The stage cannot be completed by its holder. Cancelling it, or the future that
     * {@code toCompletableFuture()} returns, stops the loading of resource properties and the call
     * to the PDP, as described in {@link AuthZenClient#evaluateAsync}; reactive libraries cancel it
     * that way when their subscriber cancels.
     *
     * @param request the request
     * @param spec    the explicit values of the endpoint
     * @return a stage completed with the result, never exceptionally unless it was cancelled
     */
    public CompletionStage<EnforcementResult> enforceAsync(RequestDescription request, PermissionSpec spec) {
        long start = System.nanoTime();
        Inferred inferred = infer(request, spec);
        Origin origin = route(request);
        // The step in progress: loading the resource properties or calling the PDP
        AtomicReference<CompletableFuture<?>> step = new AtomicReference<>();
        CallResult.Completer<EnforcementResult> completer = CallResult.create(() -> {
            CompletableFuture<?> current = step.get();
            if (current != null) {
                current.cancel(true);
            }
        });
        CallResult<EnforcementResult> result = completer.result();
        if (inferred.result != null) {
            completer.succeed(publish(origin, start, inferred.result));
            return result;
        }
        if (loader == null) {
            send(origin, start, inferred.evaluation, step, completer);
            return result;
        }
        CompletableFuture<LoadedProperties> load;
        try {
            load = startLoad(inferred.evaluation, request);
        } catch (RuntimeException e) {
            completer.succeed(publish(origin, start, loadFailed(inferred.evaluation, e)));
            return result;
        }
        step.set(load);
        // A cancel before the line above found nothing to stop
        if (result.isCancelled()) {
            load.cancel(true);
        }
        // The timeout completes a copy, so that the loader's stage is only ever cancelled, and it is
        // handled off the JDK's delay thread, so that neither the caller nor the PDP call runs there
        CompletableFuture<LoadedProperties> timed;
        try {
            timed = Timeouts.within(load, loadTimeoutNanos, TimeUnit.NANOSECONDS);
        } catch (RuntimeException e) {
            // A faulty future of the loader; the result must still complete
            load.cancel(true);
            completer.succeed(publish(origin, start, loadFailed(inferred.evaluation, e)));
            return result;
        }
        Inferred before = inferred;
        timed.whenComplete((loaded, error) -> {
            if (result.isCancelled()) {
                publishCancelled(origin, start);
                return;
            }
            Inferred after = loaded(before, loaded, error);
            if (after.result == null) {
                send(origin, start, after.evaluation, step, completer);
            } else if (completer.succeed(after.result)) {
                publish(origin, start, after.result);
            } else {
                publishCancelled(origin, start);
            }
        });
        return result;
    }

    /**
     * Decides about a permission check without a route, waiting for the PDP if it has to be asked.
     *
     * <p>The subject comes from the claims as for a route: from the inferrer's
     * {@link SubjectResolver}, or its anonymous subject for a caller without claims. An anonymous
     * caller without an anonymous subject is
     * {@linkplain EnforcementResult.Outcome#UNAUTHENTICATED unauthenticated}, and claims that the
     * resolver refuses are {@linkplain EnforcementResult.Outcome#REFUSED refused}; the PDP is not
     * asked about either. The route-based parts of the inferrer, the resource property loader and
     * the route overrides do not take part.
     *
     * <p>One action is asked about with an Access Evaluation request. Several actions are asked about
     * with one Access Evaluations request with the {@code deny_on_first_deny} semantic, and the check
     * is {@linkplain EnforcementResult.Outcome#PERMITTED permitted} only if the PDP permits every one
     * of them. The result reports the evaluation that decided: the first one denied, or the last one
     * when all are permitted; without a decision, the first one. The {@link EnforcementPolicy}
     * applies as for a route, and listeners get an {@link EnforcementCompleted} event of kind
     * {@link EnforcementCompleted.Kind#PERMISSION}.
     *
     * @param request the permission check
     * @return the result
     * @throws CancellationException if the thread was interrupted while it waited for the PDP; the
     *                               interrupt flag stays set and the call to the PDP is stopped
     */
    public EnforcementResult enforce(PermissionRequest request) {
        CallResult<EnforcementResult> result = check(request);
        try {
            return result.get();
        } catch (InterruptedException e) {
            result.cancel(true);
            Thread.currentThread().interrupt();
            CancellationException cancelled = new CancellationException("Interrupted while waiting for the PDP");
            cancelled.initCause(e);
            throw cancelled;
        } catch (ExecutionException e) {
            // The result never completes exceptionally; should it ever, the check is not let through
            return EnforcementResult.failed(null, asAuthZenException(e), policy.getErrorStatus());
        }
    }

    /**
     * Decides about a permission check without a route, without blocking; see
     * {@link #enforce(PermissionRequest)}.
     *
     * <p>The stage cannot be completed by its holder. Cancelling it, or the future that
     * {@code toCompletableFuture()} returns, stops the call to the PDP, as described in
     * {@link AuthZenClient#evaluateAsync}.
     *
     * @param request the permission check
     * @return a stage completed with the result, never exceptionally unless it was cancelled
     */
    public CompletionStage<EnforcementResult> enforceAsync(PermissionRequest request) {
        return check(request);
    }

    private CallResult<EnforcementResult> check(PermissionRequest request) {
        Objects.requireNonNull(request, "request must not be null");
        long start = System.nanoTime();
        AtomicReference<CompletableFuture<?>> step = new AtomicReference<>();
        CallResult.Completer<EnforcementResult> completer = CallResult.create(() -> {
            CompletableFuture<?> current = step.get();
            if (current != null) {
                current.cancel(true);
            }
        });
        CallResult<EnforcementResult> result = completer.result();
        Subject subject;
        try {
            Optional<Subject> resolved = inferrer.subject(request.getClaims());
            if (resolved.isEmpty()) {
                completer.succeed(publish(PERMISSION, start, EnforcementResult.unauthenticated()));
                return result;
            }
            subject = resolved.get();
        } catch (InferenceException e) {
            inferrer.refused(e);
            completer.succeed(publish(PERMISSION, start, EnforcementResult.refused(e.getMessage())));
            return result;
        } catch (RuntimeException e) {
            completer.succeed(publish(PERMISSION, start, componentFailed(e)));
            return result;
        }
        List<EvaluationRequest> evaluations = new ArrayList<>();
        for (String action : request.getActions()) {
            evaluations.add(EvaluationRequest.of(subject, Action.of(action), request.getResource()));
        }
        if (evaluations.size() == 1) {
            send(PERMISSION, start, evaluations.get(0), step, completer);
        } else {
            sendAll(start, subject, request, evaluations, step, completer);
        }
        return result;
    }

    // One Access Evaluations request: the subject and the resource as defaults, one item per action
    private void sendAll(long start, Subject subject, PermissionRequest request, List<EvaluationRequest> evaluations,
            AtomicReference<CompletableFuture<?>> step, CallResult.Completer<EnforcementResult> completer) {
        CallResult<EnforcementResult> result = completer.result();
        EvaluationsRequest.Builder batch = EvaluationsRequest.builder()
                .subject(subject)
                .resource(request.getResource())
                .semantic(EvaluationsSemantic.DENY_ON_FIRST_DENY);
        for (String action : request.getActions()) {
            batch.evaluation(EvaluationItem.builder().action(Action.of(action)).build());
        }
        CompletableFuture<EvaluationsResponse> call;
        try {
            call = callAll(batch.build());
        } catch (RuntimeException e) {
            completer.succeed(publish(PERMISSION, start, failed(evaluations.get(0), e)));
            return;
        }
        step.set(call);
        // A cancel before the line above found no call to stop
        if (result.isCancelled()) {
            call.cancel(true);
        }
        call.whenComplete((response, error) -> {
            EnforcementResult outcome = decidedAll(evaluations, response, error);
            if (completer.succeed(outcome)) {
                logPermittedBefore(evaluations, outcome);
                publish(PERMISSION, start, outcome);
            } else {
                publishCancelled(PERMISSION, start);
            }
        });
    }

    private CompletableFuture<EvaluationsResponse> callAll(EvaluationsRequest batch) {
        CompletionStage<EvaluationsResponse> stage = Objects.requireNonNull(client.evaluationsAsync(batch),
                "the client returned no stage");
        return Objects.requireNonNull(stage.toCompletableFuture(), "the client's stage returned no future");
    }

    // Never throws. Permitted only if every item is; a response that stops without a deny, or that
    // answers another number of items, has no decision
    private EnforcementResult decidedAll(List<EvaluationRequest> evaluations, EvaluationsResponse response,
            Throwable error) {
        EvaluationRequest first = evaluations.get(0);
        try {
            if (error != null) {
                return failed(first, error);
            }
            if (response == null) {
                return failed(first, new PdpProtocolException("The client completed the evaluations without a response"));
            }
            if (response.getRequested() != evaluations.size()) {
                return failed(first, new PdpProtocolException("The client answered " + response.getRequested()
                        + " evaluations for " + evaluations.size() + " requested"));
            }
            for (int i = 0; i < evaluations.size(); i++) {
                Optional<EvaluationResponse> item = response.get(i);
                if (item.isEmpty()) {
                    return failed(first, new PdpProtocolException("Evaluations response stopped at item " + i
                            + " without a deny"));
                }
                if (!item.get().getDecision()) {
                    return EnforcementResult.decided(evaluations.get(i), item.get());
                }
            }
            int last = evaluations.size() - 1;
            return EnforcementResult.decided(evaluations.get(last), response.get(last).orElseThrow());
        } catch (RuntimeException | Error e) {
            return EnforcementResult.failed(first, asAuthZenException(e), policy.getErrorStatus());
        }
    }

    private void send(Origin origin, long start, EvaluationRequest evaluation,
            AtomicReference<CompletableFuture<?>> step, CallResult.Completer<EnforcementResult> completer) {
        CallResult<EnforcementResult> result = completer.result();
        CompletableFuture<EvaluationResponse> call;
        try {
            call = call(evaluation);
        } catch (RuntimeException e) {
            completer.succeed(publish(origin, start, failed(evaluation, e)));
            return;
        }
        step.set(call);
        // A cancel before the line above found no call to stop
        if (result.isCancelled()) {
            call.cancel(true);
        }
        call.whenComplete((response, error) -> {
            EnforcementResult outcome = decided(evaluation, response, error);
            if (completer.succeed(outcome)) {
                publish(origin, start, outcome);
            } else {
                publishCancelled(origin, start);
            }
        });
    }

    // Waits for the loader's stage at most for the timeout; a loadAsync that blocks before it
    // returns the stage cannot be stopped
    private Inferred loadAndWait(RequestDescription request, long start, Inferred inferred) {
        CompletableFuture<LoadedProperties> load;
        try {
            load = startLoad(inferred.evaluation, request);
        } catch (RuntimeException e) {
            return new Inferred(null, loadFailed(inferred.evaluation, e));
        }
        try {
            return loaded(inferred, load.get(loadTimeoutNanos, TimeUnit.NANOSECONDS), null);
        } catch (InterruptedException e) {
            load.cancel(true);
            Thread.currentThread().interrupt();
            publishCancelled(route(request), start);
            CancellationException cancelled = new CancellationException(
                    "Interrupted while waiting for the resource properties");
            cancelled.initCause(e);
            throw cancelled;
        } catch (TimeoutException e) {
            load.cancel(true);
            return loaded(inferred, null, e);
        } catch (ExecutionException | CancellationException e) {
            return loaded(inferred, null, e);
        }
    }

    private CompletableFuture<LoadedProperties> startLoad(EvaluationRequest evaluation, RequestDescription request) {
        CompletionStage<LoadedProperties> stage = Objects.requireNonNull(loader.loadAsync(evaluation, request),
                "the resource property loader returned no stage");
        return Objects.requireNonNull(stage.toCompletableFuture(),
                "the resource property loader's stage returned no future");
    }

    // Never throws, so that an asynchronous result always completes
    private Inferred loaded(Inferred inferred, LoadedProperties loaded, Throwable error) {
        EvaluationRequest evaluation = inferred.evaluation;
        try {
            if (error != null) {
                return new Inferred(null, loadFailed(evaluation, error));
            }
            if (loaded == null) {
                return new Inferred(null, loadFailed(evaluation,
                        new NullPointerException("the resource property loader gave no result")));
            }
            if (!loaded.isFound()) {
                // The status of a denial, so that it does not tell callers which resources exist
                LOGGER.log(Level.DEBUG, () -> "Denied without asking the PDP: the resource property loader found no "
                        + LogText.of(evaluation.getResource().getType()));
                return new Inferred(null, EnforcementResult.refused(NOT_FOUND));
            }
            if (loaded.getProperties().isEmpty()) {
                return inferred;
            }
            return new Inferred(withProperties(evaluation, loaded.getProperties(), inferred.explicitResourceProperties),
                    inferred.explicitResourceProperties);
        } catch (RuntimeException | Error e) {
            return new Inferred(null, loadFailed(evaluation, e));
        }
    }

    // Loaded properties replace inferred ones, but not those that the endpoint sets explicitly
    private static EvaluationRequest withProperties(EvaluationRequest evaluation, Map<String, Object> loaded,
            Set<String> explicit) {
        Resource resource = evaluation.getResource();
        Map<String, Object> properties = new LinkedHashMap<>(resource.getProperties());
        loaded.forEach((name, value) -> {
            if (!explicit.contains(name)) {
                properties.put(name, value);
            }
        });
        EvaluationRequest.Builder replaced = EvaluationRequest.builder()
                .subject(evaluation.getSubject())
                .action(evaluation.getAction())
                .resource(Resource.builder()
                        .type(resource.getType())
                        .id(resource.getId())
                        .properties(properties)
                        .build());
        evaluation.getContext().ifPresent(replaced::context);
        return replaced.build();
    }

    // The PDP was not asked, so its availability is not the reason, and the request never fails
    // open; a loader that throws a PdpCommunicationException itself is wrapped for the same reason
    private EnforcementResult loadFailed(EvaluationRequest evaluation, Throwable error) {
        Throwable cause = unwrap(error);
        String message = cause instanceof TimeoutException
                ? "Loading the resource properties took longer than " + Duration.ofNanos(loadTimeoutNanos).toMillis()
                        + " ms"
                : "Loading the resource properties failed";
        return EnforcementResult.failed(evaluation, new AuthZenException(message, cause), policy.getErrorStatus());
    }

    private static Throwable unwrap(Throwable error) {
        return (error instanceof CompletionException || error instanceof ExecutionException) && error.getCause() != null
                ? error.getCause() : error;
    }

    /**
     * Checks, before any request arrives, whether requests to a route can be inferred; see
     * {@link RequestInferrer#check(String, String, PermissionSpec)}. Framework integrations call
     * this at startup for every protected route and log what it returns as a warning.
     *
     * @param method       the HTTP method
     * @param routePattern the route pattern
     * @param spec         the explicit values of the endpoint
     * @return why requests to the route will be refused, or empty if they can be inferred
     */
    public Optional<String> check(String method, String routePattern, PermissionSpec spec) {
        return inferrer.check(method, routePattern, spec);
    }

    /**
     * Tells, before any request arrives, what requests to a route will be inferred to; see
     * {@link RequestInferrer#preview(String, String, PermissionSpec)}. Framework integrations can call
     * this at startup for every protected route, to report the routes that are let through without
     * asking the PDP as well as the refused ones, and development tools can show it.
     *
     * @param method       the HTTP method
     * @param routePattern the route pattern
     * @param spec         the explicit values of the endpoint that do not depend on the request
     * @return the preview
     */
    public RoutePreview preview(String method, String routePattern, PermissionSpec spec) {
        return inferrer.preview(method, routePattern, spec);
    }

    /**
     * Returns how many events the listeners of this enforcer did not get because their queues
     * were full.
     *
     * @return the counts per listener and event type
     */
    public ListenerDrops listenerDrops() {
        return events.drops();
    }

    /**
     * Returns the policy.
     *
     * @return the policy
     */
    public EnforcementPolicy getPolicy() {
        return policy;
    }

    // A faulty custom component, such as a subject resolver; fail-open is for the PDP only. Its
    // message and those of its causes may hold claim values, so only their types are logged
    private EnforcementResult componentFailed(RuntimeException e) {
        if (componentWarnings.allow()) {
            LOGGER.log(Level.WARNING, "Inferring the evaluation request failed with " + e.getClass().getName()
                    + "; the request is denied (logged at most once a minute, every time at debug level)");
        }
        if (LOGGER.isLoggable(Level.DEBUG)) {
            LOGGER.log(Level.DEBUG, "Inferring the evaluation request failed: " + types(e));
        }
        return EnforcementResult.failed(null, asAuthZenException(e), policy.getErrorStatus());
    }

    private static long nanos(Duration timeout) {
        try {
            return Math.min(timeout.toNanos(), MAX_TIMEOUT_NANOS);
        } catch (ArithmeticException e) {
            return MAX_TIMEOUT_NANOS;
        }
    }

    private Inferred infer(RequestDescription request, PermissionSpec spec) {
        Objects.requireNonNull(request, "request must not be null");
        Objects.requireNonNull(spec, "spec must not be null");
        Inference inference;
        try {
            inference = inferrer.infer(request, spec);
        } catch (RuntimeException e) {
            return new Inferred(null, componentFailed(e));
        }
        switch (inference.getKind()) {
            case EVALUATE:
                return new Inferred(inference.getRequest().orElseThrow(), inference.getExplicitResourceProperties());
            case NOT_ENFORCED:
                return new Inferred(null, EnforcementResult.notEnforced());
            case UNAUTHENTICATED:
                return new Inferred(null, EnforcementResult.unauthenticated());
            default:
                return new Inferred(null, EnforcementResult.refused(inference.getReason().orElseThrow()));
        }
    }

    private CompletableFuture<EvaluationResponse> call(EvaluationRequest evaluation) {
        CompletionStage<EvaluationResponse> stage = Objects.requireNonNull(client.evaluateAsync(evaluation),
                "the client returned no stage");
        return Objects.requireNonNull(stage.toCompletableFuture(), "the client's stage returned no future");
    }

    // Never throws, so that neither caller gets an exception and an asynchronous result always completes
    private EnforcementResult decided(EvaluationRequest evaluation, EvaluationResponse response, Throwable error) {
        try {
            if (error != null) {
                return failed(evaluation, error);
            }
            if (response == null) {
                return failed(evaluation, new PdpProtocolException("The client completed the evaluation without a response"));
            }
            return EnforcementResult.decided(evaluation, response);
        } catch (RuntimeException | Error e) {
            return EnforcementResult.failed(evaluation, asAuthZenException(e), policy.getErrorStatus());
        }
    }

    private EnforcementResult failed(EvaluationRequest evaluation, Throwable error) {
        AuthZenException failure = asAuthZenException(error);
        // Only an unavailable PDP is a reason to fail open. A rejected credential, an invalid
        // response, a failure of the SDK or the integrator's code and an Error are not transient,
        // and failing open on them would let every request through
        if (!policy.isFailOpen() || !(failure instanceof PdpCommunicationException)) {
            return EnforcementResult.failed(evaluation, failure, policy.getErrorStatus());
        }
        return EnforcementResult.failedOpen(evaluation, failure);
    }

    private static AuthZenException asAuthZenException(Throwable error) {
        Throwable cause = (error instanceof CompletionException || error instanceof ExecutionException)
                && error.getCause() != null ? error.getCause() : error;
        if (cause instanceof AuthZenException authZenException) {
            return authZenException;
        }
        if (cause instanceof CancellationException) {
            return new AuthZenException("The call to the PDP was cancelled", cause);
        }
        return new AuthZenException("Enforcement failed", cause);
    }

    // Called only for a result the caller gets, so that a cancelled request is not counted as let through
    private EnforcementResult publish(Origin origin, long start, EnforcementResult result) {
        if (result.getOutcome() == EnforcementResult.Outcome.FAILED_OPEN) {
            long count = failOpenWarnings.count();
            if (failOpenWarnings.allow()) {
                LOGGER.log(Level.WARNING, "Fail-open: let a request through without a decision of the PDP ("
                        + count + " so far): " + result.getFailure().orElseThrow().getClass().getName());
            }
        }
        if (result.getOutcome() == EnforcementResult.Outcome.FAILED && result.getRequest().isPresent()) {
            warnFailed(result.getFailure().orElseThrow());
        }
        if (isDecision(result)) {
            logDecision(result.getOutcome(), result.getRequest().orElseThrow());
        }
        if (events.isActive()) {
            events.publish(event(origin, start)
                    .outcome(result.getOutcome())
                    .reason(result.getReason().orElse(null))
                    .failure(result.getFailure().orElse(null))
                    .build());
        }
        return result;
    }

    private static boolean isDecision(EnforcementResult result) {
        return result.getOutcome() == EnforcementResult.Outcome.PERMITTED
                || result.getOutcome() == EnforcementResult.Outcome.DENIED;
    }

    // The result of a check of several actions names only the evaluation that decided it; the PDP
    // permitted the ones before
    private static void logPermittedBefore(List<EvaluationRequest> evaluations, EnforcementResult result) {
        if (!isDecision(result)) {
            return;
        }
        EvaluationRequest last = result.getRequest().orElseThrow();
        for (EvaluationRequest evaluation : evaluations) {
            // The result holds one of the objects in this list, so this is the same object, not just an
            // equal one
            if (evaluation == last) {
                return;
            }
            logDecision(EnforcementResult.Outcome.PERMITTED, evaluation);
        }
    }

    // The subject, the resource id, properties and the context of the response may hold personal data.
    // A failing logger must cost neither the caller the decision nor the listeners the event
    private static void logDecision(EnforcementResult.Outcome outcome, EvaluationRequest evaluation) {
        try {
            if (LOGGER.isLoggable(Level.DEBUG)) {
                LOGGER.log(Level.DEBUG, "The PDP decided " + outcome + " for action "
                        + LogText.of(evaluation.getAction().getName()) + " on a "
                        + LogText.of(evaluation.getResource().getType()));
            }
        } catch (RuntimeException | Error e) {
            // The decision stands without its log line
        }
    }

    // Without it, a PEP that cannot reach or authenticate to the PDP denies every request silently.
    // Requests whose inference failed are warned about in infer(). The message is the SDK's own; the
    // causes, often the integrator's code such as a token source or JDK exceptions that echo PDP
    // input, are named by their types only, also at debug level
    private void warnFailed(AuthZenException failure) {
        long count = failedWarnings.count();
        if (failedWarnings.allow()) {
            LOGGER.log(Level.WARNING, "No decision of the PDP, the request is denied (" + count + " so far): "
                    + describe(failure) + " (logged at most once a minute, every time at debug level)");
        }
        if (LOGGER.isLoggable(Level.DEBUG)) {
            LOGGER.log(Level.DEBUG, "No decision of the PDP, the request is denied: " + describe(failure));
        }
    }

    // The exception may come from a custom client, so that reading it must not fail the request
    private static String describe(AuthZenException failure) {
        StringBuilder text = new StringBuilder(failure.getClass().getName());
        try {
            text.append(": ").append(LogText.of(String.valueOf(failure.getMessage())));
            appendCauseTypes(text, failure);
        } catch (RuntimeException e) {
            // Keeps what was read so far
        }
        return text.toString();
    }

    // The exception of an inference component, named with its causes by their types only
    private static String types(Throwable error) {
        StringBuilder text = new StringBuilder(error.getClass().getName());
        try {
            appendCauseTypes(text, error);
        } catch (RuntimeException e) {
            // Keeps what was read so far
        }
        return text.toString();
    }

    private static void appendCauseTypes(StringBuilder text, Throwable error) {
        Throwable cause = error.getCause();
        for (int depth = 0; cause != null && cause != error && depth < MAX_CAUSES; depth++) {
            text.append(depth == 0 ? " (caused by " : " <- ").append(cause.getClass().getName());
            cause = cause.getCause();
        }
        if (error.getCause() != null) {
            text.append(')');
        }
    }

    private void publishCancelled(Origin origin, long start) {
        if (events.isActive()) {
            events.publish(event(origin, start).build());
        }
    }

    private static EnforcementCompleted.Builder event(Origin origin, long start) {
        return origin.event()
                .duration(Duration.ofNanos(System.nanoTime() - start))
                .time(Instant.now());
    }

    private static final Origin PERMISSION = () -> EnforcementCompleted.builder()
            .kind(EnforcementCompleted.Kind.PERMISSION);

    private static Origin route(RequestDescription request) {
        return () -> EnforcementCompleted.builder()
                .method(request.getMethod())
                .routePattern(request.getRoutePattern());
    }

    // What an enforcement event describes: a route or a permission check
    @FunctionalInterface
    private interface Origin {

        EnforcementCompleted.Builder event();
    }

    @Override
    public String toString() {
        return "Enforcer{client=" + client + ", inferrer=" + inferrer + ", policy=" + policy
                + (loader != null ? ", loader=" + loader + ", loadTimeout=" + Duration.ofNanos(loadTimeoutNanos) : "")
                + "}";
    }

    /** The evaluation request to send, or the result if there is none. */
    private static final class Inferred {

        private final EvaluationRequest evaluation;
        private final EnforcementResult result;
        private final Set<String> explicitResourceProperties;

        private Inferred(EvaluationRequest evaluation, EnforcementResult result) {
            this.evaluation = evaluation;
            this.result = result;
            this.explicitResourceProperties = Set.of();
        }

        private Inferred(EvaluationRequest evaluation, Set<String> explicitResourceProperties) {
            this.evaluation = evaluation;
            this.result = null;
            this.explicitResourceProperties = explicitResourceProperties;
        }
    }

    /**
     * Builder for {@link Enforcer}. Not thread-safe.
     */
    public static final class Builder {

        /** The default of {@link #resourcePropertyTimeout(Duration)}. */
        public static final Duration DEFAULT_RESOURCE_PROPERTY_TIMEOUT = Duration.ofSeconds(5);

        private final AuthZenClient client;
        private RequestInferrer inferrer = RequestInferrer.defaults();
        private EnforcementPolicy policy = EnforcementPolicy.defaults();
        private final List<PepListener> listeners = new ArrayList<>();
        private Executor listenerExecutor;
        private ResourcePropertyLoader loader;
        private Duration loadTimeout = DEFAULT_RESOURCE_PROPERTY_TIMEOUT;

        private Builder(AuthZenClient client) {
            this.client = client;
        }

        /**
         * Sets how evaluation requests are inferred. Defaults to {@link RequestInferrer#defaults()}.
         *
         * @param inferrer the inferrer
         * @return this builder
         */
        public Builder inferrer(RequestInferrer inferrer) {
            this.inferrer = Objects.requireNonNull(inferrer, "inferrer must not be null");
            return this;
        }

        /**
         * Sets how requests without a decision are answered. Defaults to
         * {@link EnforcementPolicy#defaults()}, which fails closed.
         *
         * @param policy the policy
         * @return this builder
         */
        public Builder policy(EnforcementPolicy policy) {
            this.policy = Objects.requireNonNull(policy, "policy must not be null");
            return this;
        }

        /**
         * Adds a listener for {@link PepListener#onEnforcementCompleted} events. It is delivered to
         * as the listeners of a client are; a listener registered with the client as well, such as
         * one that records metrics, gets both kinds of events.
         *
         * @param listener the listener
         * @return this builder
         */
        public Builder listener(PepListener listener) {
            listeners.add(Objects.requireNonNull(listener, "listener must not be null"));
            return this;
        }

        /**
         * Sets the executor that delivers events to the listeners. By default each listener has a
         * daemon thread of its own; see {@link AuthZenClient.Builder#listenerExecutor(Executor)}.
         *
         * @param executor the executor
         * @return this builder
         */
        public Builder listenerExecutor(Executor executor) {
            this.listenerExecutor = Objects.requireNonNull(executor, "executor must not be null");
            return this;
        }

        /**
         * Sets the loader of resource properties that requests do not hold. By default there is
         * none, and the resource is asked about as it is inferred and explicitly set.
         *
         * @param loader the loader
         * @return this builder
         * @see ResourcePropertyLoader
         */
        public Builder resourcePropertyLoader(ResourcePropertyLoader loader) {
            this.loader = Objects.requireNonNull(loader, "loader must not be null");
            return this;
        }

        /**
         * Sets how long a request waits for the stage of the {@linkplain #resourcePropertyLoader
         * loader}. When the time is up, the stage is cancelled and the request fails with the status
         * of the {@link EnforcementPolicy}. In {@link Enforcer#enforceAsync}, such a result is
         * completed on the shared timer thread of {@code CompletableFuture}, so keep what the caller
         * runs on completion short. Defaults to {@link #DEFAULT_RESOURCE_PROPERTY_TIMEOUT}.
         *
         * @param timeout the timeout
         * @return this builder
         * @throws IllegalArgumentException if the timeout is zero or negative
         */
        public Builder resourcePropertyTimeout(Duration timeout) {
            Objects.requireNonNull(timeout, "timeout must not be null");
            if (timeout.isZero() || timeout.isNegative()) {
                throw new IllegalArgumentException("timeout must be positive");
            }
            this.loadTimeout = timeout;
            return this;
        }

        /**
         * Builds the enforcer. With a fail-open policy, it logs a warning.
         *
         * @return the enforcer
         */
        public Enforcer build() {
            return new Enforcer(this);
        }
    }
}
