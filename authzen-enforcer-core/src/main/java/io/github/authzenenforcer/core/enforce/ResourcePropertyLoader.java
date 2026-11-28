package io.github.authzenenforcer.core.enforce;

import io.github.authzenenforcer.core.model.EvaluationRequest;

import java.util.Objects;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.CompletionStage;
import java.util.function.BiFunction;

/**
 * Loads properties of the resource that the request does not hold, such as the classification of
 * a stored document, for PDPs that decide with the attributes a request carries.
 *
 * <p>The {@link Enforcer} asks the loader only for requests it sends to the PDP, after the
 * evaluation request is inferred and the explicit values of the endpoint are applied, so the
 * loader sees the resource that the PDP is asked about. Each loaded property replaces the
 * inferred property with the same name, such as {@code parent}; a property that the endpoint sets
 * explicitly wins over the loaded one.
 *
 * <pre>{@code
 * ResourcePropertyLoader loader = (evaluation, request) -> {
 *     Resource resource = evaluation.getResource();
 *     if (!"documents".equals(resource.getType()) || "create".equals(evaluation.getAction().getName())) {
 *         return LoadedProperties.none();
 *     }
 *     return documents.findById(resource.getId())
 *             .map(document -> LoadedProperties.of(Map.of("classification", document.classification())))
 *             .orElse(LoadedProperties.notFound());
 * };
 * }</pre>
 *
 * <p>The request fails closed: a loader that throws, completes exceptionally, gives {@code null} or
 * does not complete within {@link Enforcer.Builder#resourcePropertyTimeout} fails the request with
 * the status of the {@link EnforcementPolicy}, and never fails it open. {@link LoadedProperties#notFound()}
 * denies it with {@value EnforcementResult#FORBIDDEN}, like a denial of the PDP. In neither case is
 * the PDP asked.
 *
 * <p>Implementations must be thread-safe.
 */
public interface ResourcePropertyLoader {

    /**
     * Loads the properties of the resource of a request, blocking until they are known.
     *
     * <p>The enforcer calls {@link #loadAsync}, whose default calls this method on the thread that
     * enforces. A blocking call cannot be stopped at the timeout, so bound its own waits, such as
     * those of a database query. A loader for a reactive application, such as one with Spring
     * WebFlux, implements {@link #loadAsync} or is created with {@link #async}, so that it does not
     * hold a thread while it waits: an event loop, or a worker of the bounded pool that the Spring
     * Boot starter decides on.
     *
     * @param evaluation the evaluation request that the PDP is asked, with the resource as inferred
     *                   and explicitly set
     * @param request    the request being enforced
     * @return what was found, never {@code null}
     */
    LoadedProperties load(EvaluationRequest evaluation, RequestDescription request);

    /**
     * Returns a stage completed with the properties of the resource of a request.
     *
     * <p>The enforcer waits for the stage at most for {@link Enforcer.Builder#resourcePropertyTimeout},
     * and cancels it when the time is up or the caller gives up, so return a new stage for every
     * call. In {@link Enforcer#enforceAsync}, the call to the PDP then starts on the thread that
     * completes the stage, such as an event loop of a reactive database driver, so a
     * {@link io.github.authzenenforcer.core.auth.CredentialProvider} must not block there either.
     * The default returns the result of {@link #load} as a completed stage.
     *
     * @param evaluation the evaluation request that the PDP is asked
     * @param request    the request being enforced
     * @return a stage completed with what was found, never {@code null}
     */
    default CompletionStage<LoadedProperties> loadAsync(EvaluationRequest evaluation, RequestDescription request) {
        return CompletableFuture.completedFuture(load(evaluation, request));
    }

    /**
     * Returns a loader whose properties come from an asynchronous source. Its {@link #load}
     * blocks until the source's stage completes.
     *
     * <pre>{@code
     * ResourcePropertyLoader loader = ResourcePropertyLoader.async((evaluation, request) ->
     *         documents.findClassification(evaluation.getResource().getId())
     *                 .map(classification -> LoadedProperties.of(Map.of("classification", classification)))
     *                 .defaultIfEmpty(LoadedProperties.notFound())
     *                 .toFuture());
     * }</pre>
     *
     * @param source supplies a stage completed with what was found, a new one for every call
     * @return the loader
     */
    static ResourcePropertyLoader async(BiFunction<? super EvaluationRequest, ? super RequestDescription,
            ? extends CompletionStage<? extends LoadedProperties>> source) {
        Objects.requireNonNull(source, "source must not be null");
        return new ResourcePropertyLoader() {

            @Override
            public LoadedProperties load(EvaluationRequest evaluation, RequestDescription request) {
                CompletionStage<LoadedProperties> stage = loadAsync(evaluation, request);
                try {
                    return Objects.requireNonNull(stage, "the source returned no stage").toCompletableFuture().join();
                } catch (CompletionException e) {
                    throw e.getCause() instanceof RuntimeException cause ? cause : e;
                }
            }

            // The source's stage itself, so that cancelling it reaches the source; the enforcer only
            // reads it, which a stage of a subtype supports
            @SuppressWarnings("unchecked")
            @Override
            public CompletionStage<LoadedProperties> loadAsync(EvaluationRequest evaluation, RequestDescription request) {
                return (CompletionStage<LoadedProperties>) source.apply(evaluation, request);
            }
        };
    }
}
