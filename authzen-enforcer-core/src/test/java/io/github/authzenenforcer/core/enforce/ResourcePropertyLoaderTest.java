package io.github.authzenenforcer.core.enforce;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.authzenenforcer.core.AuthZenException;
import io.github.authzenenforcer.core.PdpCommunicationException;
import io.github.authzenenforcer.core.client.AuthZenClient;
import io.github.authzenenforcer.core.enforce.EnforcementResult.Outcome;
import io.github.authzenenforcer.core.model.EvaluationRequest;
import io.github.authzenenforcer.core.model.EvaluationResponse;
import io.github.authzenenforcer.core.model.Resource;

import java.lang.reflect.Proxy;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.OptionalInt;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.Test;

class ResourcePropertyLoaderTest {

    private static final Map<String, Object> ALICE = Map.of("sub", "alice-id");
    private static final RequestDescription READ = RequestDescription.builder()
            .method("GET").routePattern("/tenants/{t}/documents/{id}")
            .pathVariable("t", "acme").pathVariable("id", "42").claims(ALICE).build();
    private static final Map<String, String> TENANT = Map.of("type", "tenants", "id", "acme");

    /** A client that permits every request and records what it was asked. */
    private static final class Pdp {

        private final BlockingQueue<EvaluationRequest> requests = new LinkedBlockingQueue<>();

        AuthZenClient client() {
            return (AuthZenClient) Proxy.newProxyInstance(AuthZenClient.class.getClassLoader(),
                    new Class<?>[] {AuthZenClient.class}, (proxy, method, args) -> {
                        switch (method.getName()) {
                            case "evaluateAsync":
                                requests.add((EvaluationRequest) args[0]);
                                return CompletableFuture.completedFuture(EvaluationResponse.of(true));
                            case "toString":
                                return "Pdp";
                            default:
                                throw new UnsupportedOperationException(method.getName());
                        }
                    });
        }

        Resource askedAbout() {
            assertEquals(1, requests.size(), "the PDP was not asked once");
            return requests.peek().getResource();
        }
    }

    private static Enforcer.Builder enforcer(Pdp pdp, ResourcePropertyLoader loader) {
        return Enforcer.builder(pdp.client()).resourcePropertyLoader(loader);
    }

    private static ResourcePropertyLoader loading(Map<String, ?> properties) {
        return (evaluation, request) -> LoadedProperties.of(properties);
    }

    private static ResourcePropertyLoader pending(CompletableFuture<LoadedProperties> stage) {
        return ResourcePropertyLoader.async((evaluation, request) -> stage);
    }

    @Test
    void addsLoadedPropertiesBeforeAskingThePdp() {
        Pdp pdp = new Pdp();

        EnforcementResult result = enforcer(pdp, loading(Map.of("classification", "secret"))).build()
                .enforce(READ, PermissionSpec.none());

        assertEquals(Outcome.PERMITTED, result.getOutcome());
        Resource resource = pdp.askedAbout();
        assertEquals("documents", resource.getType());
        assertEquals("42", resource.getId());
        assertEquals("secret", resource.getProperties().get("classification"));
        assertEquals(TENANT, resource.getProperties().get("parent"));
        assertEquals(resource, result.getRequest().orElseThrow().getResource());
    }

    @Test
    void addsLoadedPropertiesAsynchronously() {
        Pdp pdp = new Pdp();
        CompletableFuture<LoadedProperties> stage = new CompletableFuture<>();
        CompletionStage<EnforcementResult> result = enforcer(pdp, pending(stage)).build()
                .enforceAsync(READ, PermissionSpec.none());

        assertTrue(pdp.requests.isEmpty());
        stage.complete(LoadedProperties.of(Map.of("classification", "secret")));

        assertEquals(Outcome.PERMITTED, result.toCompletableFuture().join().getOutcome());
        assertEquals("secret", pdp.askedAbout().getProperties().get("classification"));
    }

    @Test
    void letsExplicitPropertiesWinAndReplacesInferredOnes() {
        Pdp pdp = new Pdp();
        ResourcePropertyLoader loader = loading(Map.of("owner", "eve", "parent", Map.of("type", "folder", "id", "f1"),
                "classification", "secret"));

        enforcer(pdp, loader).build().enforce(READ, PermissionSpec.builder().resourceProperty("owner", "bob").build());

        Map<String, Object> properties = pdp.askedAbout().getProperties();
        assertEquals("bob", properties.get("owner"));
        assertEquals(Map.of("type", "folder", "id", "f1"), properties.get("parent"));
        assertEquals(List.of(TENANT), properties.get("ancestors"));
        assertEquals("secret", properties.get("classification"));
    }

    @Test
    void letsExplicitPropertiesOfARouteOverrideWinToo() {
        Pdp pdp = new Pdp();
        RequestInferrer inferrer = RequestInferrer.builder()
                .overrides(RouteOverrides.builder()
                        .route(READ.getRoutePattern(), PermissionSpec.builder().resourceProperty("owner", "bob").build())
                        .build())
                .build();

        enforcer(pdp, loading(Map.of("owner", "eve"))).inferrer(inferrer).build().enforce(READ, PermissionSpec.none());

        assertEquals("bob", pdp.askedAbout().getProperties().get("owner"));
    }

    @Test
    void showsTheLoaderTheResourceAsExplicitlySet() {
        Pdp pdp = new Pdp();
        AtomicReference<EvaluationRequest> seen = new AtomicReference<>();
        ResourcePropertyLoader loader = (evaluation, request) -> {
            seen.set(evaluation);
            assertSame(READ, request);
            return LoadedProperties.none();
        };

        enforcer(pdp, loader).build().enforce(READ, PermissionSpec.builder().action("download").resourceType("document")
                .resourceProperty("owner", "bob").build());

        assertEquals("document", seen.get().getResource().getType());
        assertEquals("42", seen.get().getResource().getId());
        assertEquals("bob", seen.get().getResource().getProperties().get("owner"));
        assertEquals("download", seen.get().getAction().getName());
        // Nothing loaded: the PDP is asked about what the loader saw
        assertEquals(seen.get().getResource(), pdp.askedAbout());
    }

    @Test
    void deniesAResourceThatDoesNotExistWithoutAskingThePdp() {
        Pdp pdp = new Pdp();
        Enforcer enforcer = enforcer(pdp, (evaluation, request) -> LoadedProperties.notFound()).build();

        EnforcementResult sync = enforcer.enforce(READ, PermissionSpec.none());
        EnforcementResult async = enforcer.enforceAsync(READ, PermissionSpec.none()).toCompletableFuture().join();

        for (EnforcementResult result : List.of(sync, async)) {
            assertEquals(Outcome.REFUSED, result.getOutcome());
            assertFalse(result.isAllowed());
            // The status of a denial, so that callers do not learn which resources exist
            assertEquals(OptionalInt.of(EnforcementResult.FORBIDDEN), result.getStatus());
        }
        assertTrue(pdp.requests.isEmpty());
    }

    @Test
    void failsClosedWhenTheLoaderFailsEvenIfFailOpen() {
        Pdp pdp = new Pdp();
        // A loader that itself calls the PDP must not make its failure look like an unavailable PDP
        ResourcePropertyLoader throwing = (evaluation, request) -> {
            throw new PdpCommunicationException("unreachable");
        };
        CompletableFuture<LoadedProperties> failed = CompletableFuture.failedFuture(
                new PdpCommunicationException("unreachable"));
        EnforcementPolicy failOpen = EnforcementPolicy.builder().failOpen(true)
                .errorStatus(EnforcementResult.SERVICE_UNAVAILABLE).build();

        for (ResourcePropertyLoader loader : List.of(throwing, pending(failed))) {
            Enforcer enforcer = enforcer(pdp, loader).policy(failOpen).build();
            for (EnforcementResult result : List.of(enforcer.enforce(READ, PermissionSpec.none()),
                    enforcer.enforceAsync(READ, PermissionSpec.none()).toCompletableFuture().join())) {
                assertEquals(Outcome.FAILED, result.getOutcome());
                assertEquals(OptionalInt.of(EnforcementResult.SERVICE_UNAVAILABLE), result.getStatus());
                AuthZenException failure = result.getFailure().orElseThrow();
                assertFalse(failure instanceof PdpCommunicationException);
                assertInstanceOf(PdpCommunicationException.class, failure.getCause());
            }
        }
        assertTrue(pdp.requests.isEmpty());
    }

    @Test
    void failsClosedWithoutAResultOrAStage() {
        Pdp pdp = new Pdp();
        ResourcePropertyLoader noResult = (evaluation, request) -> null;
        ResourcePropertyLoader noStage = new ResourcePropertyLoader() {
            @Override
            public LoadedProperties load(EvaluationRequest evaluation, RequestDescription request) {
                return LoadedProperties.none();
            }

            @Override
            public CompletionStage<LoadedProperties> loadAsync(EvaluationRequest evaluation, RequestDescription request) {
                return null;
            }
        };
        ResourcePropertyLoader notJson = (evaluation, request) -> LoadedProperties.of(Map.of("at", Instant.now()));

        for (ResourcePropertyLoader loader : List.of(noResult, noStage, notJson)) {
            Enforcer enforcer = enforcer(pdp, loader).build();
            assertEquals(Outcome.FAILED, enforcer.enforce(READ, PermissionSpec.none()).getOutcome());
            assertEquals(Outcome.FAILED,
                    enforcer.enforceAsync(READ, PermissionSpec.none()).toCompletableFuture().join().getOutcome());
        }
        assertTrue(pdp.requests.isEmpty());
    }

    @Test
    void completesWithAFailureForAFaultyStageOfTheLoader() {
        Pdp pdp = new Pdp();
        CompletableFuture<LoadedProperties> faulty = new CompletableFuture<>() {
            @Override
            public CompletableFuture<LoadedProperties> copy() {
                throw new IllegalStateException("broken");
            }
        };

        CompletionStage<EnforcementResult> result = enforcer(pdp, pending(faulty)).build()
                .enforceAsync(READ, PermissionSpec.none());

        assertEquals(Outcome.FAILED, result.toCompletableFuture().join().getOutcome());
        assertTrue(faulty.isCancelled());
        assertTrue(pdp.requests.isEmpty());
    }

    @Test
    void cancelsALoaderThatDoesNotAnswerInTime() {
        Pdp pdp = new Pdp();
        CompletableFuture<LoadedProperties> sync = new CompletableFuture<>();
        CompletableFuture<LoadedProperties> async = new CompletableFuture<>();

        EnforcementResult syncResult = enforcer(pdp, pending(sync)).resourcePropertyTimeout(Duration.ofMillis(50))
                .build().enforce(READ, PermissionSpec.none());
        EnforcementResult asyncResult = enforcer(pdp, pending(async)).resourcePropertyTimeout(Duration.ofMillis(50))
                .build().enforceAsync(READ, PermissionSpec.none()).toCompletableFuture().join();

        for (EnforcementResult result : List.of(syncResult, asyncResult)) {
            assertEquals(Outcome.FAILED, result.getOutcome());
            assertTrue(result.getFailure().orElseThrow().getMessage().contains("50 ms"));
        }
        assertTrue(sync.isCancelled());
        assertTrue(async.isCancelled());
        assertTrue(pdp.requests.isEmpty());
    }

    @Test
    void runsWhatFollowsALoaderTimeoutOffTheDelayThread() {
        Pdp pdp = new Pdp();
        CompletionStage<EnforcementResult> result = enforcer(pdp, pending(new CompletableFuture<>()))
                .resourcePropertyTimeout(Duration.ofMillis(50)).build()
                .enforceAsync(READ, PermissionSpec.none());
        CompletableFuture<String> thread = new CompletableFuture<>();

        result.whenComplete((value, error) -> thread.complete(Thread.currentThread().getName()));

        String name = thread.orTimeout(5, TimeUnit.SECONDS).join();
        assertFalse(name.contains("CompletableFutureDelayScheduler"), name);
    }

    @Test
    void stopsTheLoaderWhenTheStageIsCancelled() throws InterruptedException {
        Pdp pdp = new Pdp();
        CompletableFuture<LoadedProperties> stage = new CompletableFuture<>();
        CompletionStage<EnforcementResult> result = enforcer(pdp, pending(stage)).build()
                .enforceAsync(READ, PermissionSpec.none());

        assertTrue(result.toCompletableFuture().cancel(true));

        assertTrue(stage.isCancelled());
        // A late answer of the loader asks nothing
        stage.obtrudeValue(LoadedProperties.none());
        Thread.sleep(50);
        assertTrue(pdp.requests.isEmpty());
    }

    @Test
    void stopsTheLoaderWhenTheWaitingThreadIsInterrupted() throws InterruptedException {
        Pdp pdp = new Pdp();
        CompletableFuture<LoadedProperties> stage = new CompletableFuture<>();
        Enforcer enforcer = enforcer(pdp, pending(stage)).resourcePropertyTimeout(Duration.ofMinutes(1)).build();
        AtomicReference<Throwable> thrown = new AtomicReference<>();
        CountDownLatch done = new CountDownLatch(1);
        Thread waiting = new Thread(() -> {
            try {
                enforcer.enforce(READ, PermissionSpec.none());
            } catch (RuntimeException e) {
                thrown.set(e);
            } finally {
                done.countDown();
            }
        });

        waiting.start();
        waiting.interrupt();

        assertTrue(done.await(5, TimeUnit.SECONDS));
        assertInstanceOf(CancellationException.class, thrown.get());
        assertTrue(stage.isCancelled());
        assertTrue(pdp.requests.isEmpty());
    }

    @Test
    void doesNotLoadForRequestsThatThePdpIsNotAsked() {
        Pdp pdp = new Pdp();
        ResourcePropertyLoader loader = (evaluation, request) -> {
            throw new AssertionError("loaded for " + request);
        };
        Enforcer enforcer = enforcer(pdp, loader).build();
        RequestDescription unknownMethod = RequestDescription.builder().method("OPTIONS")
                .routePattern("/documents/{id}").pathVariable("id", "42").claims(ALICE).build();
        RequestDescription anonymous = RequestDescription.builder().method("GET").routePattern("/documents/{id}")
                .pathVariable("id", "42").build();
        RequestDescription refused = RequestDescription.builder().method("GET").routePattern("/{tenant}/documents")
                .pathVariable("tenant", "acme").claims(ALICE).build();

        assertEquals(Outcome.REFUSED, enforcer.enforce(unknownMethod, PermissionSpec.none()).getOutcome());
        assertEquals(Outcome.UNAUTHENTICATED, enforcer.enforce(anonymous, PermissionSpec.none()).getOutcome());
        assertEquals(Outcome.REFUSED, enforcer.enforce(refused, PermissionSpec.none()).getOutcome());
        assertEquals(Outcome.REFUSED,
                enforcer.enforceAsync(refused, PermissionSpec.none()).toCompletableFuture().join().getOutcome());
    }

    @Test
    void acceptsOnlyAPositiveTimeout() {
        Enforcer.Builder builder = Enforcer.builder(new Pdp().client());

        assertThrows(IllegalArgumentException.class, () -> builder.resourcePropertyTimeout(Duration.ZERO));
        assertThrows(IllegalArgumentException.class, () -> builder.resourcePropertyTimeout(Duration.ofSeconds(-1)));
        // A timeout too long for nanoseconds is capped instead of overflowing
        builder.resourcePropertyLoader(loading(Map.of())).resourcePropertyTimeout(Duration.ofSeconds(Long.MAX_VALUE))
                .build();
    }

    @Test
    void blocksForAnAsynchronousSourceWhenLoadingSynchronously() {
        ResourcePropertyLoader loader = ResourcePropertyLoader.async((evaluation, request) ->
                CompletableFuture.completedFuture(LoadedProperties.notFound()));
        ResourcePropertyLoader failing = ResourcePropertyLoader.async((evaluation, request) ->
                CompletableFuture.failedFuture(new IllegalStateException("down")));

        assertSame(LoadedProperties.notFound(), loader.load(null, READ));
        assertEquals("down", assertThrows(IllegalStateException.class, () -> failing.load(null, READ)).getMessage());
    }

    @Test
    void describesLoadedPropertiesWithoutTheirValues() {
        LoadedProperties loaded = LoadedProperties.of(Map.of("classification", "secret"));

        assertTrue(loaded.toString().contains("classification"));
        assertFalse(loaded.toString().contains("secret"));
        assertSame(LoadedProperties.none(), LoadedProperties.of(Map.of()));
        assertTrue(LoadedProperties.none().isFound());
        assertFalse(LoadedProperties.notFound().isFound());
        assertEquals(loaded, LoadedProperties.of(Map.of("classification", "secret")));
        assertFalse(loaded.equals(LoadedProperties.none()));
    }
}
