package io.github.authzenenforcer.core.enforce;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.authzenenforcer.core.PdpAuthenticationException;
import io.github.authzenenforcer.core.PdpCommunicationException;
import io.github.authzenenforcer.core.PdpProtocolException;
import io.github.authzenenforcer.core.client.AuthZenClient;
import io.github.authzenenforcer.core.enforce.EnforcementResult.Outcome;
import io.github.authzenenforcer.core.event.EnforcementCompleted;
import io.github.authzenenforcer.core.internal.client.TestLoggerFinder;
import io.github.authzenenforcer.core.model.Action;
import io.github.authzenenforcer.core.model.Context;
import io.github.authzenenforcer.core.model.EvaluationItem;
import io.github.authzenenforcer.core.model.EvaluationRequest;
import io.github.authzenenforcer.core.model.EvaluationResponse;
import io.github.authzenenforcer.core.model.EvaluationsRequest;
import io.github.authzenenforcer.core.model.EvaluationsResponse;
import io.github.authzenenforcer.core.model.EvaluationsSemantic;
import io.github.authzenenforcer.core.model.Resource;
import io.github.authzenenforcer.core.model.Subject;
import io.github.authzenenforcer.core.spi.PepListener;

import java.lang.reflect.Proxy;
import java.util.List;
import java.util.Map;
import java.util.Optional;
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

class PermissionEnforcementTest {

    private static final Map<String, Object> ALICE = Map.of("sub", "alice-id");
    private static final Subject ALICE_SUBJECT = Subject.of("user", "alice-id");
    private static final Resource HANDBOOK = Resource.of("document", "handbook");
    private static final PermissionRequest READ = PermissionRequest.builder().claims(ALICE).resource(HANDBOOK)
            .action("read").build();
    private static final PermissionRequest READ_UPDATE_DELETE = PermissionRequest.builder().claims(ALICE)
            .resource(HANDBOOK).actions(List.of("read", "update", "delete")).build();

    /** A client whose single and batch evaluations complete when the test says so. */
    private static final class StubClient {

        private final BlockingQueue<EvaluationRequest> requests = new LinkedBlockingQueue<>();
        private final BlockingQueue<EvaluationsRequest> batches = new LinkedBlockingQueue<>();
        private final CompletableFuture<EvaluationResponse> single = new CompletableFuture<>();
        private final CompletableFuture<EvaluationsResponse> batch = new CompletableFuture<>();
        private RuntimeException thrown;

        AuthZenClient client() {
            return (AuthZenClient) Proxy.newProxyInstance(AuthZenClient.class.getClassLoader(),
                    new Class<?>[] {AuthZenClient.class}, (proxy, method, args) -> {
                        switch (method.getName()) {
                            case "evaluateAsync":
                                requests.add((EvaluationRequest) args[0]);
                                return single;
                            case "evaluationsAsync":
                                batches.add((EvaluationsRequest) args[0]);
                                if (thrown != null) {
                                    throw thrown;
                                }
                                return batch;
                            case "toString":
                                return "StubClient";
                            default:
                                throw new UnsupportedOperationException(method.getName());
                        }
                    });
        }

        StubClient answer(boolean decision) {
            single.complete(EvaluationResponse.of(decision));
            return this;
        }

        StubClient answerAll(int requested, Boolean... decisions) {
            List<EvaluationResponse> responses = new java.util.ArrayList<>();
            for (Boolean decision : decisions) {
                responses.add(EvaluationResponse.of(decision));
            }
            batch.complete(EvaluationsResponse.of(responses, requested));
            return this;
        }

        StubClient failAll(Throwable failure) {
            batch.completeExceptionally(failure);
            return this;
        }
    }

    /** Collects enforcement events. */
    private static final class Events implements PepListener {

        private final BlockingQueue<EnforcementCompleted> events = new LinkedBlockingQueue<>();

        @Override
        public void onEnforcementCompleted(EnforcementCompleted event) {
            events.add(event);
        }

        EnforcementCompleted next() throws InterruptedException {
            EnforcementCompleted event = events.poll(5, TimeUnit.SECONDS);
            assertTrue(event != null, "no event arrived");
            return event;
        }
    }

    private static EvaluationRequest evaluation(String action) {
        return EvaluationRequest.of(ALICE_SUBJECT, Action.of(action), HANDBOOK);
    }

    @Test
    void asksAboutOneActionWithAnAccessEvaluation() {
        StubClient pdp = new StubClient().answer(true);

        EnforcementResult result = Enforcer.builder(pdp.client()).build().enforce(READ);

        assertEquals(Outcome.PERMITTED, result.getOutcome());
        assertEquals(evaluation("read"), pdp.requests.poll());
        assertTrue(pdp.batches.isEmpty());
        assertEquals(evaluation("read"), result.getRequest().orElseThrow());
    }

    @Test
    void deniesOneActionThatThePdpDenies() {
        StubClient pdp = new StubClient().answer(false);

        EnforcementResult result = Enforcer.builder(pdp.client()).build().enforce(READ);

        assertEquals(Outcome.DENIED, result.getOutcome());
        assertEquals(OptionalInt.of(403), result.getStatus());
    }

    @Test
    void asksAboutSeveralActionsWithOneBatchThatStopsAtTheFirstDeny() {
        StubClient pdp = new StubClient().answerAll(3, true, true, true);

        EnforcementResult result = Enforcer.builder(pdp.client()).build().enforce(READ_UPDATE_DELETE);

        assertEquals(Outcome.PERMITTED, result.getOutcome());
        assertTrue(pdp.requests.isEmpty());
        EvaluationsRequest batch = pdp.batches.poll();
        assertEquals(ALICE_SUBJECT, batch.getSubject().orElseThrow());
        assertEquals(HANDBOOK, batch.getResource().orElseThrow());
        assertTrue(batch.getAction().isEmpty());
        assertTrue(batch.getContext().isEmpty());
        assertEquals(EvaluationsSemantic.DENY_ON_FIRST_DENY, batch.getSemantic().orElseThrow());
        assertEquals(List.of(item("read"), item("update"), item("delete")), batch.getEvaluations());
        assertTrue(pdp.batches.isEmpty());
        // The last evaluation decided
        assertEquals(evaluation("delete"), result.getRequest().orElseThrow());
    }

    private static EvaluationItem item(String action) {
        return EvaluationItem.builder().action(Action.of(action)).build();
    }

    @Test
    void reportsTheFirstDeniedActionOfABatch() {
        StubClient pdp = new StubClient();
        EvaluationResponse deny = EvaluationResponse.of(false, Context.of(Map.of("reason", "read only")));
        pdp.batch.complete(EvaluationsResponse.of(List.of(EvaluationResponse.of(true), deny), 3));

        EnforcementResult result = Enforcer.builder(pdp.client()).build().enforce(READ_UPDATE_DELETE);

        assertEquals(Outcome.DENIED, result.getOutcome());
        assertFalse(result.isAllowed());
        assertEquals(OptionalInt.of(403), result.getStatus());
        assertEquals(evaluation("update"), result.getRequest().orElseThrow());
        assertSame(deny, result.getResponse().orElseThrow());
    }

    @Test
    void deniesABatchWhoseOnlyDenyIsTheLastAction() {
        StubClient pdp = new StubClient().answerAll(3, true, true, false);

        EnforcementResult result = Enforcer.builder(pdp.client()).build().enforce(READ_UPDATE_DELETE);

        assertEquals(Outcome.DENIED, result.getOutcome());
        assertEquals(evaluation("delete"), result.getRequest().orElseThrow());
    }

    @Test
    void hasNoDecisionWhenABatchStopsWithoutADeny() {
        // The real client refuses such a response; a custom one may not
        StubClient pdp = new StubClient().answerAll(3, true, true);

        EnforcementResult result = Enforcer.builder(pdp.client())
                .policy(EnforcementPolicy.builder().failOpen(true).build())
                .build()
                .enforce(READ_UPDATE_DELETE);

        assertEquals(Outcome.FAILED, result.getOutcome());
        assertInstanceOf(PdpProtocolException.class, result.getFailure().orElseThrow());
        assertEquals(evaluation("read"), result.getRequest().orElseThrow());
    }

    @Test
    void hasNoDecisionWhenABatchAnswersAnotherNumberOfActions() {
        StubClient pdp = new StubClient().answerAll(2, true, true);

        EnforcementResult result = Enforcer.builder(pdp.client()).build().enforce(READ_UPDATE_DELETE);

        assertEquals(Outcome.FAILED, result.getOutcome());
        assertInstanceOf(PdpProtocolException.class, result.getFailure().orElseThrow());
    }

    @Test
    void hasNoDecisionWhenTheClientCompletesABatchWithoutAResponse() {
        StubClient pdp = new StubClient();
        pdp.batch.complete(null);

        EnforcementResult result = Enforcer.builder(pdp.client()).build().enforce(READ_UPDATE_DELETE);

        assertEquals(Outcome.FAILED, result.getOutcome());
        assertInstanceOf(PdpProtocolException.class, result.getFailure().orElseThrow());
    }

    @Test
    void hasNoDecisionWhenTheClientThrowsInsteadOfFailingTheBatch() {
        StubClient pdp = new StubClient();
        pdp.thrown = new IllegalStateException("bug in a custom client");

        EnforcementResult result = Enforcer.builder(pdp.client()).build().enforce(READ_UPDATE_DELETE);

        assertEquals(Outcome.FAILED, result.getOutcome());
        assertFalse(result.isAllowed());
    }

    @Test
    void failsOpenOnlyWhileThePdpIsUnavailable() {
        EnforcementPolicy failOpen = EnforcementPolicy.builder().failOpen(true).build();

        EnforcementResult unavailable = Enforcer.builder(
                new StubClient().failAll(new PdpCommunicationException("PDP unreachable")).client())
                .policy(failOpen).build().enforce(READ_UPDATE_DELETE);
        EnforcementResult rejected = Enforcer.builder(
                new StubClient().failAll(new PdpAuthenticationException("PDP rejected the PEP's credential", 401))
                        .client())
                .policy(failOpen).build().enforce(READ_UPDATE_DELETE);
        EnforcementResult denied = Enforcer.builder(new StubClient().answerAll(3, true, false).client())
                .policy(failOpen).build().enforce(READ_UPDATE_DELETE);

        assertEquals(Outcome.FAILED_OPEN, unavailable.getOutcome());
        assertTrue(unavailable.isAllowed());
        assertEquals(Outcome.FAILED, rejected.getOutcome());
        assertFalse(rejected.isAllowed());
        assertEquals(Outcome.DENIED, denied.getOutcome());
    }

    @Test
    void answersAFailureWithTheStatusOfThePolicy() {
        EnforcementResult result = Enforcer.builder(
                new StubClient().failAll(new PdpCommunicationException("PDP unreachable")).client())
                .policy(EnforcementPolicy.builder().errorStatus(503).build())
                .build()
                .enforce(READ_UPDATE_DELETE);

        assertEquals(Outcome.FAILED, result.getOutcome());
        assertEquals(OptionalInt.of(503), result.getStatus());
    }

    @Test
    void logsEachDecisionUpToTheFirstDeny() {
        TestLoggerFinder.clearRecords();

        Enforcer.builder(new StubClient().answerAll(3, true, false).client()).build().enforce(READ_UPDATE_DELETE);

        assertEquals(List.of("The PDP decided PERMITTED for action read on a document",
                "The PDP decided DENIED for action update on a document"), decisions());
    }

    @Test
    void logsEveryDecisionOfAPermittedCheck() {
        TestLoggerFinder.clearRecords();

        Enforcer.builder(new StubClient().answerAll(3, true, true, true).client()).build().enforce(READ_UPDATE_DELETE);

        assertEquals(List.of("The PDP decided PERMITTED for action read on a document",
                "The PDP decided PERMITTED for action update on a document",
                "The PDP decided PERMITTED for action delete on a document"), decisions());
    }

    @Test
    void aFailingLoggerCostsNeitherTheDecisionNorTheEvent() throws InterruptedException {
        Events events = new Events();
        TestLoggerFinder.fail(Enforcer.class);
        try {
            EnforcementResult result = Enforcer.builder(new StubClient().answerAll(3, true, false).client())
                    .listener(events).build().enforce(READ_UPDATE_DELETE);

            assertEquals(Outcome.DENIED, result.getOutcome());
            assertEquals(Optional.of(Outcome.DENIED), events.next().getOutcome());
        } finally {
            TestLoggerFinder.reset();
        }
    }

    @Test
    void logsNoDecisionForABatchThatStoppedWithoutADeny() {
        TestLoggerFinder.clearRecords();

        Enforcer.builder(new StubClient().answerAll(3, true).client()).build().enforce(READ_UPDATE_DELETE);

        assertEquals(List.of(), decisions());
    }

    private static List<String> decisions() {
        String prefix = "DEBUG " + Enforcer.class.getName() + ": ";
        return TestLoggerFinder.records().stream()
                .filter(record -> record.startsWith(prefix + "The PDP decided"))
                .map(record -> record.substring(prefix.length()))
                .toList();
    }

    @Test
    void warnsAboutABatchWithoutADecision() {
        TestLoggerFinder.clearRecords();

        Enforcer.builder(new StubClient().failAll(new PdpCommunicationException("PDP unreachable")).client())
                .build().enforce(READ_UPDATE_DELETE);

        assertTrue(TestLoggerFinder.records().stream().anyMatch(record -> record.startsWith("WARNING ")
                && record.contains("No decision of the PDP")));
    }

    @Test
    void answersAnAnonymousCallerWithUnauthorizedWithoutAskingThePdp() {
        StubClient pdp = new StubClient();
        PermissionRequest anonymous = PermissionRequest.builder().resource(HANDBOOK).action("read").build();

        EnforcementResult result = Enforcer.builder(pdp.client())
                .policy(EnforcementPolicy.builder().failOpen(true).build())
                .build()
                .enforce(anonymous);

        assertEquals(Outcome.UNAUTHENTICATED, result.getOutcome());
        assertEquals(OptionalInt.of(401), result.getStatus());
        assertTrue(pdp.requests.isEmpty());
    }

    @Test
    void asksAboutAnAnonymousCallerAsTheAnonymousSubject() {
        StubClient pdp = new StubClient().answer(true);
        Subject anonymousSubject = Subject.of("anonymous", "anonymous");
        RequestInferrer inferrer = RequestInferrer.builder().anonymousSubject(anonymousSubject).build();

        EnforcementResult result = Enforcer.builder(pdp.client()).inferrer(inferrer).build()
                .enforce(PermissionRequest.builder().resource(HANDBOOK).action("read").build());

        assertEquals(Outcome.PERMITTED, result.getOutcome());
        assertEquals(EvaluationRequest.of(anonymousSubject, Action.of("read"), HANDBOOK), pdp.requests.poll());
    }

    @Test
    void takesTheSubjectFromTheResolverOfItsInferrer() {
        StubClient pdp = new StubClient().answer(true);
        RequestInferrer inferrer = RequestInferrer.builder()
                .subjectResolver(SubjectResolver.claims().idClaim("client_id").type("client").build())
                .build();

        Enforcer.builder(pdp.client()).inferrer(inferrer).build().enforce(PermissionRequest.builder()
                .claims(Map.of("client_id", "reporting")).resource(HANDBOOK).action("read").build());

        assertEquals(EvaluationRequest.of(Subject.of("client", "reporting"), Action.of("read"), HANDBOOK),
                pdp.requests.poll());
    }

    @Test
    void refusesClaimsThatTheResolverRefusesWithoutAskingThePdp() {
        StubClient pdp = new StubClient();
        PermissionRequest withoutSub = PermissionRequest.builder().claims(Map.of("scope", "openid"))
                .resource(HANDBOOK).action("read").build();

        EnforcementResult result = Enforcer.builder(pdp.client()).build().enforce(withoutSub);

        assertEquals(Outcome.REFUSED, result.getOutcome());
        assertEquals(OptionalInt.of(403), result.getStatus());
        assertTrue(pdp.requests.isEmpty());
    }

    @Test
    void deniesWhenTheResolverThrowsEvenIfFailOpen() {
        StubClient pdp = new StubClient();
        RequestInferrer throwing = RequestInferrer.builder()
                .subjectResolver(claims -> {
                    throw new IllegalStateException("resolver bug with alice-id");
                })
                .build();
        RequestInferrer returningNull = RequestInferrer.builder().subjectResolver(claims -> null).build();
        EnforcementPolicy failOpen = EnforcementPolicy.builder().failOpen(true).build();

        EnforcementResult thrown = Enforcer.builder(pdp.client()).inferrer(throwing).policy(failOpen).build()
                .enforce(READ);
        EnforcementResult none = Enforcer.builder(pdp.client()).inferrer(returningNull).policy(failOpen).build()
                .enforce(READ);

        assertEquals(Outcome.FAILED, thrown.getOutcome());
        assertFalse(thrown.isAllowed());
        assertEquals(Outcome.FAILED, none.getOutcome());
        assertFalse(none.isAllowed());
        assertTrue(pdp.requests.isEmpty());
    }

    @Test
    void decidesAsynchronously() {
        StubClient pdp = new StubClient();
        CompletableFuture<EnforcementResult> result = Enforcer.builder(pdp.client()).build()
                .enforceAsync(READ_UPDATE_DELETE).toCompletableFuture();

        assertFalse(result.isDone());
        pdp.answerAll(3, true, true, true);

        assertEquals(Outcome.PERMITTED, result.join().getOutcome());
    }

    @Test
    void refusesToLetTheHolderCompleteTheStage() {
        CompletionStage<EnforcementResult> stage = Enforcer.builder(new StubClient().client()).build()
                .enforceAsync(READ_UPDATE_DELETE);

        assertThrows(UnsupportedOperationException.class, () -> ((CompletableFuture<EnforcementResult>) stage)
                .complete(null));
    }

    @Test
    void stopsTheBatchWhenTheStageIsCancelled() throws InterruptedException {
        StubClient pdp = new StubClient();
        Events events = new Events();
        CompletionStage<EnforcementResult> stage = Enforcer.builder(pdp.client()).listener(events).build()
                .enforceAsync(READ_UPDATE_DELETE);

        assertTrue(stage.toCompletableFuture().cancel(true));

        assertTrue(pdp.batch.isCancelled());
        EnforcementCompleted event = events.next();
        assertTrue(event.isCancelled());
        assertEquals(EnforcementCompleted.Kind.PERMISSION, event.getKind());
    }

    @Test
    void stopsTheCallWhenTheWaitingThreadIsInterrupted() throws InterruptedException {
        StubClient pdp = new StubClient();
        Enforcer enforcer = Enforcer.builder(pdp.client()).build();
        AtomicReference<Throwable> thrown = new AtomicReference<>();
        AtomicReference<Boolean> interrupted = new AtomicReference<>();
        CountDownLatch done = new CountDownLatch(1);
        Thread caller = new Thread(() -> {
            try {
                enforcer.enforce(READ);
            } catch (RuntimeException e) {
                thrown.set(e);
            }
            interrupted.set(Thread.currentThread().isInterrupted());
            done.countDown();
        });
        caller.start();
        assertEquals(evaluation("read"), pdp.requests.poll(5, TimeUnit.SECONDS));

        caller.interrupt();

        assertTrue(done.await(5, TimeUnit.SECONDS));
        assertInstanceOf(CancellationException.class, thrown.get());
        assertTrue(interrupted.get());
        assertTrue(pdp.single.isCancelled());
    }

    @Test
    void reportsAPermissionCheckToItsListeners() throws InterruptedException {
        Events events = new Events();
        Enforcer enforcer = Enforcer.builder(new StubClient().answerAll(3, true, false).client())
                .listener(events)
                .build();

        enforcer.enforce(READ_UPDATE_DELETE);
        enforcer.enforce(PermissionRequest.builder().resource(HANDBOOK).action("read").build());

        EnforcementCompleted denied = events.next();
        assertEquals(EnforcementCompleted.Kind.PERMISSION, denied.getKind());
        assertEquals(Outcome.DENIED, denied.getOutcome().orElseThrow());
        assertEquals("", denied.getMethod());
        assertEquals("", denied.getRoutePattern());
        assertFalse(denied.toString().contains("handbook"));
        EnforcementCompleted anonymous = events.next();
        assertEquals(Outcome.UNAUTHENTICATED, anonymous.getOutcome().orElseThrow());
    }

    @Test
    void reportsARouteAsSuch() throws InterruptedException {
        Events events = new Events();
        StubClient pdp = new StubClient().answer(true);

        Enforcer.builder(pdp.client()).listener(events).build().enforce(RequestDescription.builder().method("GET")
                .routePattern("/documents/{id}").pathVariable("id", "42").claims(ALICE).build(), PermissionSpec.none());

        EnforcementCompleted event = events.next();
        assertEquals(EnforcementCompleted.Kind.ROUTE, event.getKind());
        assertEquals("/documents/{id}", event.getRoutePattern());
    }

    @Test
    void refusesANullRequest() {
        Enforcer enforcer = Enforcer.builder(new StubClient().client()).build();

        assertThrows(NullPointerException.class, () -> enforcer.enforce((PermissionRequest) null));
        assertThrows(NullPointerException.class, () -> enforcer.enforceAsync((PermissionRequest) null));
    }
}
