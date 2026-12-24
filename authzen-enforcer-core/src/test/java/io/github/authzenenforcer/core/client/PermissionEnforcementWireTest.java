package io.github.authzenenforcer.core.client;

import static io.github.authzenenforcer.core.client.FakePdp.json;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;

import io.github.authzenenforcer.core.PdpProtocolException;
import io.github.authzenenforcer.core.client.FakePdp.RecordedRequest;
import io.github.authzenenforcer.core.enforce.EnforcementResult;
import io.github.authzenenforcer.core.enforce.EnforcementResult.Outcome;
import io.github.authzenenforcer.core.enforce.Enforcer;
import io.github.authzenenforcer.core.enforce.PermissionRequest;
import io.github.authzenenforcer.core.model.Resource;
import io.github.authzenenforcer.core.spi.JsonCodec;

import java.io.IOException;
import java.time.Duration;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/** A permission check as the PDP receives it over HTTP. */
class PermissionEnforcementWireTest {

    private FakePdp pdp;
    private Enforcer enforcer;

    @BeforeEach
    void start() throws IOException {
        pdp = FakePdp.start();
        enforcer = Enforcer.builder(AuthZenClient.builder()
                .pdpUrl(pdp.url())
                .requestTimeout(Duration.ofSeconds(2))
                .maxRetries(0)
                .build()).build();
    }

    @AfterEach
    void stop() {
        pdp.close();
    }

    private static PermissionRequest.Builder handbook() {
        return PermissionRequest.builder().claims(Map.of("sub", "alice-id")).resource(Resource.of("document", "handbook"));
    }

    private RecordedRequest onlyRequest() {
        List<RecordedRequest> requests = pdp.requests();
        assertEquals(1, requests.size());
        return requests.get(0);
    }

    @Test
    void postsOneActionToTheEvaluationEndpoint() {
        pdp.respond(json(200, "{\"decision\": true}"));

        EnforcementResult result = enforcer.enforce(handbook().action("read").build());

        assertEquals(Outcome.PERMITTED, result.getOutcome());
        RecordedRequest request = onlyRequest();
        assertEquals("/access/v1/evaluation", request.path());
        assertEquals(Map.of(
                "subject", Map.of("type", "user", "id", "alice-id"),
                "action", Map.of("name", "read"),
                "resource", Map.of("type", "document", "id", "handbook")),
                JsonCodec.defaultCodec().read(request.body()));
    }

    @Test
    void postsSeveralActionsAsOneBatchThatStopsAtTheFirstDeny() {
        pdp.respond(json(200, "{\"evaluations\": [{\"decision\": true}, {\"decision\": false}]}"));

        EnforcementResult result = enforcer.enforce(handbook().actions(List.of("read", "update", "delete")).build());

        assertEquals(Outcome.DENIED, result.getOutcome());
        assertEquals("update", result.getRequest().orElseThrow().getAction().getName());
        RecordedRequest request = onlyRequest();
        assertEquals("POST", request.method());
        assertEquals("/access/v1/evaluations", request.path());
        assertEquals(Map.of(
                "subject", Map.of("type", "user", "id", "alice-id"),
                "resource", Map.of("type", "document", "id", "handbook"),
                "evaluations", List.of(
                        Map.of("action", Map.of("name", "read")),
                        Map.of("action", Map.of("name", "update")),
                        Map.of("action", Map.of("name", "delete"))),
                "options", Map.of("evaluations_semantic", "deny_on_first_deny")),
                JsonCodec.defaultCodec().read(request.body()));
    }

    @Test
    void permitsABatchOnlyWhenThePdpPermitsEveryAction() {
        pdp.respond(json(200, "{\"evaluations\": [{\"decision\": true}, {\"decision\": true}]}"));

        EnforcementResult result = enforcer.enforce(handbook().actions(List.of("read", "update")).build());

        assertEquals(Outcome.PERMITTED, result.getOutcome());
        assertEquals("update", result.getRequest().orElseThrow().getAction().getName());
    }

    @Test
    void deniesABatchThatThePdpStopsWithoutADeny() {
        pdp.respond(json(200, "{\"evaluations\": [{\"decision\": true}]}"));

        EnforcementResult result = enforcer.enforce(handbook().actions(List.of("read", "update")).build());

        assertEquals(Outcome.FAILED, result.getOutcome());
        assertInstanceOf(PdpProtocolException.class, result.getFailure().orElseThrow());
    }
}
