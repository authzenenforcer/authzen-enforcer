package io.github.authzenenforcer.interop;

import static io.github.authzenenforcer.interop.OpaPdp.document;
import static io.github.authzenenforcer.interop.OpaPdp.user;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.authzenenforcer.core.client.AuthZenClient;
import io.github.authzenenforcer.core.model.Action;
import io.github.authzenenforcer.core.model.EvaluationItem;
import io.github.authzenenforcer.core.model.EvaluationRequest;
import io.github.authzenenforcer.core.model.EvaluationResponse;
import io.github.authzenenforcer.core.model.EvaluationsRequest;
import io.github.authzenenforcer.core.model.EvaluationsResponse;
import io.github.authzenenforcer.core.model.EvaluationsSemantic;
import io.github.authzenenforcer.core.model.PdpMetadata;
import io.github.authzenenforcer.core.model.Resource;
import java.net.URI;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/**
 * Discovery, Access Evaluation and Access Evaluations against OPA; see {@link OpaPdp} for the callers
 * and the documents.
 */
class OpaEvaluationTest {

    private static URI url;
    private static AuthZenClient client;

    @BeforeAll
    static void connect() {
        url = OpaPdp.get().url();
        client = AuthZenClient.builder().pdpUrl(url).build();
    }

    private static EvaluationsRequest.Builder bobOnDoc2(String... actions) {
        EvaluationsRequest.Builder builder = EvaluationsRequest.builder()
                .subject(user("bob"))
                .resource(document("doc-2"));
        for (String name : actions) {
            builder.evaluation(EvaluationItem.builder().action(Action.of(name)).build());
        }
        return builder;
    }

    private static List<Boolean> decisions(EvaluationsResponse response) {
        return response.getEvaluations().stream().map(EvaluationResponse::getDecision).toList();
    }

    @Test
    void findsTheEndpointsInTheMetadata() {
        PdpMetadata metadata = client.metadata().orElseThrow();

        assertEquals(url.toString(), metadata.getPolicyDecisionPoint());
        assertEquals(URI.create(url + "/access/v1/evaluation"), metadata.getAccessEvaluationEndpoint());
        assertEquals(Optional.of(URI.create(url + "/access/v1/evaluations")), metadata.getAccessEvaluationsEndpoint());
        assertEquals(Optional.of(URI.create(url + "/access/v1/search/subject")), metadata.getSearchSubjectEndpoint());
        assertEquals(Optional.of(URI.create(url + "/access/v1/search/resource")), metadata.getSearchResourceEndpoint());
        assertEquals(Optional.of(URI.create(url + "/access/v1/search/action")), metadata.getSearchActionEndpoint());
    }

    @ParameterizedTest(name = "{0} {1} {2} -> {3}")
    @CsvSource({
            "alice, delete, doc-2, true",
            "bob,   read,   doc-2, true",
            "bob,   update, doc-1, true",
            "bob,   update, doc-2, false",
            "carol, read,   doc-1, true",
            "carol, update, doc-2, false",
            "dave,  read,   doc-1, false"
    })
    void decidesByTheRolesAndAttributes(String name, String action, String document, boolean expected) {
        assertEquals(expected, client.evaluate(EvaluationRequest.of(user(name), Action.of(action), document(document)))
                .getDecision());
    }

    @Test
    void deniesAnUnknownResourceType() {
        assertFalse(client.evaluate(EvaluationRequest.of(user("alice"), Action.of("read"),
                Resource.of("spreadsheet", "s-1"))).getDecision());
    }

    @Test
    void returnsEveryDecisionInOrder() {
        EvaluationsResponse response = client.evaluations(bobOnDoc2("read", "update", "delete").build());

        assertEquals(List.of(true, false, false), decisions(response));
    }

    @Test
    void stopsAtTheFirstDeny() {
        EvaluationsResponse response = client.evaluations(bobOnDoc2("read", "update", "delete")
                .semantic(EvaluationsSemantic.DENY_ON_FIRST_DENY).build());

        // The delete after the denied update is not evaluated
        assertEquals(List.of(true, false), decisions(response));
        assertFalse(response.allPermitted());
    }

    @Test
    void stopsAtTheFirstPermit() {
        EvaluationsResponse response = client.evaluations(bobOnDoc2("delete", "read", "update")
                .semantic(EvaluationsSemantic.PERMIT_ON_FIRST_PERMIT).build());

        // The update after the permitted read is not evaluated
        assertEquals(List.of(false, true), decisions(response));
        assertTrue(response.anyPermitted());
    }

    @Test
    void letsItemsOverrideTheDefaults() {
        EvaluationsResponse response = client.evaluations(EvaluationsRequest.builder()
                .subject(user("bob"))
                .action(Action.of("update"))
                .evaluation(EvaluationItem.builder().resource(document("doc-1")).build())
                .evaluation(EvaluationItem.builder().resource(document("doc-2")).build())
                .evaluation(EvaluationItem.builder().subject(user("alice")).resource(document("doc-2")).build())
                .build());

        assertEquals(List.of(true, false, true), decisions(response));
    }
}
