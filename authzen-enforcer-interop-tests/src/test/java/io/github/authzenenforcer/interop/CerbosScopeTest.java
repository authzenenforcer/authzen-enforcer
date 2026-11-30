package io.github.authzenenforcer.interop;

import static io.github.authzenenforcer.interop.CerbosEvaluationTest.user;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.authzenenforcer.core.client.AuthZenClient;
import io.github.authzenenforcer.core.model.Action;
import io.github.authzenenforcer.core.model.Context;
import io.github.authzenenforcer.core.model.EvaluationItem;
import io.github.authzenenforcer.core.model.EvaluationRequest;
import io.github.authzenenforcer.core.model.EvaluationResponse;
import io.github.authzenenforcer.core.model.EvaluationsRequest;
import io.github.authzenenforcer.core.model.EvaluationsResponse;
import io.github.authzenenforcer.core.model.Resource;
import io.github.authzenenforcer.core.model.Subject;

import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * The Cerbos extensions of an AuthZEN request: the scope and the version of the policies, chosen
 * with the resource properties {@code cerbos.scope} and {@code cerbos.policyVersion}, and the
 * evaluation metadata that {@code "cerbos.includeMeta": true} in the context returns.
 *
 * <p>The root policy grants {@code read} to editors and has no {@code archive} rule; the scope
 * {@code acme} grants {@code archive} to editors of the tenant acme; version {@code v2} grants
 * {@code read} to admins only. bob is an editor of acme, eve an editor of globex, alice an admin.
 */
class CerbosScopeTest {

    private static AuthZenClient client;

    @BeforeAll
    static void connect() {
        client = AuthZenClient.builder().pdpUrl(CerbosPdp.get().url()).build();
    }

    private static Subject editor(String name, String tenant) {
        return Subject.builder().type("user").id(name)
                .property("cerbos.roles", List.of("editor"))
                .property("department", "sales")
                .property("tenant", tenant)
                .build();
    }

    private static Subject bob() {
        return editor("bob", "acme");
    }

    private static Resource document(Map<String, Object> properties) {
        Resource.Builder builder = Resource.builder().type("document").id("doc-1").property("department", "sales");
        properties.forEach(builder::property);
        return builder.build();
    }

    private static EvaluationResponse evaluate(Subject subject, String action, Resource resource, Context context) {
        return client.evaluate(EvaluationRequest.builder()
                .subject(subject)
                .action(Action.of(action))
                .resource(resource)
                .context(context)
                .build());
    }

    private static boolean decide(Subject subject, String action, Map<String, Object> resourceProperties) {
        return evaluate(subject, action, document(resourceProperties), Context.empty()).getDecision();
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> meta(EvaluationResponse response, String action) {
        Map<String, Object> cerbosResponse =
                (Map<String, Object>) response.getContext().orElseThrow().asMap().get("cerbos.response");
        Map<String, Object> result = ((List<Map<String, Object>>) cerbosResponse.get("results")).get(0);
        Map<String, Object> actions = (Map<String, Object>) ((Map<String, Object>) result.get("meta")).get("actions");
        return (Map<String, Object>) actions.get(action);
    }

    @Test
    void aScopedPolicyGrantsWhatTheTenantAdds() {
        assertTrue(decide(bob(), "archive", Map.of("cerbos.scope", "acme")));
        assertFalse(decide(bob(), "archive", Map.of()));
    }

    @Test
    void aScopeDoesNotTellWhoTheCallerIs() {
        // The policy of acme compares the caller's tenant with the scope; without the condition, any
        // editor would archive the documents of acme
        assertFalse(decide(editor("eve", "globex"), "archive", Map.of("cerbos.scope", "acme")));
    }

    @Test
    void aScopeKeepsTheRulesOfItsParent() {
        assertTrue(decide(bob(), "read", Map.of("cerbos.scope", "acme")));
    }

    @Test
    void aScopeWithoutPoliciesDeniesEverything() {
        // Even what the root policy grants: Cerbos finds no policy for the scope
        assertFalse(decide(bob(), "read", Map.of("cerbos.scope", "globex")));
    }

    @Test
    void theScopeOfTheSubjectDoesNotChooseResourcePolicies() {
        // It chooses principal policies, of which these tests have none
        Subject scoped = Subject.builder().type("user").id("bob")
                .property("cerbos.roles", List.of("editor"))
                .property("tenant", "acme")
                .property("cerbos.scope", "acme")
                .build();

        assertFalse(decide(scoped, "archive", Map.of()));
    }

    @Test
    void thePolicyVersionChoosesThePolicy() {
        assertTrue(decide(bob(), "read", Map.of()));
        assertFalse(decide(bob(), "read", Map.of("cerbos.policyVersion", "v2")));
        assertTrue(decide(user("alice"), "read", Map.of("cerbos.policyVersion", "v2")));
        // A version without a policy denies everything
        assertFalse(decide(user("alice"), "read", Map.of("cerbos.policyVersion", "v9")));
    }

    @Test
    void includeMetaReturnsThePolicyThatMatched() {
        Context includeMeta = Context.of(Map.of("cerbos.includeMeta", true));

        EvaluationResponse permitted = evaluate(bob(), "archive", document(Map.of("cerbos.scope", "acme")),
                includeMeta);
        EvaluationResponse denied = evaluate(bob(), "read", document(Map.of("cerbos.scope", "globex")),
                includeMeta);

        assertTrue(permitted.getDecision());
        assertEquals("resource.document.vdefault/acme", meta(permitted, "archive").get("matchedPolicy"));
        assertEquals("acme", meta(permitted, "archive").get("matchedScope"));
        assertFalse(denied.getDecision());
        assertEquals("NO_MATCH", meta(denied, "read").get("matchedPolicy"));
    }

    @Test
    void includeMetaMustBeABoolean() {
        EvaluationResponse response = evaluate(bob(), "read", document(Map.of()),
                Context.of(Map.of("cerbos.includeMeta", "true")));

        assertTrue(response.getDecision());
        assertTrue(response.getContext().isEmpty());
    }

    @Test
    void includeMetaInTheDefaultsOfABatchReturnsItForEveryEvaluation() {
        EvaluationsResponse responses = client.evaluations(EvaluationsRequest.builder()
                .subject(bob())
                .resource(document(Map.of("cerbos.scope", "acme")))
                .context(Context.of(Map.of("cerbos.includeMeta", true)))
                .evaluation(EvaluationItem.builder().action(Action.of("archive")).build())
                .evaluation(EvaluationItem.builder().action(Action.of("delete")).build())
                .build());

        assertTrue(responses.isPermitted(0));
        assertFalse(responses.isPermitted(1));
        assertEquals("resource.document.vdefault/acme",
                meta(responses.get(0).orElseThrow(), "archive").get("matchedPolicy"));
        assertEquals("resource.document.vdefault/acme",
                meta(responses.get(1).orElseThrow(), "delete").get("matchedPolicy"));
    }
}
