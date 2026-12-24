package io.github.authzenenforcer.interop;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.authzenenforcer.core.client.AuthZenClient;
import io.github.authzenenforcer.core.enforce.EnforcementResult;
import io.github.authzenenforcer.core.enforce.EnforcementResult.Outcome;
import io.github.authzenenforcer.core.enforce.Enforcer;
import io.github.authzenenforcer.core.enforce.PermissionRequest;
import io.github.authzenenforcer.core.model.Resource;

import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * Permission checks without a route against Keycloak: one action as an Access Evaluation request,
 * several as one Access Evaluations request that stops at the first deny; see
 * {@link KeycloakEvaluationsTest} for the realm's grants.
 */
class KeycloakPermissionTest {

    private static Enforcer enforcer;

    @BeforeAll
    static void connect() {
        KeycloakPdp pdp = KeycloakPdp.get();
        enforcer = Enforcer.builder(AuthZenClient.builder()
                .pdpUrl(pdp.realmUrl())
                .credentials(ClientCredentialsProvider.forPep(pdp))
                .build()).build();
    }

    private static EnforcementResult check(String user, String... actions) {
        return enforcer.enforce(PermissionRequest.builder()
                .claims(Map.of("sub", user))
                .resource(Resource.of("document", "doc-1"))
                .actions(List.of(actions))
                .build());
    }

    @Test
    void permitsOneAction() {
        assertEquals(Outcome.PERMITTED, check("bob", "update").getOutcome());
        assertEquals(Outcome.DENIED, check("bob", "delete").getOutcome());
    }

    @Test
    void permitsSeveralActionsOnlyWhenEveryOneIsPermitted() {
        EnforcementResult permitted = check("bob", "read", "update");
        EnforcementResult denied = check("bob", "read", "delete", "update");

        assertEquals(Outcome.PERMITTED, permitted.getOutcome());
        assertEquals("update", permitted.getRequest().orElseThrow().getAction().getName());
        assertEquals(Outcome.DENIED, denied.getOutcome());
        assertEquals("delete", denied.getRequest().orElseThrow().getAction().getName(), "the first deny decided");
        assertEquals(Map.of("reason", "deny_on_first_deny"),
                denied.getResponse().orElseThrow().getContext().orElseThrow().asMap());
    }

    @Test
    void deniesEveryActionOfAUserWithoutRoles() {
        EnforcementResult result = check("dave", "read", "update");

        assertEquals(Outcome.DENIED, result.getOutcome());
        assertTrue(result.getStatus().isPresent());
    }
}
