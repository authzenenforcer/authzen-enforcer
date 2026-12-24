package io.github.authzenenforcer.interop;

import static org.junit.jupiter.api.Assertions.assertEquals;

import io.github.authzenenforcer.core.client.AuthZenClient;
import io.github.authzenenforcer.core.enforce.EnforcementResult;
import io.github.authzenenforcer.core.enforce.EnforcementResult.Outcome;
import io.github.authzenenforcer.core.enforce.Enforcer;
import io.github.authzenenforcer.core.enforce.PermissionRequest;
import io.github.authzenenforcer.core.enforce.RequestInferrer;
import io.github.authzenenforcer.core.enforce.SubjectResolver;

import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * Permission checks without a route against Cerbos, with the subject resolved from claims: the
 * roles go to the flat property {@code cerbos.roles}, the department to a principal attribute; see
 * {@link CerbosEvaluationTest} for the policy.
 */
class CerbosPermissionTest {

    private static Enforcer enforcer;

    @BeforeAll
    static void connect() {
        RequestInferrer inferrer = RequestInferrer.builder()
                .subjectResolver(SubjectResolver.claims()
                        .property("cerbos.roles", "roles")
                        .property("department", "department")
                        .build())
                .build();
        enforcer = Enforcer.builder(AuthZenClient.builder().pdpUrl(CerbosPdp.get().url()).build())
                .inferrer(inferrer)
                .build();
    }

    private static EnforcementResult check(String document, String... actions) {
        return enforcer.enforce(PermissionRequest.builder()
                .claims(Map.of("sub", "bob", "roles", List.of("editor"), "department", "sales"))
                .resource(CerbosEvaluationTest.document(document))
                .actions(List.of(actions))
                .build());
    }

    @Test
    void permitsOneAction() {
        assertEquals(Outcome.PERMITTED, check("doc-1", "update").getOutcome());
        assertEquals(Outcome.DENIED, check("doc-2", "update").getOutcome());
    }

    @Test
    void permitsSeveralActionsOnlyWhenEveryOneIsPermitted() {
        EnforcementResult ownDepartment = check("doc-1", "read", "update");
        EnforcementResult otherDepartment = check("doc-2", "read", "update", "delete");

        assertEquals(Outcome.PERMITTED, ownDepartment.getOutcome());
        assertEquals(Outcome.DENIED, otherDepartment.getOutcome());
        assertEquals("update", otherDepartment.getRequest().orElseThrow().getAction().getName(),
                "the first deny decided");
    }
}
