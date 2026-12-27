package io.github.authzenenforcer.interop;

import static io.github.authzenenforcer.interop.OpaPdp.document;
import static io.github.authzenenforcer.interop.OpaPdp.user;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.authzenenforcer.core.client.AuthZenClient;
import io.github.authzenenforcer.core.model.Action;
import io.github.authzenenforcer.core.model.ActionSearchRequest;
import io.github.authzenenforcer.core.model.EvaluationRequest;
import io.github.authzenenforcer.core.model.PageRequest;
import io.github.authzenenforcer.core.model.Resource;
import io.github.authzenenforcer.core.model.ResourceSearchRequest;
import io.github.authzenenforcer.core.model.SearchResponse;
import io.github.authzenenforcer.core.model.Subject;
import io.github.authzenenforcer.core.model.SubjectSearchRequest;
import java.util.List;
import java.util.Optional;
import java.util.stream.Stream;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * The Subject, Resource and Action Search APIs against OPA, the only PDP of the interop tests that
 * offers them; see {@link OpaPdp} for the callers and the documents. OPA sorts the results by id or
 * name.
 */
class OpaSearchTest {

    private static AuthZenClient client;

    @BeforeAll
    static void connect() {
        client = AuthZenClient.builder().pdpUrl(OpaPdp.get().url()).build();
    }

    private static SubjectSearchRequest readersOfDoc1(int pageSize) {
        return SubjectSearchRequest.builder()
                .subjectType("user")
                .action(Action.of("read"))
                .resource(document("doc-1"))
                .page(PageRequest.ofLimit(pageSize))
                .build();
    }

    private static List<String> ids(SearchResponse<Subject> response) {
        return response.getResults().stream().map(Subject::getId).toList();
    }

    @Test
    void findsTheSubjects() {
        SearchResponse<Subject> updaters = client.searchSubjects(
                SubjectSearchRequest.of("user", Action.of("update"), document("doc-1")));

        assertEquals(List.of(Subject.of("user", "alice"), Subject.of("user", "bob")), updaters.getResults());
        assertEquals(Optional.empty(), updaters.getNextPageToken());
    }

    @Test
    void findsTheResources() {
        SearchResponse<Resource> updatable = client.searchResources(ResourceSearchRequest.builder()
                .subject(user("bob")).action(Action.of("update")).resourceType("document").build());

        assertEquals(List.of(Resource.of("document", "doc-1"), Resource.of("document", "doc-3")),
                updatable.getResults());
        // What a search finds, an evaluation permits
        assertTrue(client.evaluate(EvaluationRequest.of(user("bob"), Action.of("update"), document("doc-3")))
                .getDecision());
    }

    @Test
    void findsTheActions() {
        SearchResponse<Action> actions = client.searchActions(
                ActionSearchRequest.of(user("bob"), document("doc-1")));

        assertEquals(List.of(Action.of("read"), Action.of("update")), actions.getResults());
    }

    @Test
    void findsNothingForACallerWithoutRoles() {
        SearchResponse<Action> actions = client.searchActions(
                ActionSearchRequest.of(user("dave"), document("doc-1")));

        assertEquals(List.of(), actions.getResults());
    }

    @Test
    void asksForTheNextPageWithTheTokenOfThePdp() {
        SubjectSearchRequest request = readersOfDoc1(2);

        SearchResponse<Subject> first = client.searchSubjects(request);
        SearchResponse<Subject> second = client.searchSubjects(
                request.withPageToken(first.getNextPageToken().orElseThrow()));

        assertEquals(List.of("alice", "bob"), ids(first));
        assertEquals(List.of("carol"), ids(second));
        assertEquals(Optional.empty(), second.getNextPageToken());
    }

    @Test
    void walksAllPages() {
        try (Stream<Subject> readers = client.searchAllSubjects(readersOfDoc1(1))) {
            assertEquals(List.of("alice", "bob", "carol"), readers.map(Subject::getId).toList());
        }
    }
}
