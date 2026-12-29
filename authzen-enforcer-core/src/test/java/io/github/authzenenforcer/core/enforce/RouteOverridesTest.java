package io.github.authzenenforcer.core.enforce;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class RouteOverridesTest {

    private final RouteOverrides overrides = RouteOverrides.builder()
            .route("/documents/{id}", PermissionSpec.builder().resourceType("document").action("view").build())
            .route("post", "/documents/{id}", PermissionSpec.builder().action("comment").build())
            .build();

    @Test
    void combinesTheMethodWithEveryMethod() {
        PermissionSpec post = overrides.forRoute("POST", "/documents/{id}");

        assertEquals(Optional.of("comment"), post.getAction());
        assertEquals(Optional.of("document"), post.getResourceType());
        assertEquals(Optional.of("view"), overrides.forRoute("GET", "/documents/{id}").getAction());
    }

    @Test
    void appliesTheValuesForGetToHead() {
        RouteOverrides exports = RouteOverrides.builder()
                .route("/exports/{id}", PermissionSpec.builder().action("view").subjectType("person").build())
                .route("GET", "/exports/{id}", PermissionSpec.builder().action("export").resourceType("export").build())
                .route("HEAD", "/exports/{id}", PermissionSpec.builder().action("probe").build())
                .route("GET", "/reports/{id}", PermissionSpec.builder().action("report").build())
                .build();

        PermissionSpec head = exports.forRoute("HEAD", "/exports/{id}");

        assertEquals(Optional.of("probe"), head.getAction());
        assertEquals(Optional.of("export"), head.getResourceType());
        assertEquals(Optional.of("person"), head.getSubjectType());
        assertEquals(Optional.of("report"), exports.forRoute("HEAD", "/reports/{id}").getAction());
    }

    @Test
    void appliesTheValuesForHeadToNoOtherMethod() {
        RouteOverrides reports = RouteOverrides.builder()
                .route("HEAD", "/reports/{id}", PermissionSpec.builder().action("probe").build())
                .route("GET", "/exports/{id}", PermissionSpec.builder().action("export").build())
                .build();

        assertEquals(PermissionSpec.none(), reports.forRoute("GET", "/reports/{id}"));
        assertEquals(PermissionSpec.none(), reports.forRoute("POST", "/exports/{id}"));
    }

    @Test
    void matchesRoutePatternsExactly() {
        assertEquals(PermissionSpec.none(), overrides.forRoute("GET", "/documents/{docId}"));
        assertEquals(PermissionSpec.none(), RouteOverrides.none().forRoute("GET", "/documents/{id}"));
    }

    @Test
    void rejectsAnEmptyMethod() {
        assertThrows(IllegalArgumentException.class,
                () -> RouteOverrides.builder().route("", "/documents", PermissionSpec.none()));
    }

    @Test
    void listsTheEntriesInTheOrderTheRoutesWereAdded() {
        PermissionSpec first = PermissionSpec.builder().action("first").build();
        PermissionSpec last = PermissionSpec.builder().action("last").build();

        List<RouteOverrides.Entry> entries = RouteOverrides.builder()
                .route("get", "/reports/{id}", first)
                .route("/documents", first)
                .route("/reports/{id}", last)
                .route("GET", "/reports/{id}", last)
                .build().getEntries();

        assertEquals(List.of("/reports/{id}", "/reports/{id}", "/documents"),
                entries.stream().map(RouteOverrides.Entry::getRoutePattern).toList());
        assertEquals(List.of(Optional.of("GET"), Optional.empty(), Optional.empty()),
                entries.stream().map(RouteOverrides.Entry::getMethod).toList());
        assertEquals(List.of(last, last, first), entries.stream().map(RouteOverrides.Entry::getSpec).toList());
        assertThrows(UnsupportedOperationException.class, entries::clear);
        assertEquals(List.of(), RouteOverrides.none().getEntries());
    }

    @ParameterizedTest
    @ValueSource(strings = {"GET", "get", "HEAD", "head", "POST", "PUT", "OPTIONS"})
    void tellsAnEntryAppliesExactlyWhenItsValuesAreUsed(String method) {
        for (String entryMethod : List.of("", "GET", "HEAD", "POST")) {
            for (String pattern : List.of("/documents/{id}", "/documents/{docId}")) {
                PermissionSpec spec = PermissionSpec.builder().action("view").build();
                RouteOverrides.Builder builder = RouteOverrides.builder();
                RouteOverrides single = (entryMethod.isEmpty() ? builder.route("/documents/{id}", spec)
                        : builder.route(entryMethod, "/documents/{id}", spec)).build();

                assertEquals(single.forRoute(method, pattern).equals(spec),
                        single.getEntries().get(0).appliesTo(method, pattern),
                        () -> "entry for '" + entryMethod + "', request " + method + " " + pattern);
            }
        }
    }

    @Test
    void appliesAnEntryForGetToHeadButNotTheOtherWayRound() {
        RouteOverrides.Entry get = entry("GET", "export");
        RouteOverrides.Entry head = entry("HEAD", "probe");

        assertTrue(get.appliesTo("HEAD", "/exports/{id}"));
        assertFalse(head.appliesTo("GET", "/exports/{id}"));
    }

    @Test
    void comparesEntriesByMethodRouteAndValues() {
        RouteOverrides.Entry entry = entry("GET", "export");

        assertEquals(entry, entry("get", "export"));
        assertEquals(entry.hashCode(), entry("get", "export").hashCode());
        assertNotEquals(entry, entry("HEAD", "export"));
        assertNotEquals(entry, entry("GET", "probe"));
        assertNotEquals(entry, RouteOverrides.builder().route("GET", "/reports/{id}", entry.getSpec()).build()
                .getEntries().get(0));
    }

    @Test
    void describesEntriesWithoutTheValuesOfContextAndProperties() {
        String text = RouteOverrides.builder()
                .route("GET", "/exports/{id}", PermissionSpec.builder().action("export")
                        .context("channel", "s3cret-context").resourceProperty("owner", "s3cret-property").build())
                .route("/documents", PermissionSpec.none())
                .build().toString();

        assertTrue(text.contains("GET /exports/{id}, PermissionSpec{action=export"), text);
        assertTrue(text.contains("Entry{/documents, "), text);
        assertTrue(text.contains("channel") && text.contains("owner"), text);
        assertFalse(text.contains("s3cret"), text);
    }

    @Test
    void rejectsValuesThatCannotBeThePathVariableTheyName() {
        assertInvalid("/reports/{id}", PermissionSpec.builder().resourceId("{reportId}"),
                "The resource id of route /reports/{id} names the path variable reportId, which the route does not have");
        assertInvalid("/reports/{id}/parts/{id}", PermissionSpec.builder().resourceId("{id}"), "has more than once");
        assertInvalid("/reports/{id}", PermissionSpec.builder().resourceId("report-{id}"),
                "combines the path variable id with other text");
        assertInvalid("/reports/{id}", PermissionSpec.builder().resourceProperty("ref", "{id}{id}"),
                "The resource property ref of route");
        assertInvalid("/reports/{id}", PermissionSpec.builder().context("nested", Map.of("ids", List.of("{other}"))),
                "The context member nested of route");
        assertInvalid("/reports/{id}", PermissionSpec.builder().action("{id}"), "The action of route");
        assertInvalid("/reports/{id}", PermissionSpec.builder().resourceType("{id}"), "set a literal value");
        assertInvalid("/reports/{id}", PermissionSpec.builder().subjectType("{id}"), "The subject type of route");
    }

    private static void assertInvalid(String pattern, PermissionSpec.Builder spec, String message) {
        String actual = assertThrows(IllegalArgumentException.class,
                () -> RouteOverrides.builder().route("GET", pattern, spec.build())).getMessage();
        assertTrue(actual.contains(message), actual);
    }

    @ParameterizedTest
    @ValueSource(strings = {"/reports/{id}", "/reports/{id:[a-z]{2}}", "/reports/{ id : \\d+ }", "/reports/{*id}",
            "/reports/{id}.{format}", "/reports/**/{id}"})
    void acceptsThePathVariablesOfEveryPattern(String pattern) {
        PermissionSpec spec = PermissionSpec.builder().resourceId("{id}").build();

        assertEquals(spec, RouteOverrides.builder().route(pattern, spec).build().forRoute("GET", pattern));
    }

    @ParameterizedTest
    @ValueSource(strings = {"{}", "{ id }", "{\"a\":1}", "id", "{", "", "{a}{b}"})
    void acceptsLiteralValues(String value) {
        PermissionSpec spec = PermissionSpec.builder().context("text", value).build();

        assertEquals(spec, RouteOverrides.builder().route("/reports/{id}", spec).build().forRoute("GET", "/reports/{id}"));
    }

    private static RouteOverrides.Entry entry(String method, String action) {
        return RouteOverrides.builder()
                .route(method, "/exports/{id}", PermissionSpec.builder().action(action).build())
                .build().getEntries().get(0);
    }
}
