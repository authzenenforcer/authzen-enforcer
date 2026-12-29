package io.github.authzenenforcer.core.enforce;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.Optional;

import org.junit.jupiter.api.Test;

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
}
