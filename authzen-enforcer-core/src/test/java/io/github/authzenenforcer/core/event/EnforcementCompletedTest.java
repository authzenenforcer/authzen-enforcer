package io.github.authzenenforcer.core.event;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import io.github.authzenenforcer.core.enforce.EnforcementResult.Outcome;

import java.time.Duration;
import java.time.Instant;

import org.junit.jupiter.api.Test;

class EnforcementCompletedTest {

    private static EnforcementCompleted.Builder timed() {
        return EnforcementCompleted.builder().outcome(Outcome.PERMITTED).duration(Duration.ofMillis(3))
                .time(Instant.EPOCH);
    }

    @Test
    void describesARouteByDefault() {
        EnforcementCompleted event = timed().method("GET").routePattern("/documents/{id}").build();

        assertEquals(EnforcementCompleted.Kind.ROUTE, event.getKind());
        assertEquals("GET", event.getMethod());
        assertEquals("/documents/{id}", event.getRoutePattern());
        assertEquals("EnforcementCompleted{GET /documents/{id}, PERMITTED, duration=3ms}", event.toString());
    }

    @Test
    void requiresTheMethodAndRoutePatternOfARoute() {
        assertThrows(NullPointerException.class, () -> timed().routePattern("/documents/{id}").build());
        assertThrows(NullPointerException.class, () -> timed().method("GET").build());
        assertThrows(NullPointerException.class, () -> timed().kind(EnforcementCompleted.Kind.ROUTE)
                .routePattern("/documents/{id}").build());
    }

    @Test
    void describesAPermissionCheckWithoutARoute() {
        EnforcementCompleted event = timed().kind(EnforcementCompleted.Kind.PERMISSION).build();

        assertEquals(EnforcementCompleted.Kind.PERMISSION, event.getKind());
        assertEquals("", event.getMethod());
        assertEquals("", event.getRoutePattern());
        assertEquals("EnforcementCompleted{permission, PERMITTED, duration=3ms}", event.toString());
    }

    @Test
    void keepsTheRouteOfAPermissionCheckWhenOneIsSet() {
        EnforcementCompleted event = timed().kind(EnforcementCompleted.Kind.PERMISSION)
                .method("GET").routePattern("/handbook").build();

        assertEquals("GET", event.getMethod());
        assertEquals("/handbook", event.getRoutePattern());
        assertEquals("EnforcementCompleted{permission GET /handbook, PERMITTED, duration=3ms}", event.toString());
    }

    @Test
    void refusesANullKind() {
        assertThrows(NullPointerException.class, () -> EnforcementCompleted.builder().kind(null));
    }
}
