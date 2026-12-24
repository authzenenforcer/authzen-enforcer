package io.github.authzenenforcer.core.enforce;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.authzenenforcer.core.model.Resource;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

class PermissionRequestTest {

    private static final Resource HANDBOOK = Resource.of("document", "handbook");

    @Test
    void keepsTheActionsInOrder() {
        PermissionRequest request = PermissionRequest.builder().resource(HANDBOOK)
                .action("read").actions(List.of("update", "delete")).build();

        assertEquals(List.of("read", "update", "delete"), request.getActions());
        assertEquals(HANDBOOK, request.getResource());
        assertTrue(request.getClaims().isEmpty());
        assertThrows(UnsupportedOperationException.class, () -> request.getActions().add("list"));
    }

    @Test
    void copiesTheClaims() {
        Map<String, Object> claims = new HashMap<>(Map.of("sub", "alice-id"));
        PermissionRequest request = PermissionRequest.builder().claims(claims).resource(HANDBOOK).action("read")
                .build();

        claims.put("sub", "mallory-id");

        assertEquals(Map.of("sub", "alice-id"), request.getClaims().orElseThrow());
        assertThrows(UnsupportedOperationException.class, () -> request.getClaims().orElseThrow().put("x", 1));
    }

    @Test
    void requiresAResourceAndAnAction() {
        assertThrows(NullPointerException.class, () -> PermissionRequest.builder().action("read").build());
        assertThrows(IllegalStateException.class, () -> PermissionRequest.builder().resource(HANDBOOK).build());
    }

    @Test
    void refusesBlankAndRepeatedActions() {
        assertThrows(IllegalArgumentException.class, () -> PermissionRequest.builder().action(" "));
        assertThrows(IllegalArgumentException.class, () -> PermissionRequest.builder().action(""));
        assertThrows(IllegalArgumentException.class, () -> PermissionRequest.builder().action("read").action("read"));
        assertThrows(IllegalArgumentException.class,
                () -> PermissionRequest.builder().actions(List.of("read", "update", "read")));
        assertThrows(NullPointerException.class, () -> PermissionRequest.builder().action(null));
    }

    @Test
    void masksTheResourceIdAndClaimValuesInItsString() {
        PermissionRequest request = PermissionRequest.builder().claims(Map.of("sub", "alice-id"))
                .resource(Resource.of("document", "salary-of-bob")).action("read\nforged").build();

        String text = request.toString();

        assertFalse(text.contains("alice-id"));
        assertFalse(text.contains("salary-of-bob"));
        assertFalse(text.contains("\n"));
        assertEquals("PermissionRequest{resourceType=document, actions=[read\\u000aforged], claims=[sub]}", text);
    }
}
