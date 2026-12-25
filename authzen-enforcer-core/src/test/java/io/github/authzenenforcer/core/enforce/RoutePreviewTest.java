package io.github.authzenenforcer.core.enforce;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

import io.github.authzenenforcer.core.model.Resource;

import java.util.List;
import java.util.Optional;

import org.junit.jupiter.api.Test;

class RoutePreviewTest {

    @Test
    void equalsAPreviewWithTheSameValues() {
        RoutePreview preview = RoutePreview.evaluate("read", Resource.of("documents", "{id}"), false,
                List.of(Resource.of("tenants", "{t}")));

        assertEquals(preview, RoutePreview.evaluate("read", Resource.of("documents", "{id}"), false,
                List.of(Resource.of("tenants", "{t}"))));
        assertEquals(preview.hashCode(), RoutePreview.evaluate("read", Resource.of("documents", "{id}"), false,
                List.of(Resource.of("tenants", "{t}"))).hashCode());
        assertNotEquals(preview, RoutePreview.evaluate("delete", Resource.of("documents", "{id}"), false, List.of()));
        assertNotEquals(RoutePreview.refused("a"), RoutePreview.refused("b"));
        assertNotEquals(RoutePreview.notEnforced(), "NOT_ENFORCED");
        assertEquals(RoutePreview.notEnforced(), RoutePreview.notEnforced());
    }

    @Test
    void namesItsValuesInToString() {
        assertEquals("RoutePreview{EVALUATE, action=list, resource=collection:documents, collection,"
                        + " ancestors=[" + Resource.of("tenants", "{t}") + "]}",
                RoutePreview.evaluate("list", Resource.of("collection", "documents"), true,
                        List.of(Resource.of("tenants", "{t}"))).toString());
        assertEquals("RoutePreview{REFUSED, why}", RoutePreview.refused("why").toString());
        assertEquals("RoutePreview{NOT_ENFORCED}", RoutePreview.notEnforced().toString());
        assertEquals("RoutePreview{EVALUATE}", RoutePreview.evaluateUnknownResource(Optional.empty()).toString());
    }
}
