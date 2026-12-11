package io.github.authzenenforcer.core.model;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Map;

import org.junit.jupiter.api.Test;

class ResourceTest {

    @Test
    void createsResourceWithoutProperties() {
        Resource resource = Resource.of("account", "123");

        assertEquals("account", resource.getType());
        assertEquals("123", resource.getId());
        assertTrue(resource.getProperties().isEmpty());
    }

    @Test
    void buildsResourceWithNestedProperties() {
        Resource resource = Resource.builder()
                .type("book")
                .id("123")
                .property("library_record", Map.of("title", "AuthZEN in Action"))
                .build();

        assertEquals(Map.of("library_record", Map.of("title", "AuthZEN in Action")), resource.getProperties());
    }

    @Test
    void rejectsMissingRequiredFields() {
        assertThrows(IllegalStateException.class, () -> Resource.builder().id("123").build());
        assertThrows(IllegalStateException.class, () -> Resource.builder().type("account").build());
    }

    @Test
    void acceptsEmptyStringsAsTheSpecificationDoes() {
        Resource resource = Resource.of("", "");

        assertEquals("", resource.getType());
        assertEquals("", resource.getId());
    }

    @Test
    void masksPropertyValuesInToString() {
        Resource resource = Resource.builder().type("patient").id("42").property("name", "Alice").build();

        assertEquals("Resource{type=patient, id=42, properties={name=***}}", resource.toString());
    }

    @Test
    void escapesControlCharactersInToString() {
        // In search results the PDP chooses these strings, so they must not forge log lines
        Resource resource = Resource.builder().type("doc\nforged").id("42\r\nforged")
                .property("na\nme", "Alice").build();

        assertEquals("Resource{type=doc\\u000aforged, id=42\\u000d\\u000aforged, properties={na\\u000ame=***}}",
                resource.toString());
    }

    @Test
    void implementsValueEquality() {
        assertEquals(Resource.of("account", "123"), Resource.of("account", "123"));
        assertEquals(Resource.of("account", "123").hashCode(), Resource.of("account", "123").hashCode());
        assertNotEquals(Resource.of("account", "123"), Resource.of("account", "124"));
    }
}
