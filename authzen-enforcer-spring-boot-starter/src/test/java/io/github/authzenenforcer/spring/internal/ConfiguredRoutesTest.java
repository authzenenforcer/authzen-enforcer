package io.github.authzenenforcer.spring.internal;

import io.github.authzenenforcer.core.enforce.PermissionSpec;
import io.github.authzenenforcer.core.enforce.RouteOverrides;
import io.github.authzenenforcer.spring.AuthZenProperties;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.context.properties.source.ConfigurationPropertySources;
import org.springframework.boot.env.YamlPropertySourceLoader;
import org.springframework.core.env.StandardEnvironment;
import org.springframework.core.env.SystemEnvironmentPropertySource;
import org.springframework.core.io.ByteArrayResource;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The entries of authzen.enforcer.routes, bound from YAML as Spring Boot binds them. */
class ConfiguredRoutesTest {

    @Test
    void givesTheValuesOfARouteWithItsPathVariables() {
        ConfiguredRoutes routes = routes("""
                - pattern: /tenants/{tenant}/documents/{id:[a-z0-9]+}/cancel
                  methods: [post, PUT]
                  action: cancel
                  resource-type: document
                  resource-id: "{id}"
                  subject-type: member
                  resource-properties:
                    tenant: "{tenant}"
                    level: 3
                    internal: true
                    "[cerbos.scope]": acme
                  context:
                    channel: web
                    note: "{not a variable}"
                """);
        String pattern = "/tenants/{tenant}/documents/{id:[a-z0-9]+}/cancel";

        PermissionSpec spec = routes.forRequest("PUT", pattern, Map.of("tenant", "acme", "id", "d7"));

        assertEquals(PermissionSpec.builder().action("cancel").resourceType("document").resourceId("d7")
                .subjectType("member").resourceProperty("tenant", "acme").resourceProperty("level", 3)
                .resourceProperty("internal", true).resourceProperty("cerbos.scope", "acme")
                .context("channel", "web").context("note", "{not a variable}").build(), spec);
        assertEquals(PermissionSpec.none(), routes.forRequest("DELETE", pattern, Map.of("tenant", "acme", "id", "d7")));
        assertEquals(Optional.of("{id}"), routes.forCheck("POST", pattern).getResourceId());
    }

    @Test
    void combinesTheEntryForAMethodWithTheOneForEveryMethodAndUsesGetForHead() {
        ConfiguredRoutes routes = routes("""
                - pattern: /reports/{id}
                  resource-type: report
                - pattern: /reports/{id}
                  methods: GET
                  action: export
                """);

        PermissionSpec head = routes.forRequest("HEAD", "/reports/{id}", Map.of("id", "1"));

        assertEquals(Optional.of("export"), head.getAction());
        assertEquals(Optional.of("report"), head.getResourceType());
        assertEquals(List.of(Optional.empty(), Optional.of("GET")),
                routes.getEntries().stream().map(RouteOverrides.Entry::getMethod).toList());
    }

    @Test
    void readsTheRestOfAPathAsAVariable() {
        ConfiguredRoutes routes = routes("""
                - pattern: /files/{*path}
                  resource-type: file
                  resource-id: "{path}"
                """);

        assertEquals(Optional.of("/a/b"),
                routes.forRequest("GET", "/files/{*path}", Map.of("path", "/a/b")).getResourceId());
    }

    @Test
    void refusesARequestWithAnInvalidPathVariableAlsoIfNoValueUsesIt() {
        ConfiguredRoutes routes = routes("""
                - pattern: /{tenant}/documents
                  resource-type: collection
                  resource-id: documents
                """);
        String tooLong = "x".repeat(1025);

        for (String value : List.of("", "a\u0000b", tooLong)) {
            ConfiguredRoutes.InvalidVariable refused = assertThrows(ConfiguredRoutes.InvalidVariable.class,
                    () -> routes.forRequest("GET", "/{tenant}/documents", Map.of("tenant", value)));
            assertTrue(refused.getMessage().startsWith("The path variable tenant of a request to /{tenant}/documents is "),
                    refused.getMessage());
            assertFalse(refused.getMessage().contains("\u0000") || refused.getMessage().contains(tooLong));
        }
        // Other routes are left to the inference
        assertEquals(PermissionSpec.none(), routes.forRequest("GET", "/documents/{id}", Map.of("id", "")));
    }

    @Test
    void refusesARequestWithoutThePathVariable() {
        ConfiguredRoutes routes = routes("""
                - pattern: /documents/{id}
                  context:
                    document: "{id}"
                """);

        assertThrows(ConfiguredRoutes.InvalidVariable.class,
                () -> routes.forRequest("GET", "/documents/{id}", Map.of()));
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', quoteCharacter = '`', textBlock = """
            action: view                                                   | has no pattern
            pattern: /a                                                    | sets no value for /a
            pattern: /a, action: ""                                        | .action must not be blank
            pattern: /a, action: " view"                                   | .action must not be blank, or start or end
            pattern: " ", action: view                                     | .pattern must not be blank
            pattern: "/a/{id", action: view                                | has an invalid pattern
            pattern: "/a/id}", action: view                                | has an invalid pattern
            pattern: /a, methods: [], action: view                         | names no method in methods
            pattern: /a, methods: , action: view                           | names no method in methods
            pattern: /a, methods: [" "], action: view                      | .methods must not be blank
            pattern: /a, methods: [GET, get], action: view                 | is the second entry for GET /a
            pattern: "/a/{id}", action: "{id}"                             | .action cannot be a path variable
            pattern: "/a/{id}", resource-type: "{id}"                      | .resource-type cannot be a path variable
            pattern: "/a/{id}", subject-type: "{id}"                       | .subject-type cannot be a path variable
            pattern: "/a/{id}", resource-id: "{key}"                       | .resource-id names the path variable key
            pattern: "/a/{id}", resource-id: "doc-{id}"                    | .resource-id combines the path variable id
            pattern: "/a/{id}", context: {k: "{key}"}                      | .context[k] names the path variable key
            pattern: /a, context: {k: ""}                                  | .context[k] must not be blank
            pattern: /a, context: {k: [1, 2]}                              | .context[k] must be a string, a number
            pattern: /a, resource-properties: {k: {n: 1}}                  | .resource-properties[k] must be a string
            pattern: /a, resource-properties: {k: .nan}                    | has a value that is not JSON-compatible
            pattern: "/a/{id}", action: view, resource-id: {id}            | .resource-id must be a single value; in YAML
            pattern: /a, action: view, resource: document                  | has the unknown property resource
            """)
    void rejectsAnInvalidEntry(String entry, String problem) {
        IllegalStateException failure = assertThrows(IllegalStateException.class, () -> routes("- {" + entry + "}\n"));

        assertTrue(failure.getMessage().startsWith("authzen.enforcer.routes[0]"), failure.getMessage());
        assertTrue(failure.getMessage().contains(problem), failure.getMessage());
    }

    @Test
    void rejectsASecondEntryForTheSameRoute() {
        IllegalStateException failure = assertThrows(IllegalStateException.class, () -> routes("""
                - {pattern: /a, action: view}
                - {pattern: /a, methods: GET, action: view}
                - {pattern: /a, action: list}
                """));

        assertEquals("authzen.enforcer.routes[2] is the second entry for every method of /a", failure.getMessage());
    }

    @Test
    void acceptsNamesInEveryFormThatSpringBootBinds() {
        assertEquals(Optional.of("d"), routes("- {pattern: /a, resourceId: d}\n")
                .forCheck("GET", "/a").getResourceId());
        assertEquals(Optional.of("d"), routes("- {pattern: /a, resource_id: d}\n")
                .forCheck("GET", "/a").getResourceId());
        assertTrue(routes("[]").isEmpty());
    }

    @Test
    void acceptsEnvironmentVariablesThatSpringBootBinds() {
        PermissionSpec spec = PermissionSpec.builder().resourceType("report").resourceId("r").subjectType("member")
                .resourceProperty("level", "3").build();

        assertEquals(spec, variables(Map.of("RESOURCE_TYPE", "report", "RESOURCE_ID", "r", "SUBJECT_TYPE", "member",
                "RESOURCEPROPERTIES_LEVEL", "3")).forCheck("GET", "/a"));
        assertEquals(spec, variables(Map.of("RESOURCETYPE", "report", "RESOURCEID", "r", "SUBJECTTYPE", "member",
                "RESOURCEPROPERTIES_LEVEL", "3")).forCheck("GET", "/a"));
    }

    @Test
    void rejectsAnEnvironmentVariableThatSpringBootIgnores() {
        IllegalStateException failure = assertThrows(IllegalStateException.class,
                () -> variables(Map.of("ACTION", "view", "RESOURCE_PROPERTIES_LEVEL", "3")));

        assertEquals("authzen.enforcer.routes[0] has the unknown property resource", failure.getMessage());
    }

    @Test
    void rejectsRoutesThatAreNoList() {
        IllegalStateException failure = assertThrows(IllegalStateException.class,
                () -> routes("cancel: {pattern: /a, action: cancel}\n"));

        assertEquals("authzen.enforcer.routes must be a list, but has the key cancel", failure.getMessage());
    }

    @Test
    void rejectsANestedValueAlsoIfTheEntrySetsTheSameProperty() {
        assertThrows(IllegalStateException.class,
                () -> routes("- {pattern: /a, resource-type: report, resource: {type: document}}\n"));
    }

    private static ConfiguredRoutes variables(Map<String, Object> entry) {
        Map<String, Object> variables = new HashMap<>(Map.of("AUTHZEN_ENFORCER_ROUTES_0_PATTERN", "/a"));
        entry.forEach((name, value) -> variables.put("AUTHZEN_ENFORCER_ROUTES_0_" + name, value));
        StandardEnvironment environment = new StandardEnvironment();
        environment.getPropertySources().replace(StandardEnvironment.SYSTEM_ENVIRONMENT_PROPERTY_SOURCE_NAME,
                new SystemEnvironmentPropertySource(StandardEnvironment.SYSTEM_ENVIRONMENT_PROPERTY_SOURCE_NAME,
                        variables));
        return routes(environment);
    }

    private static ConfiguredRoutes routes(String entries) {
        String yaml = "authzen:\n  enforcer:\n    routes:\n" + entries.indent(6);
        StandardEnvironment environment = new StandardEnvironment();
        try {
            new YamlPropertySourceLoader().load("test", new ByteArrayResource(yaml.getBytes(StandardCharsets.UTF_8)))
                    .forEach(environment.getPropertySources()::addFirst);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        return routes(environment);
    }

    private static ConfiguredRoutes routes(StandardEnvironment environment) {
        ConfigurationPropertySources.attach(environment);
        return ConfiguredRoutes.of(Binder.get(environment).bindOrCreate("authzen", AuthZenProperties.class), environment);
    }
}
