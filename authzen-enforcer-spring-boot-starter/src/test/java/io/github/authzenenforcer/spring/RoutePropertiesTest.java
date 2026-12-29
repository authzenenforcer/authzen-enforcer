package io.github.authzenenforcer.spring;

import io.github.authzenenforcer.core.enforce.ActionMapper;
import io.github.authzenenforcer.core.enforce.PermissionSpec;
import io.github.authzenenforcer.core.enforce.RequestInferrer;
import io.github.authzenenforcer.core.enforce.RouteOverrides;
import io.github.authzenenforcer.spring.internal.ProtectedRoutesCheck;
import io.github.authzenenforcer.spring.internal.UnenforcedAnnotationsCheck;
import io.github.authzenenforcer.spring.reactive.AuthZenWebFluxAutoConfiguration;
import io.github.authzenenforcer.spring.reactive.ReactiveClaimsExtractor;
import io.github.authzenenforcer.spring.servlet.AuthZenWebMvcAutoConfiguration;
import io.github.authzenenforcer.spring.servlet.ClaimsExtractor;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.FilteredClassLoader;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.boot.test.context.runner.ReactiveWebApplicationContextRunner;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.boot.webflux.autoconfigure.WebFluxAutoConfiguration;
import org.springframework.boot.webflux.autoconfigure.error.ErrorWebFluxAutoConfiguration;
import org.springframework.boot.webmvc.autoconfigure.WebMvcAutoConfiguration;
import org.springframework.http.HttpMethod;
import org.springframework.test.web.reactive.server.WebTestClient;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import reactor.core.publisher.Mono;

import java.util.List;
import java.util.Map;
import java.util.Optional;

import static io.github.authzenenforcer.spring.AutoConfigurationTest.rootMessage;
import static io.github.authzenenforcer.spring.AutoConfigurationTest.warnings;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.request;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** The values of authzen.enforcer.routes, in Spring MVC and Spring WebFlux. */
class RoutePropertiesTest {

    private static final FakePdp PDP = new FakePdp();

    private static final String[] ROUTES = {
            "authzen.enforcer.routes[0].pattern=/documents/{id}/cancel",
            "authzen.enforcer.routes[0].methods=POST",
            "authzen.enforcer.routes[0].action=cancel",
            "authzen.enforcer.routes[0].context.channel=web",
            "authzen.enforcer.routes[1].pattern=/{tenant}/reports/{id}",
            "authzen.enforcer.routes[1].resource-type=report",
            "authzen.enforcer.routes[1].resource-id={id}",
            "authzen.enforcer.routes[1].resource-properties.tenant={tenant}"};

    private final WebApplicationContextRunner servlet = new WebApplicationContextRunner()
            .withClassLoader(new FilteredClassLoader("org.springframework.security"))
            .withConfiguration(AutoConfigurations.of(WebMvcAutoConfiguration.class, AuthZenAutoConfiguration.class,
                    AuthZenWebMvcAutoConfiguration.class))
            .withUserConfiguration(Handlers.class)
            .withBean(ClaimsExtractor.class, () -> request -> Optional.of(Map.of("sub", "bob")))
            .withPropertyValues("authzen.pdp.url=" + PDP.url(), "authzen.enforcer.enforce-all=true");

    private final ReactiveWebApplicationContextRunner reactive = new ReactiveWebApplicationContextRunner()
            .withClassLoader(new FilteredClassLoader("org.springframework.security"))
            .withConfiguration(AutoConfigurations.of(WebFluxAutoConfiguration.class,
                    ErrorWebFluxAutoConfiguration.class, AuthZenAutoConfiguration.class,
                    AuthZenWebFluxAutoConfiguration.class))
            .withUserConfiguration(Handlers.class)
            .withBean(ReactiveClaimsExtractor.class, () -> exchange -> Mono.just(Map.of("sub", "bob")))
            .withPropertyValues("authzen.pdp.url=" + PDP.url(), "authzen.enforcer.enforce-all=true");

    @AfterAll
    static void stopPdp() {
        PDP.close();
    }

    @BeforeEach
    void reset() {
        PDP.reset();
    }

    @Test
    void asksThePdpWithTheConfiguredValuesInSpringMvc() {
        servlet.withPropertyValues(ROUTES).run(context -> {
            assertNull(context.getStartupFailure());
            MockMvc mvc = MockMvcBuilders.webAppContextSetup(context).build();
            askWithTheConfiguredValues((method, path) -> mvc.perform(request(method, path)).andReturn().getResponse()
                    .getStatus());
        });
    }

    @Test
    void asksThePdpWithTheConfiguredValuesInSpringWebFlux() {
        reactive.withPropertyValues(ROUTES).run(context -> {
            assertNull(context.getStartupFailure());
            WebTestClient client = WebTestClient.bindToApplicationContext(context).build();
            askWithTheConfiguredValues((method, path) -> client.method(method).uri(path).exchange()
                    .returnResult(Void.class).getStatus().value());
        });
    }

    private static void askWithTheConfiguredValues(Requests requests) throws Exception {
        assertEquals(200, requests.status(HttpMethod.POST, "/documents/7/cancel"));
        assertEquals(Map.of("name", "cancel"), PDP.lastRequest().get("action"));
        assertEquals(Map.of("type", "documents", "id", "7"), PDP.lastRequest().get("resource"));
        assertEquals(Map.of("channel", "web"), PDP.lastRequest().get("context"));

        for (HttpMethod method : List.of(HttpMethod.GET, HttpMethod.HEAD)) {
            assertEquals(200, requests.status(method, "/acme/reports/9"));
            assertEquals(Map.of("name", "read"), PDP.lastRequest().get("action"));
            assertEquals("report", resource().get("type"));
            assertEquals("9", resource().get("id"));
            assertEquals("acme", ((Map<?, ?>) resource().get("properties")).get("tenant"));
        }

        int asked = PDP.requests().size();
        assertEquals(403, requests.status(HttpMethod.GET, "/acme/reports/" + "x".repeat(1025)));
        assertEquals(asked, PDP.requests().size());

        PDP.decide(evaluation -> false);
        assertEquals(403, requests.status(HttpMethod.POST, "/documents/7/cancel"));
    }

    @Test
    void letsTheAnnotationWinValueByValue() {
        servlet.withPropertyValues("authzen.enforcer.routes[0].pattern=/orders/{id}",
                "authzen.enforcer.routes[0].action=configured",
                "authzen.enforcer.routes[0].resource-type=order",
                "authzen.enforcer.routes[0].context.source=configured",
                "authzen.enforcer.routes[0].context.channel=web").run(context -> {
                    MockMvc mvc = MockMvcBuilders.webAppContextSetup(context).build();

                    mvc.perform(request(HttpMethod.GET, "/orders/3")).andExpect(status().isOk());
                    assertEquals(Map.of("name", "annotated"), PDP.lastRequest().get("action"));
                    assertEquals(Map.of("type", "order", "id", "3"), PDP.lastRequest().get("resource"));
                    assertEquals(Map.of("source", "annotated", "channel", "web"), PDP.lastRequest().get("context"));
                });
    }

    @Test
    void appliesWithARequestInferrerOfTheApplication() {
        servlet.withPropertyValues(ROUTES).withBean(RequestInferrer.class, RequestInferrer::defaults).run(context -> {
            MockMvc mvc = MockMvcBuilders.webAppContextSetup(context).build();

            mvc.perform(request(HttpMethod.POST, "/documents/7/cancel")).andExpect(status().isOk());
            assertEquals(Map.of("name", "cancel"), PDP.lastRequest().get("action"));
        });
    }

    @Test
    void enforcesAMethodThatTheActionMapperExemptsIfTheEntrySetsItsAction() {
        servlet.withPropertyValues("authzen.enforcer.routes[0].pattern=/orders", "authzen.enforcer.routes[0].action=list")
                .withBean(ActionMapper.class, () -> ActionMapper.builder().notEnforced("GET").build())
                .run(context -> {
                    PDP.decide(evaluation -> false);
                    MockMvc mvc = MockMvcBuilders.webAppContextSetup(context).build();

                    mvc.perform(request(HttpMethod.GET, "/orders")).andExpect(status().isForbidden());
                });
    }

    @Test
    void checksTheRoutesWithTheConfiguredValuesAtStartup() {
        List<String> without = warnings(ProtectedRoutesCheck.class,
                () -> servlet.run(context -> assertNull(context.getStartupFailure())));
        List<String> with = warnings(ProtectedRoutesCheck.class,
                () -> servlet.withPropertyValues(ROUTES).run(context -> assertNull(context.getStartupFailure())));

        assertTrue(without.stream().anyMatch(warning -> warning.contains(".cancel will be denied")), without::toString);
        assertTrue(without.stream().anyMatch(warning -> warning.contains(".report will be denied")), without::toString);
        assertEquals(List.of(), with);
    }

    @Test
    void warnsAboutConfiguredValuesThatBlurACollection() {
        List<String> warnings = warnings(ProtectedRoutesCheck.class, () -> servlet.withPropertyValues(ROUTES)
                .withPropertyValues("authzen.enforcer.routes[2].pattern=/orders",
                        "authzen.enforcer.routes[2].resource-type=order",
                        "authzen.enforcer.routes[3].pattern=/orders/{id}/items",
                        "authzen.enforcer.routes[3].resource-id={id}")
                .run(context -> assertNull(context.getStartupFailure())));

        assertEquals(2, warnings.size(), warnings::toString);
        assertTrue(warnings.stream().anyMatch(warning -> warning.startsWith(
                "authzen.enforcer.routes sets the type of the collection /orders:")), warnings::toString);
        assertTrue(warnings.stream().anyMatch(warning -> warning.startsWith("authzen.enforcer.routes takes the id of"
                + " the collection /orders/{id}/items from the request")), warnings::toString);
    }

    @Test
    void asksThePdpWithThePathVariablesOfARouteOverridesBean() {
        servlet.withBean(RouteOverrides.class, () -> RouteOverrides.builder()
                .route("/documents/{id}/cancel", PermissionSpec.builder().action("cancel").context("channel", "web").build())
                .route("GET", "/{tenant}/reports/{id}", PermissionSpec.builder()
                        .resourceType("report")
                        .resourceId("{id}")
                        .resourceProperty("tenant", "{tenant}")
                        .build())
                .build()).run(context -> {
                    assertNull(context.getStartupFailure());
                    MockMvc mvc = MockMvcBuilders.webAppContextSetup(context).build();
                    askWithTheConfiguredValues((method, path) -> mvc.perform(request(method, path)).andReturn()
                            .getResponse().getStatus());
                });
    }

    @Test
    void failsToStartWithARouteOverridesBeanThatNamesAnUnknownPathVariable() {
        servlet.withBean(RouteOverrides.class, () -> RouteOverrides.builder()
                .route("/orders/{id}", PermissionSpec.builder().resourceId("{orderId}").build())
                .build())
                .run(context -> assertFails(context.getStartupFailure(), "names the path variable orderId"));
    }

    @Test
    void warnsAboutValuesOfARouteOverridesBeanThatBlurACollection() {
        List<String> warnings = warnings(ProtectedRoutesCheck.class, () -> servlet
                .withBean(RouteOverrides.class, () -> RouteOverrides.builder()
                        .route("/documents/{id}/cancel", PermissionSpec.builder().action("cancel").build())
                        .route("/{tenant}/reports/{id}",
                                PermissionSpec.builder().resourceType("report").resourceId("{id}").build())
                        .route("/orders", PermissionSpec.builder().resourceType("order").build())
                        .route("/orders/{id}/items", PermissionSpec.builder().resourceId("{id}").build())
                        .build())
                .run(context -> assertNull(context.getStartupFailure())));

        assertEquals(2, warnings.size(), warnings::toString);
        assertTrue(warnings.stream().anyMatch(warning -> warning.startsWith(
                "The RouteOverrides bean sets the type of the collection /orders:")), warnings::toString);
        assertTrue(warnings.stream().anyMatch(warning -> warning.startsWith("The RouteOverrides bean takes the id of"
                + " the collection /orders/{id}/items from the request")), warnings::toString);
    }

    @Test
    void doesNotWarnAboutValuesThatNameASingleResource() {
        List<String> warnings = warnings(ProtectedRoutesCheck.class, () -> servlet.withPropertyValues(ROUTES)
                .withPropertyValues("authzen.enforcer.routes[2].pattern=/orders/{id}/items",
                        "authzen.enforcer.routes[2].action=read",
                        "authzen.enforcer.routes[2].resource-type=order",
                        "authzen.enforcer.routes[2].resource-id={id}")
                .run(context -> assertNull(context.getStartupFailure())));

        assertEquals(List.of(), warnings);
    }

    @Test
    void warnsAboutTheAnnotationWhereItsValuesWinOverConfiguredOnes() {
        List<String> warnings = warnings(ProtectedRoutesCheck.class, () -> servlet.withPropertyValues(ROUTES)
                .withUserConfiguration(AnnotatedCollections.class)
                .withPropertyValues("authzen.enforcer.routes[2].pattern=/boxes",
                        "authzen.enforcer.routes[2].resource-type=crate",
                        "authzen.enforcer.routes[3].pattern=/boxes/{id}/labels",
                        "authzen.enforcer.routes[3].resource-id={id}")
                .run(context -> assertNull(context.getStartupFailure())));

        // The literal id of the annotation on /boxes/{id}/labels replaces the configured one
        assertEquals(1, warnings.size(), warnings::toString);
        assertTrue(warnings.get(0).startsWith(AnnotatedCollections.class.getName()
                + ".boxes sets the type of the collection /boxes:"), warnings.get(0));
    }

    @Test
    void acceptsAnEntryForHeadOnAGetHandler() {
        servlet.withPropertyValues("authzen.enforcer.routes[0].pattern=/orders", "authzen.enforcer.routes[0].methods=HEAD",
                "authzen.enforcer.routes[0].action=probe").run(context -> {
                    assertNull(context.getStartupFailure());
                    MockMvc mvc = MockMvcBuilders.webAppContextSetup(context).build();

                    mvc.perform(request(HttpMethod.HEAD, "/orders")).andExpect(status().isOk());
                    assertEquals(Map.of("name", "probe"), PDP.lastRequest().get("action"));
                    mvc.perform(request(HttpMethod.GET, "/orders")).andExpect(status().isOk());
                    assertEquals(Map.of("name", "list"), PDP.lastRequest().get("action"));
                });
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', textBlock = """
            /documnets/{id}/cancel | POST    | which no handler is mapped to
            /documents/{id}/cancel | PUT     | whose handlers are mapped to other methods
            /anything              | OPTIONS | whose handlers are mapped to other methods
            /anything              | PSOT    | whose handlers are mapped to other methods
            /public/{id}           | GET     | whose handler is not enforced
            /skipped               | GET     | whose handler is not enforced
            """)
    void failsToStartWithAnEntryThatAppliesToNoEnforcedRoute(String pattern, String method, String problem) {
        String[] entry = {"authzen.enforcer.exclude-paths=/public/**", "authzen.enforcer.routes[0].pattern=" + pattern,
                "authzen.enforcer.routes[0].methods=" + method, "authzen.enforcer.routes[0].action=view"};
        String message = "authzen.enforcer.routes sets values that would have no effect: " + method + " " + pattern + ", "
                + problem;

        servlet.withPropertyValues(entry).run(context -> assertFails(context.getStartupFailure(), message));
        reactive.withPropertyValues(entry).run(context -> assertFails(context.getStartupFailure(), message));
    }

    @Test
    void failsToStartWithOneIneffectiveMethodOfAnEntry() {
        servlet.withPropertyValues("authzen.enforcer.routes[0].pattern=/documents/{id}/cancel",
                "authzen.enforcer.routes[0].methods=POST,DELETE", "authzen.enforcer.routes[0].action=cancel")
                .run(context -> assertFails(context.getStartupFailure(), "no effect: DELETE /documents/{id}/cancel, "));
    }

    @Test
    void onlyWarnsAboutAnEntryThatMayBeOnTheManagementPort() {
        List<String> warnings = warnings(ProtectedRoutesCheck.class, () -> servlet.withPropertyValues(ROUTES)
                .withPropertyValues("management.server.port=9000", "authzen.enforcer.routes[2].pattern=/actuator/info",
                        "authzen.enforcer.routes[2].action=inspect")
                .run(context -> assertNull(context.getStartupFailure())));

        assertEquals(1, warnings.size(), warnings::toString);
        assertTrue(warnings.get(0).startsWith("authzen.enforcer.routes sets values for /actuator/info, which may be"),
                warnings.get(0));
    }

    @Test
    void failsToStartWithPropertiesAndARouteOverridesBean() {
        servlet.withPropertyValues(ROUTES).withBean(RouteOverrides.class, () -> RouteOverrides.builder().build())
                .run(context -> assertFails(context.getStartupFailure(), "in a RouteOverrides bean; use one of them"));
    }

    @Test
    void failsToStartWithAnInvalidEntry() {
        reactive.withPropertyValues("authzen.enforcer.routes[0].pattern=/orders", "authzen.enforcer.routes[0].actoin=list")
                .run(context -> assertFails(context.getStartupFailure(), "has the unknown property actoin"));
    }

    @Test
    void warnsAboutEntriesOfARouteOverridesBeanWithoutEffect() {
        List<String> warnings = warnings(ProtectedRoutesCheck.class, () -> servlet
                .withBean(RouteOverrides.class, () -> RouteOverrides.builder()
                        .route("/documents/{id}/cancel", PermissionSpec.builder().action("cancel").build())
                        .route("/{tenant}/reports/{id}",
                                PermissionSpec.builder().resourceType("report").resourceId("all").build())
                        .route("GET", "/ordres", PermissionSpec.builder().action("list").build())
                        .build())
                .run(context -> assertNull(context.getStartupFailure())));

        assertEquals(List.of("The RouteOverrides bean sets values that have no effect: GET /ordres, which no handler is"
                + " mapped to"), warnings);
    }

    @Test
    void warnsAboutEntriesOfApplicationsWithoutWebEnforcement() {
        List<String> warnings = warnings(UnenforcedAnnotationsCheck.class, () -> new ApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(AuthZenAutoConfiguration.class))
                .withPropertyValues(ROUTES)
                .withPropertyValues("authzen.pdp.url=" + PDP.url())
                .run(context -> assertNull(context.getStartupFailure())));

        assertEquals(List.of("authzen.enforcer.routes has no effect: this application has no Spring MVC or Spring WebFlux"
                + " enforcement"), warnings);
    }

    private static Map<?, ?> resource() {
        return (Map<?, ?>) PDP.lastRequest().get("resource");
    }

    private static void assertFails(Throwable failure, String message) {
        assertNotNull(failure);
        assertTrue(rootMessage(failure).contains(message), rootMessage(failure));
    }

    private interface Requests {

        int status(HttpMethod method, String path) throws Exception;
    }

    @RestController
    static class AnnotatedCollections {

        @CheckPermission(resourceType = "box")
        @GetMapping("/boxes")
        String boxes() {
            return "boxes";
        }

        @CheckPermission(resourceId = "'labels'")
        @GetMapping("/boxes/{id}/labels")
        String labels() {
            return "labels";
        }
    }

    @RestController
    static class Handlers {

        @PostMapping("/documents/{id}/cancel")
        String cancel() {
            return "cancelled";
        }

        @GetMapping("/{tenant}/reports/{id}")
        String report() {
            return "report";
        }

        @GetMapping("/orders")
        String orders() {
            return "orders";
        }

        @CheckPermission(action = "annotated", context = "source='annotated'")
        @GetMapping("/orders/{id}")
        String order() {
            return "order";
        }

        @GetMapping("/orders/{id}/items")
        String items() {
            return "items";
        }

        @RequestMapping("/anything")
        String anything() {
            return "anything";
        }

        @GetMapping("/public/{id}")
        String open() {
            return "public";
        }

        @SkipPermissionCheck
        @GetMapping("/skipped")
        String skipped() {
            return "skipped";
        }
    }
}
