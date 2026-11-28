package io.github.authzenenforcer.spring;

import io.github.authzenenforcer.spring.app.TestApplication;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.ApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.http.MediaType;
import org.springframework.http.client.MultipartBodyBuilder;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.web.server.ServerHttpSecurity;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.ReactiveJwtDecoder;
import org.springframework.security.test.web.reactive.server.SecurityMockServerConfigurers.JwtMutator;
import org.springframework.security.web.server.SecurityWebFilterChain;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.reactive.server.WebTestClient;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.reactive.function.BodyInserters;
import org.springframework.web.server.ServerWebExchange;

import reactor.core.publisher.Mono;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.security.test.web.reactive.server.SecurityMockServerConfigurers.mockJwt;
import static org.springframework.security.test.web.reactive.server.SecurityMockServerConfigurers.springSecurity;

@SpringBootTest(classes = {TestApplication.class, ReactiveSecurityEnforcementTest.Security.class,
        ReactiveSecurityEnforcementTest.Reactive.class},
        properties = "spring.main.web-application-type=reactive")
class ReactiveSecurityEnforcementTest {

    private static final FakePdp PDP = new FakePdp();

    private WebTestClient client;

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        registry.add("authzen.pdp.url", PDP::url);
        registry.add("authzen.enforcer.subject.properties.roles", () -> "realm_access.roles");
    }

    @AfterAll
    static void stopPdp() {
        PDP.close();
    }

    @BeforeEach
    void setUp(@Autowired ApplicationContext context) {
        PDP.reset();
        client = WebTestClient.bindToApplicationContext(context).apply(springSecurity()).configureClient().build();
    }

    private static JwtMutator alice() {
        return mockJwt().jwt(token -> token.subject("alice")
                .claim("realm_access", Map.of("roles", List.of("editor")))
                .claim("email", "alice@example.com"));
    }

    @Test
    void permitsAnAnnotatedHandlerWithTheInferredRequest() {
        client.mutateWith(alice()).get().uri("/documents/42").exchange()
                .expectStatus().isOk()
                .expectBody(String.class).isEqualTo("document 42");

        Map<String, Object> request = PDP.lastRequest();
        assertEquals(Map.of("type", "user", "id", "alice", "properties", Map.of("roles", List.of("editor"))),
                request.get("subject"));
        assertEquals(Map.of("name", "read"), request.get("action"));
        assertEquals(Map.of("type", "documents", "id", "42"), request.get("resource"));
    }

    @Test
    void deniesWithoutRunningTheHandler() {
        PDP.decide(request -> false);

        client.mutateWith(alice()).get().uri("/documents/42").exchange()
                .expectStatus().isForbidden()
                .expectBody(String.class).value(body -> assertTrue(body == null || !body.contains("document")));
    }

    @Test
    void leavesAnonymousCallersToTheEntryPointWithoutAskingThePdp() {
        client.get().uri("/documents/42").exchange()
                .expectStatus().isUnauthorized()
                .expectHeader().value("WWW-Authenticate", value -> assertTrue(value.startsWith("Bearer")));

        assertTrue(PDP.requests().isEmpty());
    }

    @Test
    void leavesHandlersWithoutAnnotationOpen() {
        client.get().uri("/documents/42/preview").exchange()
                .expectStatus().isOk();

        assertTrue(PDP.requests().isEmpty());
    }

    @Test
    void evaluatesExpressionsOfTheAnnotation() {
        client.mutateWith(alice()).post().uri("/orders/7/cancel?access_token=t-1")
                .header("User-Agent", "test-agent")
                .cookie("SESSION", "s-1")
                .exchange()
                .expectStatus().isOk();

        Map<String, Object> request = PDP.lastRequest();
        assertEquals(Map.of("name", "cancel"), request.get("action"));
        assertEquals(Map.of("type", "order", "id", "7"), request.get("resource"));
        Map<String, Object> context = new HashMap<>();
        // A mock exchange has no remote address
        context.put("ip", null);
        context.put("caller", "alice");
        context.put("agent", "test-agent");
        // Credentials stay out of reach of expressions
        context.put("auth", null);
        context.put("token", null);
        assertEquals(context, request.get("context"));
    }

    @Test
    void evaluatesResourcePropertiesOfTheAnnotation() {
        client.mutateWith(alice()).get().uri("/documents/42/download?folder=f1").exchange()
                .expectStatus().isOk();

        Map<String, Object> request = PDP.lastRequest();
        assertEquals(Map.of("name", "download"), request.get("action"));
        Map<String, Object> properties = new HashMap<>();
        properties.put("parent", Map.of("type", "folder", "id", "f1"));
        properties.put("ancestors", List.of(Map.of("type", "documents", "id", "42")));
        properties.put("owner", "alice");
        // Credentials stay out of reach of expressions
        properties.put("auth", null);
        assertEquals(Map.of("type", "document", "id", "42", "properties", properties), request.get("resource"));
    }

    @Test
    void checksAResourceIdThatAnExpressionGives() {
        client.mutateWith(alice()).post().uri("/notes/share?ref=n-1").exchange().expectStatus().isOk();
        assertEquals(Map.of("type", "note", "id", "n-1"), PDP.lastRequest().get("resource"));
        PDP.reset();

        for (String ref : List.of("", "n\u0007", "n".repeat(1025))) {
            client.mutateWith(alice()).post().uri(uri -> uri.path("/notes/share").queryParam("ref", "{ref}").build(ref))
                    .exchange()
                    .expectStatus().isForbidden();
        }
        client.mutateWith(alice()).post().uri("/notes/share").exchange().expectStatus().isForbidden();
        assertTrue(PDP.requests().isEmpty());
    }

    @Test
    void readsParametersOfAFormBodyAndLeavesTheFormToTheHandler() {
        client.mutateWith(alice()).post().uri("/forms/share")
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .body(BodyInserters.fromFormData("ref", "n-2"))
                .exchange()
                .expectStatus().isOk()
                .expectBody(String.class).isEqualTo("shared n-2");

        assertEquals(Map.of("type", "note", "id", "n-2"), PDP.lastRequest().get("resource"));
    }

    @Test
    void refusesAParameterInTheQueryAndTheFormWithoutAskingThePdp() {
        // The handler reads the form, an @RequestParam the query: no single value is the one it acts on
        client.mutateWith(alice()).post().uri("/forms/share?ref=from-query")
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .body(BodyInserters.fromFormData("ref", "from-form"))
                .exchange()
                .expectStatus().isForbidden();

        assertTrue(PDP.requests().isEmpty());
    }

    @Test
    void bindsThePathVariableWhenNoOtherValueHasItsName() {
        client.mutateWith(alice()).put().uri("/drafts/7").exchange()
                .expectStatus().isOk()
                .expectBody(String.class).isEqualTo("updated 7");
        assertEquals(Map.of("type", "drafts", "id", "7"), PDP.lastRequest().get("resource"));
    }

    @Test
    void refusesAValueThatDataBindingWouldPreferToThePathVariable() {
        // Without the refusal, the handler would update draft 8 after the PDP was asked about 7
        for (String name : List.of("id", "Id", "!id", "_id", "id[0]", "id.value")) {
            client.mutateWith(alice()).put().uri(uri -> uri.path("/drafts/7").queryParam("{name}", "8").build(name))
                    .exchange()
                    .expectStatus().isForbidden();
        }
        client.mutateWith(alice()).put().uri("/drafts/7")
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .body(BodyInserters.fromFormData("id", "8"))
                .exchange()
                .expectStatus().isForbidden();
        MultipartBodyBuilder body = new MultipartBodyBuilder();
        body.part("id", "8");
        client.mutateWith(alice()).put().uri("/drafts/7")
                .contentType(MediaType.MULTIPART_FORM_DATA)
                .body(BodyInserters.fromMultipartData(body.build()))
                .exchange()
                .expectStatus().isForbidden();

        assertTrue(PDP.requests().isEmpty());
    }

    @Test
    void refusesValuesThatSpringCreatesArgumentsFrom() {
        // Constructor binding ignores binding = false; a model attribute method binds its own arguments
        client.mutateWith(alice()).put().uri("/sealed/7?id=8").exchange().expectStatus().isForbidden();
        client.mutateWith(alice()).put().uri("/loaded/7?id=8").exchange().expectStatus().isForbidden();
        client.mutateWith(alice()).put().uri("/advised/7?id=8").exchange().expectStatus().isForbidden();
        assertTrue(PDP.requests().isEmpty());

        client.mutateWith(alice()).put().uri("/loaded/7").exchange()
                .expectStatus().isOk()
                .expectBody(String.class).isEqualTo("loaded 7");
    }

    @Test
    void letsAValueNamedLikeAPathVariableThroughToAHandlerWithoutDataBinding() {
        client.mutateWith(alice()).put().uri("/letters/7?id=8").exchange()
                .expectStatus().isOk()
                .expectBody(String.class).isEqualTo("letter 7");
    }

    @Test
    void asksAboutTheValuesThatDataBindingUses() {
        client.mutateWith(alice()).put().uri("/memos/7?level=low").header("Tenant", "t1").exchange()
                .expectStatus().isOk()
                .expectBody(String.class).isEqualTo("classified 7 low t1");

        Map<String, Object> context = new HashMap<>();
        context.put("level", "low");
        context.put("tenant", "t1");
        assertEquals(context, PDP.lastRequest().get("context"));
    }

    @Test
    void refusesAnExpressionValueThatDataBindingWouldTakeFromAnotherSource() {
        // The PDP would see no level, while data binding fills it from the header
        client.mutateWith(alice()).put().uri("/memos/7").header("Level", "secret").exchange()
                .expectStatus().isForbidden();
        // Both names bind the property level
        client.mutateWith(alice()).put().uri("/memos/7?level=low&Level=high").exchange()
                .expectStatus().isForbidden();
        // The parameter wins over the header that the expression read
        client.mutateWith(alice()).put().uri("/memos/7?level=low&tenant=t2").header("Tenant", "t1").exchange()
                .expectStatus().isForbidden();

        assertTrue(PDP.requests().isEmpty());
    }

    @Test
    void refusesARepeatedHeaderThatAnExpressionReadsWithoutAskingThePdp() {
        // @RequestHeader and data binding give the handler both values, the expression only one
        client.mutateWith(alice()).post().uri("/orders/7/cancel").header("User-Agent", "a", "b").exchange()
                .expectStatus().isForbidden();

        assertTrue(PDP.requests().isEmpty());
    }

    @Test
    void refusesARepeatedParameterWithoutAskingThePdp() {
        client.mutateWith(alice()).post().uri("/notes/share?ref=n-1&ref=n-2").exchange().expectStatus().isForbidden();

        assertTrue(PDP.requests().isEmpty());
    }

    @Test
    void refusesParametersOfAMultipartRequestWithoutAskingThePdp() {
        MultipartBodyBuilder body = new MultipartBodyBuilder();
        body.part("ref", "from-part");
        client.mutateWith(alice()).post().uri("/forms/share?ref=from-query")
                .contentType(MediaType.MULTIPART_FORM_DATA)
                .body(BodyInserters.fromMultipartData(body.build()))
                .exchange()
                .expectStatus().isForbidden();

        assertTrue(PDP.requests().isEmpty());
    }

    @Test
    void doesNotReadTheBodyOfAHandlerWhoseExpressionsReadNoParameters() {
        // Larger than the codecs read into memory: reading it would fail
        client.mutateWith(alice()).post().uri("/invoices/9/approve")
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .body(BodyInserters.fromFormData("ref", "n".repeat(300 * 1024)))
                .exchange()
                .expectStatus().isOk();

        assertEquals(Map.of("type", "invoices", "id", "9"), PDP.lastRequest().get("resource"));
    }

    @Test
    void refusesARequestWhoseFormCannotBeReadWithoutAskingThePdp() {
        client.mutateWith(alice()).post().uri("/forms/share")
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .body(BodyInserters.fromFormData("ref", "n".repeat(300 * 1024)))
                .exchange()
                .expectStatus().isForbidden();

        assertTrue(PDP.requests().isEmpty());
    }

    @Test
    void decidesAReactiveHandlerOnce() {
        client.mutateWith(alice()).get().uri("/streams/5").exchange()
                .expectStatus().isOk()
                .expectBody(String.class).isEqualTo("stream 5");

        assertEquals(1, PDP.requests().size());
    }

    @Test
    void replacesOnlyTheTypeOfACollection() {
        client.mutateWith(alice()).get().uri("/papers").exchange().expectStatus().isOk();

        assertEquals(Map.of("name", "list"), PDP.lastRequest().get("action"));
        assertEquals(Map.of("type", "belge", "id", "papers"), PDP.lastRequest().get("resource"));
    }

    @Test
    void supportsMetaAnnotations() {
        client.mutateWith(alice()).post().uri("/invoices/9/approve").exchange().expectStatus().isOk();

        assertEquals(Map.of("name", "approve"), PDP.lastRequest().get("action"));
        assertEquals(Map.of("type", "invoices", "id", "9"), PDP.lastRequest().get("resource"));
    }

    @Test
    void appliesTheClassAnnotationToEveryMethod() {
        client.mutateWith(alice()).get().uri("/reports/3").exchange().expectStatus().isOk();

        Map<String, Object> request = PDP.lastRequest();
        assertEquals(Map.of("name", "read"), request.get("action"));
        assertEquals(Map.of("type", "report", "id", "3", "properties", Map.of("source", "type", "kind", "report")),
                request.get("resource"));
        assertEquals(Map.of("level", "type"), request.get("context"));
    }

    @Test
    void letsTheMethodAnnotationWinAttributeByAttribute() {
        client.mutateWith(alice()).post().uri("/reports/3/export").exchange().expectStatus().isOk();

        Map<String, Object> request = PDP.lastRequest();
        assertEquals(Map.of("name", "export"), request.get("action"));
        assertEquals(Map.of("level", "method"), request.get("context"));
    }

    @Test
    void skipsAMethodOfAnAnnotatedClass() {
        client.get().uri("/reports/public").exchange().expectStatus().isOk();

        assertTrue(PDP.requests().isEmpty());
    }

    @Test
    void deniesWhenThePdpFails() {
        PDP.status(500);

        client.mutateWith(alice()).get().uri("/documents/42").exchange().expectStatus().isForbidden();
    }

    @Test
    void refusesARouteItCannotInferWithoutAskingThePdp() {
        client.mutateWith(alice()).get().uri("/acme/things").exchange().expectStatus().isForbidden();

        assertTrue(PDP.requests().isEmpty());
    }

    @Test
    void refusesARequestWhoseExpressionFails() {
        client.mutateWith(alice()).get().uri("/broken/1").exchange().expectStatus().isForbidden();

        assertTrue(PDP.requests().isEmpty());
    }

    /** Handlers of WebFlux only. */
    @RestController
    public static class Reactive {

        @CheckPermission(action = "share", resourceType = "note", resourceId = "#request.parameter('ref')")
        @PostMapping("/forms/share")
        public Mono<String> share(ServerWebExchange exchange) {
            return exchange.getFormData().map(form -> "shared " + form.getFirst("ref"));
        }

        @CheckPermission
        @GetMapping("/streams/{id}")
        public Mono<String> stream(@PathVariable String id) {
            return Mono.fromSupplier(() -> "stream " + id);
        }
    }

    @TestConfiguration
    public static class Security {

        @Bean
        SecurityWebFilterChain filterChain(ServerHttpSecurity http) {
            // Every request reaches the handlers, so that enforcement decides
            return http.authorizeExchange(exchanges -> exchanges.anyExchange().permitAll())
                    .oauth2ResourceServer(server -> server.jwt(Customizer.withDefaults()))
                    .csrf(ServerHttpSecurity.CsrfSpec::disable)
                    .build();
        }

        @Bean
        ReactiveJwtDecoder jwtDecoder() {
            return token -> Mono.error(new BadJwtException("Tokens are set by the tests"));
        }
    }
}
