package io.github.authzenenforcer.spring;

import io.github.authzenenforcer.spring.reactive.AuthZenWebFluxAutoConfiguration;
import io.github.authzenenforcer.spring.reactive.ReactiveClaimsExtractor;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.FilteredClassLoader;
import org.springframework.boot.test.context.runner.ReactiveWebApplicationContextRunner;
import org.springframework.boot.webflux.autoconfigure.WebFluxAutoConfiguration;
import org.springframework.boot.webflux.autoconfigure.error.ErrorWebFluxAutoConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.test.web.reactive.server.WebTestClient;
import org.springframework.web.bind.annotation.CrossOrigin;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.bind.annotation.RestController;

import reactor.core.publisher.Mono;

import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** OPTIONS requests in Spring WebFlux: the handlers of the application are enforced, a CORS preflight is not. */
class ReactiveOptionsEnforcementTest {

    private static final FakePdp PDP = new FakePdp();

    private final ReactiveWebApplicationContextRunner runner = new ReactiveWebApplicationContextRunner()
            .withClassLoader(new FilteredClassLoader("org.springframework.security"))
            .withConfiguration(AutoConfigurations.of(WebFluxAutoConfiguration.class,
                    ErrorWebFluxAutoConfiguration.class, AuthZenAutoConfiguration.class,
                    AuthZenWebFluxAutoConfiguration.class))
            .withUserConfiguration(Describers.class, Callers.class)
            .withPropertyValues("authzen.pdp.url=" + PDP.url(), "authzen.enforcer.enforce-all=true");

    @AfterAll
    static void stopPdp() {
        PDP.close();
    }

    @BeforeEach
    void reset() {
        PDP.reset();
        Describers.calls.set(0);
    }

    @Test
    void refusesAnOptionsHandlerWithoutAnActionWithoutAskingThePdp() {
        runner.run(context -> {
            WebTestClient client = WebTestClient.bindToApplicationContext(context).build();

            client.options().uri("/documents/1").exchange().expectStatus().isForbidden();
            assertTrue(PDP.requests().isEmpty());
            assertEquals(0, Describers.calls.get());
        });
    }

    @Test
    void asksThePdpAboutAnOptionsHandlerWithAnExplicitAction() {
        runner.run(context -> {
            WebTestClient client = WebTestClient.bindToApplicationContext(context).build();

            client.options().uri("/folders/1").exchange().expectStatus().isOk();
            assertEquals(Map.of("name", "describe"), PDP.lastRequest().get("action"));

            PDP.decide(request -> false);
            client.options().uri("/folders/1").exchange().expectStatus().isForbidden();
            assertEquals(1, Describers.calls.get());
        });
    }

    @Test
    void letsACorsPreflightThroughWithoutAskingThePdp() {
        runner.run(context -> {
            WebTestClient client = WebTestClient.bindToApplicationContext(context).build();

            // With a host, so that Spring does not take the request for a same-origin one
            client.options().uri("http://localhost/documents/1")
                    .header("Origin", "https://app.example")
                    .header("Access-Control-Request-Method", "GET")
                    .exchange()
                    .expectStatus().isOk()
                    .expectHeader().valueEquals("Access-Control-Allow-Origin", "https://app.example");
            assertTrue(PDP.requests().isEmpty());
            assertEquals(0, Describers.calls.get());
        });
    }

    @Test
    void letsTheFrameworkAnswerOptionsOfARouteWithoutAnOptionsHandler() {
        runner.run(context -> {
            WebTestClient client = WebTestClient.bindToApplicationContext(context).build();

            client.options().uri("/reports/1").exchange().expectStatus().isOk().expectHeader().exists("Allow");
            client.options().uri("/any/1").exchange().expectStatus().isOk().expectHeader().exists("Allow");
            assertTrue(PDP.requests().isEmpty());
            assertEquals(0, Describers.calls.get());
        });
    }

    @RestController
    @CrossOrigin(origins = "https://app.example")
    static class Describers {

        static final AtomicInteger calls = new AtomicInteger();

        @RequestMapping(path = "/documents/{id}", method = RequestMethod.OPTIONS)
        Mono<String> describeDocument(@PathVariable String id) {
            calls.incrementAndGet();
            return Mono.just("document " + id);
        }

        @GetMapping("/documents/{id}")
        Mono<String> document(@PathVariable String id) {
            return Mono.just("document " + id);
        }

        @CheckPermission(action = "describe")
        @RequestMapping(path = "/folders/{id}", method = RequestMethod.OPTIONS)
        Mono<String> describeFolder(@PathVariable String id) {
            calls.incrementAndGet();
            return Mono.just("folder " + id);
        }

        @GetMapping("/reports/{id}")
        Mono<String> report(@PathVariable String id) {
            return Mono.just("report " + id);
        }

        @RequestMapping("/any/{id}")
        Mono<String> any(@PathVariable String id) {
            calls.incrementAndGet();
            return Mono.just("any " + id);
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class Callers {

        @Bean
        ReactiveClaimsExtractor claimsExtractor() {
            return exchange -> Mono.just(Map.of("sub", "bob"));
        }
    }
}
