package io.github.authzenenforcer.spring;

import io.github.authzenenforcer.core.enforce.PermissionSpec;
import io.github.authzenenforcer.core.enforce.RouteOverrides;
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
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RestController;

import reactor.core.publisher.Mono;

import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;

/** HEAD requests in Spring WebFlux, which the GET handler serves: the route overrides for GET apply to them. */
class ReactiveHeadOverridesEnforcementTest {

    private static final FakePdp PDP = new FakePdp();

    private final ReactiveWebApplicationContextRunner runner = new ReactiveWebApplicationContextRunner()
            .withClassLoader(new FilteredClassLoader("org.springframework.security"))
            .withConfiguration(AutoConfigurations.of(WebFluxAutoConfiguration.class,
                    ErrorWebFluxAutoConfiguration.class, AuthZenAutoConfiguration.class,
                    AuthZenWebFluxAutoConfiguration.class))
            .withUserConfiguration(Exports.class, Callers.class)
            .withPropertyValues("authzen.pdp.url=" + PDP.url(), "authzen.enforcer.enforce-all=true");

    @AfterAll
    static void stopPdp() {
        PDP.close();
    }

    @BeforeEach
    void reset() {
        PDP.reset();
        Exports.calls.set(0);
    }

    @Test
    void asksThePdpAboutHeadWithTheValuesOfTheGetRoute() {
        runner.run(context -> {
            WebTestClient client = WebTestClient.bindToApplicationContext(context).build();

            client.head().uri("/exports/1").exchange().expectStatus().isOk();
            assertEquals(Map.of("name", "export"), PDP.lastRequest().get("action"));
            assertEquals(Map.of("type", "export", "id", "1"), PDP.lastRequest().get("resource"));
            assertEquals(1, Exports.calls.get());
        });
    }

    @Test
    void deniesHeadWhereThePdpDeniesGet() {
        PDP.decide(request -> !Map.of("name", "export").equals(request.get("action")));
        runner.run(context -> {
            WebTestClient client = WebTestClient.bindToApplicationContext(context).build();

            client.get().uri("/exports/1").exchange().expectStatus().isForbidden();
            client.head().uri("/exports/1").exchange().expectStatus().isForbidden();
            assertEquals(2, PDP.requests().size());
            assertEquals(0, Exports.calls.get());
        });
    }

    @RestController
    static class Exports {

        static final AtomicInteger calls = new AtomicInteger();

        @GetMapping("/exports/{id}")
        Mono<String> export(@PathVariable String id) {
            calls.incrementAndGet();
            return Mono.just("export " + id);
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class Callers {

        @Bean
        ReactiveClaimsExtractor claimsExtractor() {
            return exchange -> Mono.just(Map.of("sub", "bob"));
        }

        @Bean
        RouteOverrides routeOverrides() {
            return RouteOverrides.builder()
                    .route("GET", "/exports/{id}",
                            PermissionSpec.builder().action("export").resourceType("export").build())
                    .build();
        }
    }
}
