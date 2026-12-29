package io.github.authzenenforcer.spring;

import io.github.authzenenforcer.core.enforce.PermissionSpec;
import io.github.authzenenforcer.core.enforce.RouteOverrides;
import io.github.authzenenforcer.spring.servlet.AuthZenWebMvcAutoConfiguration;
import io.github.authzenenforcer.spring.servlet.ClaimsExtractor;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.FilteredClassLoader;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.boot.webmvc.autoconfigure.WebMvcAutoConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.head;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** HEAD requests in Spring MVC, which the GET handler serves: the route overrides for GET apply to them. */
class HeadOverridesEnforcementTest {

    private static final FakePdp PDP = new FakePdp();

    private final WebApplicationContextRunner runner = new WebApplicationContextRunner()
            .withClassLoader(new FilteredClassLoader("org.springframework.security"))
            .withConfiguration(AutoConfigurations.of(WebMvcAutoConfiguration.class, AuthZenAutoConfiguration.class,
                    AuthZenWebMvcAutoConfiguration.class))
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
            MockMvc mvc = MockMvcBuilders.webAppContextSetup(context).build();

            mvc.perform(head("/exports/1")).andExpect(status().isOk());
            assertEquals(Map.of("name", "export"), PDP.lastRequest().get("action"));
            assertEquals(Map.of("type", "export", "id", "1"), PDP.lastRequest().get("resource"));
            assertEquals(1, Exports.calls.get());
        });
    }

    @Test
    void deniesHeadWhereThePdpDeniesGet() {
        PDP.decide(request -> !Map.of("name", "export").equals(request.get("action")));
        runner.run(context -> {
            MockMvc mvc = MockMvcBuilders.webAppContextSetup(context).build();

            mvc.perform(get("/exports/1")).andExpect(status().isForbidden());
            mvc.perform(head("/exports/1")).andExpect(status().isForbidden());
            assertEquals(2, PDP.requests().size());
            assertEquals(0, Exports.calls.get());
        });
    }

    @RestController
    static class Exports {

        static final AtomicInteger calls = new AtomicInteger();

        @GetMapping("/exports/{id}")
        String export(@PathVariable String id) {
            calls.incrementAndGet();
            return "export " + id;
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class Callers {

        @Bean
        ClaimsExtractor claimsExtractor() {
            return request -> Optional.of(Map.of("sub", "bob"));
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
