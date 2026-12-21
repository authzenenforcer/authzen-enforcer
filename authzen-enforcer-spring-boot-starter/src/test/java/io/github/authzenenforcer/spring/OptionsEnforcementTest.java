package io.github.authzenenforcer.spring;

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
import org.springframework.web.bind.annotation.CrossOrigin;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.options;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** OPTIONS requests in Spring MVC: the handlers of the application are enforced, a CORS preflight is not. */
class OptionsEnforcementTest {

    private static final FakePdp PDP = new FakePdp();

    private final WebApplicationContextRunner runner = new WebApplicationContextRunner()
            .withClassLoader(new FilteredClassLoader("org.springframework.security"))
            .withConfiguration(AutoConfigurations.of(WebMvcAutoConfiguration.class, AuthZenAutoConfiguration.class,
                    AuthZenWebMvcAutoConfiguration.class))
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
            MockMvc mvc = MockMvcBuilders.webAppContextSetup(context).build();

            mvc.perform(options("/documents/1")).andExpect(status().isForbidden());
            assertTrue(PDP.requests().isEmpty());
            assertEquals(0, Describers.calls.get());
        });
    }

    @Test
    void asksThePdpAboutAnOptionsHandlerWithAnExplicitAction() {
        runner.run(context -> {
            MockMvc mvc = MockMvcBuilders.webAppContextSetup(context).build();

            mvc.perform(options("/folders/1")).andExpect(status().isOk());
            assertEquals(Map.of("name", "describe"), PDP.lastRequest().get("action"));

            PDP.decide(request -> false);
            mvc.perform(options("/folders/1")).andExpect(status().isForbidden());
            assertEquals(1, Describers.calls.get());
        });
    }

    @Test
    void letsACorsPreflightThroughWithoutAskingThePdp() {
        runner.run(context -> {
            MockMvc mvc = MockMvcBuilders.webAppContextSetup(context).build();

            mvc.perform(options("/documents/1").header("Origin", "https://app.example")
                            .header("Access-Control-Request-Method", "GET"))
                    .andExpect(status().isOk())
                    .andExpect(header().string("Access-Control-Allow-Origin", "https://app.example"));
            assertTrue(PDP.requests().isEmpty());
            assertEquals(0, Describers.calls.get());
        });
    }

    @Test
    void letsTheFrameworkAnswerOptionsOfARouteWithoutAnOptionsHandler() {
        runner.run(context -> {
            MockMvc mvc = MockMvcBuilders.webAppContextSetup(context).build();

            mvc.perform(options("/reports/1")).andExpect(status().isOk()).andExpect(header().exists("Allow"));
            mvc.perform(options("/any/1")).andExpect(status().isOk()).andExpect(header().exists("Allow"));
            assertTrue(PDP.requests().isEmpty());
            assertEquals(0, Describers.calls.get());
        });
    }

    @RestController
    @CrossOrigin(origins = "https://app.example")
    static class Describers {

        static final AtomicInteger calls = new AtomicInteger();

        @RequestMapping(path = "/documents/{id}", method = RequestMethod.OPTIONS)
        String describeDocument(@PathVariable String id) {
            calls.incrementAndGet();
            return "document " + id;
        }

        @GetMapping("/documents/{id}")
        String document(@PathVariable String id) {
            return "document " + id;
        }

        @CheckPermission(action = "describe")
        @RequestMapping(path = "/folders/{id}", method = RequestMethod.OPTIONS)
        String describeFolder(@PathVariable String id) {
            calls.incrementAndGet();
            return "folder " + id;
        }

        @GetMapping("/reports/{id}")
        String report(@PathVariable String id) {
            return "report " + id;
        }

        @RequestMapping("/any/{id}")
        String any(@PathVariable String id) {
            calls.incrementAndGet();
            return "any " + id;
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class Callers {

        @Bean
        ClaimsExtractor claimsExtractor() {
            return request -> Optional.of(Map.of("sub", "bob"));
        }
    }
}
