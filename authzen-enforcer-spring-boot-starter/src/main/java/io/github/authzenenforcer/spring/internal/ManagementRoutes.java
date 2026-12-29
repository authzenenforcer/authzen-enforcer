package io.github.authzenenforcer.spring.internal;

import org.springframework.core.env.Environment;

import java.util.function.Predicate;

/**
 * Tells which routes the startup check cannot see: the endpoints of Spring Boot Actuator on a
 * management port of their own, which are enforced but belong to another application context.
 */
public final class ManagementRoutes {

    private static final String DEFAULT_BASE_PATH = "/actuator";
    private static final int DEFAULT_PORT = 8080;

    private ManagementRoutes() {
    }

    /**
     * Returns which route patterns may be endpoints on a separate management port.
     *
     * @param environment the environment
     * @return the test of a route pattern, which nothing passes without a separate management port
     */
    public static Predicate<String> unchecked(Environment environment) {
        Integer managementPort = environment.getProperty("management.server.port", Integer.class);
        int serverPort = environment.getProperty("server.port", Integer.class, DEFAULT_PORT);
        // A negative port turns the endpoints off, and 0 is a random port of its own
        if (managementPort == null || managementPort < 0 || (managementPort != 0 && managementPort == serverPort)) {
            return pattern -> false;
        }
        String configured = environment.getProperty("management.endpoints.web.base-path", DEFAULT_BASE_PATH);
        String basePath = configured.endsWith("/") ? configured.substring(0, configured.length() - 1) : configured;
        return pattern -> pattern.equals(basePath) || pattern.startsWith(basePath + "/");
    }
}
