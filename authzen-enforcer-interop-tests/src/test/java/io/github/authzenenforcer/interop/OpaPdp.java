package io.github.authzenenforcer.interop;

import io.github.authzenenforcer.core.model.Resource;
import io.github.authzenenforcer.core.model.Subject;
import java.net.URI;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.utility.MountableFile;

/**
 * Open Policy Agent acting as AuthZEN PDP, with the configuration and the policy in
 * {@code src/test/resources/opa}. OPA itself has no AuthZEN API; the image is the community build
 * <a href="https://github.com/dyokto/opa-authzen-plugin">opa-authzen-plugin</a>, which adds it.
 *
 * <p>By default a container is started once per test run. To test against an OPA that is already
 * running with that policy, set {@code AUTHZEN_OPA_URL}, without a trailing slash (for example
 * {@code http://127.0.0.1:8181}).
 *
 * <p>alice is an admin and bob an editor, both of sales; carol is a viewer and dave has no role, both
 * of hr. {@code doc-2} belongs to hr, the other documents to sales.
 */
final class OpaPdp {

    // compose.yaml is the only place that names the version, so Dependabot can update it
    private static final String IMAGE_REPOSITORY = "ghcr.io/dyokto/opa-authzen-plugin";
    private static final int HTTP_PORT = 8181;
    private static final Map<String, List<String>> ROLES = Map.of(
            "alice", List.of("admin"),
            "bob", List.of("editor"),
            "carol", List.of("viewer"),
            "dave", List.of());

    private static OpaPdp instance;

    private final URI url;

    private OpaPdp(URI url) {
        this.url = url;
    }

    /** Returns the shared PDP, starting the container on first use. */
    static synchronized OpaPdp get() {
        if (instance == null) {
            String external = System.getenv("AUTHZEN_OPA_URL");
            instance = external != null ? new OpaPdp(URI.create(external)) : container();
        }
        return instance;
    }

    @SuppressWarnings("resource") // Testcontainers removes the container when the JVM exits
    private static OpaPdp container() {
        GenericContainer<?> opa = new GenericContainer<>(ComposeImages.of(IMAGE_REPOSITORY))
                .withExposedPorts(HTTP_PORT)
                .withCopyFileToContainer(MountableFile.forClasspathResource("opa/config.yaml"), "/opa/config.yaml")
                .withCopyFileToContainer(MountableFile.forClasspathResource("opa/policy.rego"), "/opa/policy.rego")
                // OPA listens on localhost only by default, which the port mapping does not reach
                .withCommand("run", "--server", "--addr", "0.0.0.0:" + HTTP_PORT,
                        "--config-file", "/opa/config.yaml", "/opa/policy.rego")
                .waitingFor(Wait.forHttp("/health?plugins")
                        .forPort(HTTP_PORT)
                        .forStatusCode(200)
                        .withStartupTimeout(Duration.ofMinutes(2)));
        opa.start();
        return new OpaPdp(URI.create("http://" + opa.getHost() + ":" + opa.getMappedPort(HTTP_PORT)));
    }

    /** Returns the user with the properties that the policy decides by. */
    static Subject user(String name) {
        return Subject.builder().type("user").id(name)
                .property("roles", ROLES.get(name))
                .property("department", List.of("alice", "bob").contains(name) ? "sales" : "hr")
                .build();
    }

    /** Returns the document with its department. */
    static Resource document(String id) {
        return Resource.builder().type("document").id(id)
                .property("department", "doc-2".equals(id) ? "hr" : "sales")
                .build();
    }

    /** Returns the URL of the PDP, which is also its {@code policy_decision_point}. */
    URI url() {
        return url;
    }
}
