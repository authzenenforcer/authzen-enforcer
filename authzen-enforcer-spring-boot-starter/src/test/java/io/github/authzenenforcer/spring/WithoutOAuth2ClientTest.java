package io.github.authzenenforcer.spring;

import io.github.authzenenforcer.core.client.AuthZenClient;
import io.github.authzenenforcer.core.enforce.Enforcer;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.util.ClassUtils;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assumptions.assumeFalse;

/**
 * The starter declares Spring Security's OAuth 2.0 client optional, so it must start without it, as
 * for a PDP that does not authenticate the PEP or a {@code CredentialProvider} of the application. A
 * {@code FilteredClassLoader} cannot show this: it hides classes from the context, not from the
 * signatures of the auto-configuration class that the application class loader has already loaded.
 * So the build runs this test in an execution of its own, {@code without-oauth2-client}, with the
 * client's jars left out of the class path; with them, as in the other executions, it is skipped.
 */
class WithoutOAuth2ClientTest {

    @Test
    void startsWithoutTheOAuth2Client() {
        assumeFalse(ClassUtils.isPresent("org.springframework.security.oauth2.client.registration.ClientRegistration",
                getClass().getClassLoader()), "Spring Security's OAuth 2.0 client is on the class path");
        new ApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(AuthZenAutoConfiguration.class))
                .withPropertyValues("authzen.pdp.url=https://pdp.example.com")
                .run(context -> {
                    assertNull(context.getStartupFailure(),
                            () -> "Failed to start: " + rootCause(context.getStartupFailure()));
                    assertNotNull(context.getBean(AuthZenClient.class));
                    assertNotNull(context.getBean(Enforcer.class));
                    // Spring Security's core is still there, so the caller's subject is too
                    assertNotNull(context.getBean(CallerSubjects.class));
                });
    }

    private static Throwable rootCause(Throwable failure) {
        Throwable cause = failure;
        while (cause.getCause() != null) {
            cause = cause.getCause();
        }
        return cause;
    }
}
