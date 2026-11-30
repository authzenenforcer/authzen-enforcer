package io.github.authzenenforcer.interop;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;

import io.github.authzenenforcer.core.auth.AccessCredential;
import io.github.authzenenforcer.core.auth.CredentialProvider;
import io.github.authzenenforcer.core.auth.DpopSigner;
import io.github.authzenenforcer.core.client.AuthZenClient;
import io.github.authzenenforcer.core.model.Action;
import io.github.authzenenforcer.core.model.EvaluationRequest;
import io.github.authzenenforcer.core.model.Resource;
import io.github.authzenenforcer.core.model.Subject;
import io.github.authzenenforcer.core.spi.JsonCodec;
import io.github.authzenenforcer.spring.AuthZenAutoConfiguration;
import io.github.authzenenforcer.spring.internal.ReactiveOAuth2ClientCredentials;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.interfaces.ECPublicKey;
import java.util.Base64;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.security.oauth2.client.autoconfigure.OAuth2ClientAutoConfiguration;
import org.springframework.boot.security.oauth2.client.autoconfigure.reactive.ReactiveOAuth2ClientAutoConfiguration;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.boot.test.context.runner.ReactiveWebApplicationContextRunner;

/**
 * Keycloak as the PDP and the authorization server of the Spring Boot starter's servlet OAuth 2.0
 * client adapter ({@code authzen.pdp.client-registration-id}): with a {@link DpopSigner} bean, its
 * token requests carry proofs, so Keycloak binds the tokens to the key, and the AuthZEN requests
 * carry proofs of the same key. The reactive client of a WebFlux application does the same.
 */
class KeycloakStarterDpopTest {

    private static final String REGISTRATION = "spring.security.oauth2.client.registration.pdp.";

    private static KeycloakPdp pdp;

    private final KeyPair keys = DpopClientCredentialsProvider.newKeyPair();

    @BeforeAll
    static void connect() {
        pdp = KeycloakPdp.get();
    }

    private static String[] properties() {
        return new String[] {"authzen.pdp.url=" + pdp.realmUrl(),
                "authzen.pdp.client-registration-id=pdp",
                REGISTRATION + "client-id=" + KeycloakPdp.CLIENT_ID,
                // From the environment or generated for the container, never written down
                REGISTRATION + "client-secret=" + pdp.clientSecret(),
                REGISTRATION + "authorization-grant-type=client_credentials",
                "spring.security.oauth2.client.provider.pdp.token-uri=" + pdp.tokenEndpoint()};
    }

    private static ApplicationContextRunner runner() {
        return new ApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(OAuth2ClientAutoConfiguration.class,
                        AuthZenAutoConfiguration.class))
                .withPropertyValues(properties());
    }

    // A WebFlux application, where Spring Boot creates only the reactive OAuth 2.0 client
    private static ReactiveWebApplicationContextRunner reactiveRunner() {
        return new ReactiveWebApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(OAuth2ClientAutoConfiguration.class,
                        ReactiveOAuth2ClientAutoConfiguration.class, AuthZenAutoConfiguration.class))
                .withPropertyValues(properties());
    }

    private static void assertBoundTo(KeyPair keys, AccessCredential credential) throws Exception {
        String token = assertInstanceOf(AccessCredential.Dpop.class, credential).getToken();
        Map<?, ?> claims = (Map<?, ?>) JsonCodec.defaultCodec()
                .read(new String(Base64.getUrlDecoder().decode(token.split("\\.")[1]), StandardCharsets.UTF_8));
        assertEquals(KeycloakDpopTest.thumbprint((ECPublicKey) keys.getPublic()),
                ((Map<?, ?>) claims.get("cnf")).get("jkt"));
    }

    private static EvaluationRequest request(String subject, String action) {
        return EvaluationRequest.of(Subject.of("user", subject), Action.of(action), Resource.of("document", "doc-1"));
    }

    @Test
    void obtainsATokenThatKeycloakBindsToTheKeyOfTheSignerBean() {
        runner().withBean(DpopSigner.class, () -> DpopSigner.of(keys)).run(context -> {
            assertNull(context.getStartupFailure());
            assertBoundTo(keys, context.getBean(CredentialProvider.class).getCredential());
        });
    }

    @Test
    void obtainsATokenThatKeycloakBindsToTheKeyWithTheReactiveClient() {
        reactiveRunner().withBean(DpopSigner.class, () -> DpopSigner.of(keys)).run(context -> {
            assertNull(context.getStartupFailure());
            CredentialProvider credentials = context.getBean(CredentialProvider.class);
            assertInstanceOf(ReactiveOAuth2ClientCredentials.class, credentials);

            assertBoundTo(keys, credentials.getCredentialAsync().toCompletableFuture().get(30, TimeUnit.SECONDS));
            AuthZenClient client = context.getBean(AuthZenClient.class);
            assertEquals(true, client.evaluate(request("alice", "delete")).getDecision());
            assertEquals(false, client.evaluate(request("dave", "read")).getDecision());
        });
    }

    @Test
    void decidesWithTheDpopBoundTokenOfTheStarter() {
        runner().withBean(DpopSigner.class, () -> DpopSigner.of(keys)).run(context -> {
            AuthZenClient client = context.getBean(AuthZenClient.class);

            assertEquals(true, client.evaluate(request("alice", "delete")).getDecision());
            assertEquals(false, client.evaluate(request("dave", "read")).getDecision());
        });
    }

    @Test
    void decidesWithABearerTokenWithoutADpopBean() {
        runner().run(context -> {
            assertInstanceOf(AccessCredential.Bearer.class, context.getBean(CredentialProvider.class).getCredential());

            assertEquals(true, context.getBean(AuthZenClient.class).evaluate(request("carol", "read")).getDecision());
        });
    }
}
