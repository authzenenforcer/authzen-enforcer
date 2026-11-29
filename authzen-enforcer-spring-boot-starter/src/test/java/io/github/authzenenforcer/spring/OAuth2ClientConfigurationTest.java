package io.github.authzenenforcer.spring;

import io.github.authzenenforcer.core.auth.AccessCredential;
import io.github.authzenenforcer.core.auth.CredentialProvider;
import io.github.authzenenforcer.core.auth.DpopProofProvider;
import io.github.authzenenforcer.core.auth.DpopSigner;
import io.github.authzenenforcer.core.auth.SignerDpopProofProvider;
import io.github.authzenenforcer.core.client.AuthZenClient;
import io.github.authzenenforcer.core.model.Action;
import io.github.authzenenforcer.core.model.EvaluationRequest;
import io.github.authzenenforcer.core.model.Resource;
import io.github.authzenenforcer.core.model.Subject;
import io.github.authzenenforcer.spring.internal.OAuth2ClientCredentials;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.security.oauth2.client.autoconfigure.OAuth2ClientAutoConfiguration;
import org.springframework.boot.test.context.FilteredClassLoader;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.security.oauth2.client.endpoint.OAuth2AccessTokenResponseClient;
import org.springframework.security.oauth2.client.endpoint.OAuth2ClientCredentialsGrantRequest;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.endpoint.OAuth2AccessTokenResponse;

import java.security.KeyPair;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;

import static io.github.authzenenforcer.spring.AutoConfigurationTest.rootMessage;
import static io.github.authzenenforcer.spring.AutoConfigurationTest.warnings;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The PEP's token from Spring Security's OAuth 2.0 client. */
class OAuth2ClientConfigurationTest {

    private static final FakePdp PDP = new FakePdp();
    private static final String REGISTRATION = "spring.security.oauth2.client.registration.pdp.";

    private final FakeTokenEndpoint tokens = new FakeTokenEndpoint();

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(OAuth2ClientAutoConfiguration.class,
                    AuthZenAutoConfiguration.class))
            .withPropertyValues("authzen.pdp.url=" + PDP.url(), "authzen.pdp.discovery=false",
                    "authzen.pdp.client-registration-id=pdp",
                    REGISTRATION + "client-id=pep",
                    // Only the fake token endpoint sees it
                    REGISTRATION + "client-secret=" + UUID.randomUUID(),
                    REGISTRATION + "authorization-grant-type=client_credentials",
                    "spring.security.oauth2.client.provider.pdp.token-uri=" + tokens.tokenUri());

    @AfterEach
    void reset() {
        tokens.close();
        PDP.reset();
    }

    @AfterAll
    static void stop() {
        PDP.close();
    }

    @Test
    void sendsTheTokenOfTheRegistration() {
        runner.run(context -> {
            assertNull(context.getStartupFailure());
            assertInstanceOf(OAuth2ClientCredentials.class, context.getBean(CredentialProvider.class));

            assertTrue(context.getBean(AuthZenClient.class).evaluate(request()).getDecision());

            assertEquals(List.of("Bearer t1"), PDP.authorizations());
            assertEquals(1, tokens.requests().size());
        });
    }

    @Test
    void worksWithoutReactor() {
        runner.withClassLoader(new FilteredClassLoader("reactor.")).run(context -> {
            assertNull(context.getStartupFailure());
            assertInstanceOf(OAuth2ClientCredentials.class, context.getBean(CredentialProvider.class));
            assertTrue(context.getBean(AuthZenClient.class).evaluate(request()).getDecision());
        });
        runner.withClassLoader(new FilteredClassLoader("reactor."))
                .withPropertyValues("authzen.pdp.client-registration-id=other")
                .run(context -> assertTrue(rootMessage(context.getStartupFailure()).contains("no such registration")));
    }

    @Test
    void obtainsANewTokenWhenThePdpRejectsTheCurrentOne() {
        PDP.authorize("Bearer t2"::equals);

        runner.run(context -> {
            assertTrue(context.getBean(AuthZenClient.class).evaluate(request()).getDecision());

            assertEquals(List.of("Bearer t1", "Bearer t2"), PDP.authorizations());
            assertEquals(2, tokens.requests().size());
        });
    }

    @Test
    void obtainsTheTokenWithTheApplicationsTokenResponseClient() {
        OAuth2AccessTokenResponseClient<OAuth2ClientCredentialsGrantRequest> responseClient =
                grant -> OAuth2AccessTokenResponse.withToken("from-the-application")
                        .tokenType(OAuth2AccessToken.TokenType.BEARER)
                        .expiresIn(300)
                        .build();

        runner.withBean(OAuth2AccessTokenResponseClient.class, () -> responseClient).run(context -> {
            AccessCredential credential = context.getBean(CredentialProvider.class).getCredential();

            assertEquals("from-the-application", ((AccessCredential.Bearer) credential).getToken());
            assertEquals(0, tokens.requests().size());
        });
    }

    @Test
    void letsTheApplicationsCredentialProviderWinAndWarns() {
        CredentialProvider own = () -> AccessCredential.bearer("own");

        List<String> warnings = warnings(AuthZenAutoConfiguration.class, () -> runner
                .withBean(CredentialProvider.class, () -> own)
                .run(context -> {
                    assertNull(context.getStartupFailure());
                    assertSame(own, context.getBean(CredentialProvider.class));
                }));

        assertEquals(List.of("authzen.pdp.client-registration-id is ignored: the CredentialProvider bean of the"
                + " application supplies the PEP's credential"), warnings);
    }

    @Test
    void failsToStartWithAnUnknownRegistration() {
        runner.withPropertyValues("authzen.pdp.client-registration-id=other").run(context -> {
            assertNotNull(context.getStartupFailure());
            assertTrue(rootMessage(context.getStartupFailure()).contains("names 'other', but there is no such"
                    + " registration"));
        });
    }

    @Test
    void failsToStartWithoutRegistrations() {
        new ApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(OAuth2ClientAutoConfiguration.class,
                        AuthZenAutoConfiguration.class))
                .withPropertyValues("authzen.pdp.url=" + PDP.url(), "authzen.pdp.client-registration-id=pdp")
                .run(context -> {
                    assertNotNull(context.getStartupFailure());
                    assertTrue(rootMessage(context.getStartupFailure()).contains("no such registration"));
                });
    }

    @Test
    void failsToStartWithARegistrationOfAnotherGrant() {
        runner.withPropertyValues(REGISTRATION + "authorization-grant-type=authorization_code",
                        REGISTRATION + "redirect-uri=http://localhost/callback",
                        "spring.security.oauth2.client.provider.pdp.authorization-uri=http://localhost/authorize")
                .run(context -> {
                    assertNotNull(context.getStartupFailure());
                    assertTrue(rootMessage(context.getStartupFailure()).contains("must use the client_credentials"
                            + " grant, not authorization_code"));
                });
    }

    @Test
    void failsToStartWithABlankRegistration() {
        runner.withPropertyValues("authzen.pdp.client-registration-id= ").run(context -> {
            assertNotNull(context.getStartupFailure());
            assertTrue(rootMessage(context.getStartupFailure()).contains("must name a registration"));
        });
    }

    @Test
    void failsToStartWhenThePropertyConfiguresNoCredential() {
        runner.withPropertyValues("authzen.pdp.client-registration-id=false").run(context -> {
            assertNotNull(context.getStartupFailure());
            assertTrue(rootMessage(context.getStartupFailure()).contains("configured no credential"));
        });
    }

    @Test
    void failsToStartWithoutSpringSecuritysOAuth2Client() {
        runner.withClassLoader(new FilteredClassLoader("org.springframework.security.oauth2.client"))
                .run(context -> {
                    assertNotNull(context.getStartupFailure());
                    assertTrue(rootMessage(context.getStartupFailure())
                            .contains("add spring-boot-starter-security-oauth2-client"));
                });
    }

    @Test
    void obtainsDpopBoundTokensWithTheProofsOfTheSignerBean() {
        KeyPair keys = DpopProofs.newKeyPair();
        tokens.tokenType("DPoP");

        runner.withBean(DpopSigner.class, () -> DpopSigner.of(keys)).run(context -> {
            assertNull(context.getStartupFailure());
            assertInstanceOf(AccessCredential.Dpop.class, context.getBean(CredentialProvider.class).getCredential());

            assertTrue(context.getBean(AuthZenClient.class).evaluate(request()).getDecision());

            assertEquals(List.of("DPoP t1"), PDP.authorizations());
            String tokenProof = tokens.requests().get(0).dpop();
            String pdpProof = PDP.proofs().get(0);
            assertTrue(DpopProofs.verifies(tokenProof, keys.getPublic()));
            assertTrue(DpopProofs.verifies(pdpProof, keys.getPublic()));
            Map<String, Object> claims = DpopProofs.claims(tokenProof);
            assertEquals("POST", claims.get("htm"));
            assertEquals(tokens.tokenUri(), claims.get("htu"));
            // The token request has no token to hash yet
            assertFalse(claims.containsKey("ath"));
            assertFalse(claims.containsKey("nonce"));
            assertNotNull(DpopProofs.claims(pdpProof).get("ath"));
            assertEquals(DpopProofs.header(tokenProof).get("jwk"), DpopProofs.header(pdpProof).get("jwk"));
            assertNotEquals(claims.get("jti"), DpopProofs.claims(pdpProof).get("jti"));
            // The client authentication of the registration stays as it is
            assertTrue(tokens.requests().get(0).authorization().startsWith("Basic "));
        });
    }

    @Test
    void obtainsDpopBoundTokensWithTheProofsOfTheProofProviderBean() {
        KeyPair keys = DpopProofs.newKeyPair();
        DpopProofProvider signed = SignerDpopProofProvider.of(DpopSigner.of(keys));
        AtomicInteger proofs = new AtomicInteger();
        DpopProofProvider own = parameters -> {
            proofs.incrementAndGet();
            return signed.proof(parameters);
        };
        tokens.tokenType("DPoP");

        runner.withBean(DpopProofProvider.class, () -> own).run(context -> {
            assertTrue(context.getBean(AuthZenClient.class).evaluate(request()).getDecision());

            assertEquals(List.of("DPoP t1"), PDP.authorizations());
            assertEquals(2, proofs.get());
            assertTrue(DpopProofs.verifies(tokens.requests().get(0).dpop(), keys.getPublic()));
        });
    }

    @Test
    void refusesABearerTokenWhenTheTokenRequestCarriedAProof() {
        runner.withBean(DpopSigner.class, () -> DpopSigner.of(DpopProofs.newKeyPair())).run(context -> {
            IllegalStateException failure = assertThrows(IllegalStateException.class,
                    () -> context.getBean(CredentialProvider.class).getCredential());

            assertTrue(failure.getMessage().contains("issued a Bearer token; the token request carried a DPoP"
                    + " proof, so only DPoP-bound tokens are accepted"));
            assertThrows(RuntimeException.class, () -> context.getBean(AuthZenClient.class).evaluate(request()));
            assertEquals(List.of(), PDP.authorizations());
        });
    }

    @Test
    void repeatsATokenRequestOnceWithTheNonceOfTheServerAndKeepsIt() {
        tokens.tokenType("DPoP");
        tokens.requireNonce("n-1");
        PDP.authorize("DPoP t2"::equals);

        runner.withBean(DpopSigner.class, () -> DpopSigner.of(DpopProofs.newKeyPair())).run(context -> {
            assertTrue(context.getBean(AuthZenClient.class).evaluate(request()).getDecision());

            // The PDP rejected t1, and the second token request sent the nonce at once
            assertEquals(List.of("DPoP t1", "DPoP t2"), PDP.authorizations());
            List<FakeTokenEndpoint.Request> requests = tokens.requests();
            assertEquals(3, requests.size());
            assertNull(DpopProofs.claims(requests.get(0).dpop()).get("nonce"));
            assertEquals("n-1", DpopProofs.claims(requests.get(1).dpop()).get("nonce"));
            assertEquals("n-1", DpopProofs.claims(requests.get(2).dpop()).get("nonce"));
            assertNotEquals(DpopProofs.claims(requests.get(0).dpop()).get("jti"),
                    DpopProofs.claims(requests.get(1).dpop()).get("jti"));
        });
    }

    @Test
    void failsToStartWithASignerAndAProofProviderBean() {
        DpopSigner signer = DpopSigner.of(DpopProofs.newKeyPair());

        runner.withBean(DpopSigner.class, () -> signer)
                .withBean(DpopProofProvider.class, () -> SignerDpopProofProvider.of(signer))
                .run(context -> {
                    assertNotNull(context.getStartupFailure());
                    assertTrue(rootMessage(context.getStartupFailure()).contains("Define a DpopSigner bean or a"
                            + " DpopProofProvider bean"));
                });
    }

    @Test
    void failsToStartWithTheApplicationsTokenResponseClientAndDpop() {
        OAuth2AccessTokenResponseClient<OAuth2ClientCredentialsGrantRequest> responseClient =
                grant -> OAuth2AccessTokenResponse.withToken("from-the-application")
                        .tokenType(OAuth2AccessToken.TokenType.DPOP)
                        .expiresIn(300)
                        .build();

        runner.withBean(OAuth2AccessTokenResponseClient.class, () -> responseClient)
                .withBean(DpopSigner.class, () -> DpopSigner.of(DpopProofs.newKeyPair()))
                .run(context -> {
                    assertNotNull(context.getStartupFailure());
                    assertTrue(rootMessage(context.getStartupFailure()).contains("must be the starter's while a"
                            + " DpopSigner or DpopProofProvider bean is defined"));
                });
    }

    private static EvaluationRequest request() {
        return EvaluationRequest.of(Subject.of("user", "alice"), Action.of("read"), Resource.of("document", "d-1"));
    }
}
