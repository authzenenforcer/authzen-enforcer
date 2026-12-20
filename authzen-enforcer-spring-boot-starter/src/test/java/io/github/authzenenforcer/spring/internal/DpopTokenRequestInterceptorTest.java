package io.github.authzenenforcer.spring.internal;

import io.github.authzenenforcer.core.DpopException;
import io.github.authzenenforcer.core.auth.DpopProofProvider;
import io.github.authzenenforcer.core.auth.DpopSigner;
import io.github.authzenenforcer.core.auth.SignerDpopProofProvider;
import io.github.authzenenforcer.spring.DpopProofs;
import io.github.authzenenforcer.spring.FakeTokenEndpoint;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.client.ClientHttpRequestExecution;
import org.springframework.http.client.ClientHttpResponse;
import org.springframework.mock.http.client.MockClientHttpRequest;
import org.springframework.mock.http.client.MockClientHttpResponse;
import org.springframework.security.oauth2.client.endpoint.OAuth2AccessTokenResponseClient;
import org.springframework.security.oauth2.client.endpoint.OAuth2ClientCredentialsGrantRequest;
import org.springframework.security.oauth2.client.endpoint.RestClientClientCredentialsTokenResponseClient;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.OAuth2AuthorizationException;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DpopTokenRequestInterceptorTest {

    private static final URI TOKEN_URI = URI.create("https://as.example/realms/r/token?ignored=1");
    private static final byte[] FORM = "grant_type=client_credentials".getBytes(StandardCharsets.US_ASCII);

    private final DpopProofProvider signed = SignerDpopProofProvider.of(DpopSigner.of(DpopProofs.newKeyPair()));
    private final DpopTokenRequests requests = new DpopTokenRequests(signed);
    private final DpopTokenRequestInterceptor interceptor = new DpopTokenRequestInterceptor(requests);
    private final Deque<MockClientHttpResponse> responses = new ArrayDeque<>();
    private final List<String> sentProofs = new ArrayList<>();
    private final ClientHttpRequestExecution execution = (request, body) -> {
        assertArrayEquals(FORM, body);
        sentProofs.add(request.getHeaders().getFirst("DPoP"));
        return responses.removeFirst();
    };

    @Test
    void addsAProofOfTheOutgoingRequest() throws IOException {
        responses.add(ok(null));

        try (ClientHttpResponse response = interceptor.intercept(request(), FORM, execution)) {
            assertEquals(HttpStatus.OK, response.getStatusCode());
        }

        assertEquals(1, sentProofs.size());
        assertEquals("POST", DpopProofs.claims(sentProofs.get(0)).get("htm"));
        // Without the query, as RFC 9449 section 4.2 asks
        assertEquals("https://as.example/realms/r/token", DpopProofs.claims(sentProofs.get(0)).get("htu"));
        assertFalse(DpopProofs.claims(sentProofs.get(0)).containsKey("ath"));
    }

    @Test
    void repeatsOnceWithANewNonceAndKeepsItForTheNextRequest() throws IOException {
        responses.add(nonceError("n-1"));
        responses.add(ok("n-2"));
        responses.add(ok(null));

        assertEquals(HttpStatus.OK, interceptor.intercept(request(), FORM, execution).getStatusCode());
        assertEquals(HttpStatus.OK, interceptor.intercept(request(), FORM, execution).getStatusCode());

        assertEquals(3, sentProofs.size());
        assertNull(DpopProofs.claims(sentProofs.get(0)).get("nonce"));
        assertEquals("n-1", DpopProofs.claims(sentProofs.get(1)).get("nonce"));
        // A nonce of a successful response goes into the next request as well
        assertEquals("n-2", DpopProofs.claims(sentProofs.get(2)).get("nonce"));
    }

    @Test
    void doesNotRepeatWhenTheServerAsksForTheNonceTheRequestSent() throws IOException {
        responses.add(nonceError("n-1"));
        responses.add(nonceError("n-1"));

        ClientHttpResponse response = interceptor.intercept(request(), FORM, execution);

        assertEquals(HttpStatus.BAD_REQUEST, response.getStatusCode());
        assertEquals(2, sentProofs.size());
        assertTrue(responses.isEmpty());
    }

    @Test
    void doesNotRepeatMoreThanOnce() throws IOException {
        responses.add(nonceError("n-1"));
        responses.add(nonceError("n-2"));

        ClientHttpResponse response = interceptor.intercept(request(), FORM, execution);

        assertEquals(HttpStatus.BAD_REQUEST, response.getStatusCode());
        assertEquals(2, sentProofs.size());
        // The next token request starts with the latest nonce
        assertEquals("n-2", requests.nonce());
    }

    @Test
    void passesOtherErrorsOnWithTheirBody() throws IOException {
        AtomicBoolean closed = new AtomicBoolean();
        MockClientHttpResponse error = new MockClientHttpResponse(
                "{\"error\":\"invalid_client\"}".getBytes(StandardCharsets.UTF_8), HttpStatus.BAD_REQUEST) {
            @Override
            public void close() {
                closed.set(true);
                super.close();
            }
        };
        error.getHeaders().set("DPoP-Nonce", "n-1");
        responses.add(error);

        ClientHttpResponse response = interceptor.intercept(request(), FORM, execution);

        assertEquals(HttpStatus.BAD_REQUEST, response.getStatusCode());
        assertEquals("{\"error\":\"invalid_client\"}",
                new String(response.getBody().readAllBytes(), StandardCharsets.UTF_8));
        assertEquals(1, sentProofs.size());
        response.close();
        assertTrue(closed.get());
    }

    @Test
    void closesAResponseWhoseStatusCannotBeRead() {
        AtomicBoolean closed = new AtomicBoolean();
        MockClientHttpResponse broken = new MockClientHttpResponse(new byte[0], HttpStatus.OK) {
            @Override
            public HttpStatusCode getStatusCode() {
                throw new UncheckedIOException(new IOException("connection reset"));
            }

            @Override
            public void close() {
                closed.set(true);
                super.close();
            }
        };
        broken.getHeaders().set("DPoP-Nonce", "n-1");
        responses.add(broken);

        assertThrows(UncheckedIOException.class, () -> interceptor.intercept(request(), FORM, execution));

        assertTrue(closed.get());
    }

    @Test
    void returnsAnErrorWithoutANonceAsItIs() throws IOException {
        MockClientHttpResponse error = new MockClientHttpResponse(
                "{\"error\":\"use_dpop_nonce\"}".getBytes(StandardCharsets.UTF_8), HttpStatus.BAD_REQUEST);
        responses.add(error);

        assertSame(error, interceptor.intercept(request(), FORM, execution));
        assertEquals(1, sentProofs.size());
    }

    @Test
    void ignoresNoncesThatAProofCannotCarry() throws IOException {
        responses.add(nonceError("a b"));
        responses.add(nonceError("n".repeat(1025)));

        assertEquals(HttpStatus.BAD_REQUEST, interceptor.intercept(request(), FORM, execution).getStatusCode());
        assertEquals(HttpStatus.BAD_REQUEST, interceptor.intercept(request(), FORM, execution).getStatusCode());

        assertEquals(2, sentProofs.size());
        assertNull(requests.nonce());
    }

    @Test
    void acceptsANonceOfTheLongestLength() {
        String longest = "n".repeat(1024);

        assertEquals(longest, requests.accept(longest));
        assertEquals(longest, requests.nonce());
    }

    @Test
    void failsWhenTheProofIsNotACompactJws() {
        DpopTokenRequestInterceptor broken = new DpopTokenRequestInterceptor(
                new DpopTokenRequests(parameters -> "a.b.c\r\nInjected: header"));

        DpopException failure = assertThrows(DpopException.class, () -> broken.intercept(request(), FORM, execution));

        assertTrue(failure.getMessage().contains("not a compact JWS"));
        assertTrue(sentProofs.isEmpty());
    }

    @Test
    void wrapsAFailingProofProvider() {
        DpopTokenRequestInterceptor broken = new DpopTokenRequestInterceptor(new DpopTokenRequests(parameters -> {
            throw new IllegalStateException("key unavailable");
        }));

        DpopException failure = assertThrows(DpopException.class, () -> broken.intercept(request(), FORM, execution));

        assertEquals("key unavailable", failure.getCause().getMessage());
        assertTrue(sentProofs.isEmpty());
    }

    @Test
    void givesUpOnATokenResponseAfterTheReadTimeout() throws InterruptedException {
        try (FakeTokenEndpoint tokens = new FakeTokenEndpoint()) {
            CountDownLatch entered = tokens.hold();
            ClientRegistration registration = ClientRegistration.withRegistrationId("pdp")
                    .clientId("pep")
                    .clientSecret(UUID.randomUUID().toString())
                    .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
                    .tokenUri(tokens.tokenUri())
                    .build();
            OAuth2AccessTokenResponseClient<OAuth2ClientCredentialsGrantRequest> client =
                    DpopTokenRequestInterceptor.tokenResponseClient(requests, Duration.ofSeconds(5),
                            Duration.ofMillis(300));

            long start = System.nanoTime();
            assertThrows(RuntimeException.class,
                    () -> client.getTokenResponse(new OAuth2ClientCredentialsGrantRequest(registration)));

            assertTrue(entered.await(5, TimeUnit.SECONDS));
            // The held endpoint would answer only after ten seconds
            assertTrue(Duration.ofNanos(System.nanoTime() - start).compareTo(Duration.ofSeconds(5)) < 0);
            tokens.release();
        }
    }

    @Test
    void refusesATokenResponseLongerThanTheLimit() {
        try (FakeTokenEndpoint tokens = new FakeTokenEndpoint()) {
            tokens.tokenType("DPoP");
            OAuth2AccessTokenResponseClient<OAuth2ClientCredentialsGrantRequest> client =
                    DpopTokenRequestInterceptor.tokenResponseClient(requests, Duration.ofSeconds(5),
                            Duration.ofSeconds(5));
            OAuth2ClientCredentialsGrantRequest grant = new OAuth2ClientCredentialsGrantRequest(registration(tokens));

            tokens.padding(BoundedResponseInterceptor.MAX_BODY - 200);
            assertEquals("t1", client.getTokenResponse(grant).getAccessToken().getTokenValue());

            tokens.padding(BoundedResponseInterceptor.MAX_BODY);
            assertThrows(RuntimeException.class, () -> client.getTokenResponse(grant));
        }
    }

    // The status handler is set up apart from Spring Security's default client: its errors must
    // stay those of that client
    @ParameterizedTest
    @ValueSource(ints = {400, 401, 500})
    void answersATokenErrorAsSpringSecuritysOwnClientDoes(int status) {
        try (FakeTokenEndpoint tokens = new FakeTokenEndpoint()) {
            tokens.status(status);
            OAuth2ClientCredentialsGrantRequest grant = new OAuth2ClientCredentialsGrantRequest(registration(tokens));
            OAuth2AuthorizationException expected = assertThrows(OAuth2AuthorizationException.class,
                    () -> new RestClientClientCredentialsTokenResponseClient().getTokenResponse(grant));

            OAuth2AuthorizationException failure = assertThrows(OAuth2AuthorizationException.class,
                    () -> DpopTokenRequestInterceptor.tokenResponseClient(requests, Duration.ofSeconds(5),
                            Duration.ofSeconds(5)).getTokenResponse(grant));

            assertEquals(expected.getClass(), failure.getClass());
            assertEquals(expected.getError().getErrorCode(), failure.getError().getErrorCode());
            assertEquals(status == 400 ? "invalid_client" : "invalid_token_response",
                    failure.getError().getErrorCode());
        }
    }

    private static ClientRegistration registration(FakeTokenEndpoint tokens) {
        return ClientRegistration.withRegistrationId("pdp")
                .clientId("pep")
                .clientSecret(UUID.randomUUID().toString())
                .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
                .tokenUri(tokens.tokenUri())
                .build();
    }

    private static MockClientHttpRequest request() {
        return new MockClientHttpRequest(HttpMethod.POST, TOKEN_URI);
    }

    private static MockClientHttpResponse ok(String nonce) {
        MockClientHttpResponse response = new MockClientHttpResponse(
                "{\"access_token\":\"t\",\"token_type\":\"DPoP\"}".getBytes(StandardCharsets.UTF_8), HttpStatus.OK);
        if (nonce != null) {
            response.getHeaders().set("DPoP-Nonce", nonce);
        }
        return response;
    }

    private static MockClientHttpResponse nonceError(String nonce) {
        MockClientHttpResponse response = new MockClientHttpResponse(
                "{\"error\":\"use_dpop_nonce\"}".getBytes(StandardCharsets.UTF_8), HttpStatus.BAD_REQUEST);
        response.getHeaders().set("DPoP-Nonce", nonce);
        return response;
    }
}
