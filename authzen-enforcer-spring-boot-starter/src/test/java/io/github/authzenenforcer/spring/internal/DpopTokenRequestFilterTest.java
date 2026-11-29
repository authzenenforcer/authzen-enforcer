package io.github.authzenenforcer.spring.internal;

import io.github.authzenenforcer.core.DpopException;
import io.github.authzenenforcer.core.auth.DpopProofParameters;
import io.github.authzenenforcer.core.auth.DpopProofProvider;
import io.github.authzenenforcer.core.auth.DpopSigner;
import io.github.authzenenforcer.core.auth.SignerDpopProofProvider;
import io.github.authzenenforcer.spring.DpopProofs;

import org.junit.jupiter.api.Test;
import org.springframework.core.io.buffer.DefaultDataBufferFactory;
import org.springframework.http.codec.HttpMessageReader;
import org.springframework.http.server.reactive.ServerHttpResponse;
import org.springframework.mock.http.client.reactive.MockClientHttpResponse;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.OAuth2AuthorizationException;
import org.springframework.security.oauth2.core.endpoint.OAuth2AccessTokenResponse;
import org.springframework.web.reactive.function.BodyExtractor;
import org.springframework.web.reactive.function.client.ExchangeStrategies;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.web.reactive.function.client.ClientRequest;
import org.springframework.web.reactive.function.client.ClientResponse;
import org.springframework.web.reactive.function.client.ExchangeFunction;

import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DpopTokenRequestFilterTest {

    private static final URI TOKEN_URI = URI.create("https://as.example/realms/r/token?ignored=1");
    private static final Duration TIMEOUT = Duration.ofSeconds(5);

    private final DpopProofProvider signed = SignerDpopProofProvider.of(DpopSigner.of(DpopProofs.newKeyPair()));
    private final DpopTokenRequests requests = new DpopTokenRequests(signed);
    private final DpopTokenRequestFilter filter = new DpopTokenRequestFilter(requests);
    private final Deque<ClientResponse> responses = new ArrayDeque<>();
    private final List<String> sentProofs = new ArrayList<>();
    private final ExchangeFunction exchange = request -> {
        sentProofs.add(request.headers().getFirst("DPoP"));
        return Mono.just(responses.removeFirst());
    };

    @Test
    void addsAProofOfTheOutgoingRequest() {
        responses.add(ok(null));

        assertEquals(HttpStatus.OK, filter.filter(request(), exchange).block(TIMEOUT).statusCode());

        assertEquals(1, sentProofs.size());
        assertEquals("POST", DpopProofs.claims(sentProofs.get(0)).get("htm"));
        assertEquals("https://as.example/realms/r/token", DpopProofs.claims(sentProofs.get(0)).get("htu"));
        assertFalse(DpopProofs.claims(sentProofs.get(0)).containsKey("ath"));
    }

    @Test
    void repeatsOnceWithANewNonceAndKeepsItForTheNextRequest() {
        responses.add(nonceError("n-1"));
        responses.add(ok("n-2"));
        responses.add(ok(null));

        assertEquals(HttpStatus.OK, filter.filter(request(), exchange).block(TIMEOUT).statusCode());
        assertEquals(HttpStatus.OK, filter.filter(request(), exchange).block(TIMEOUT).statusCode());

        assertEquals(3, sentProofs.size());
        assertNull(DpopProofs.claims(sentProofs.get(0)).get("nonce"));
        assertEquals("n-1", DpopProofs.claims(sentProofs.get(1)).get("nonce"));
        assertEquals("n-2", DpopProofs.claims(sentProofs.get(2)).get("nonce"));
    }

    @Test
    void doesNotRepeatWhenTheServerAsksForTheNonceTheRequestSent() {
        responses.add(nonceError("n-1"));
        responses.add(nonceError("n-1"));

        assertEquals(HttpStatus.BAD_REQUEST, filter.filter(request(), exchange).block(TIMEOUT).statusCode());

        assertEquals(2, sentProofs.size());
        assertTrue(responses.isEmpty());
    }

    @Test
    void doesNotRepeatMoreThanOnce() {
        responses.add(nonceError("n-1"));
        responses.add(nonceError("n-2"));

        assertEquals(HttpStatus.BAD_REQUEST, filter.filter(request(), exchange).block(TIMEOUT).statusCode());

        assertEquals(2, sentProofs.size());
        assertEquals("n-2", requests.nonce());
    }

    @Test
    void passesOtherErrorsOnWithTheirBody() {
        responses.add(ClientResponse.create(HttpStatus.BAD_REQUEST)
                .header("Content-Type", MediaType.APPLICATION_JSON_VALUE)
                .header("DPoP-Nonce", "n-1")
                .body("{\"error\":\"invalid_client\"}")
                .build());

        ClientResponse response = filter.filter(request(), exchange).block(TIMEOUT);

        assertEquals(HttpStatus.BAD_REQUEST, response.statusCode());
        assertEquals("{\"error\":\"invalid_client\"}", response.bodyToMono(String.class).block(TIMEOUT));
        assertEquals(1, sentProofs.size());
    }

    @Test
    void readsTheBodyOfAnErrorItPassesOnOnlyOnce() {
        AtomicInteger subscriptions = new AtomicInteger();
        responses.add(ClientResponse.create(HttpStatus.BAD_REQUEST)
                .header("DPoP-Nonce", "n-1")
                .body(Flux.defer(() -> {
                    subscriptions.incrementAndGet();
                    return Flux.just(DefaultDataBufferFactory.sharedInstance.wrap(
                            "{\"error\":\"invalid_client\"}".getBytes(StandardCharsets.UTF_8)));
                }))
                .build());

        ClientResponse response = filter.filter(request(), exchange).block(TIMEOUT);

        assertEquals("{\"error\":\"invalid_client\"}", response.bodyToMono(String.class).block(TIMEOUT));
        assertEquals(1, subscriptions.get());
    }

    @Test
    void readsADpopTokenResponse() {
        OAuth2AccessTokenResponse token = extract(HttpStatus.OK,
                "{\"access_token\":\"t\",\"token_type\":\"DPoP\",\"expires_in\":300}").block(TIMEOUT);

        assertEquals(OAuth2AccessToken.TokenType.DPOP, token.getAccessToken().getTokenType());
        assertEquals("t", token.getAccessToken().getTokenValue());
    }

    @Test
    void refusesATokenInAnErrorResponse() {
        OAuth2AuthorizationException failure = assertThrows(OAuth2AuthorizationException.class,
                () -> extract(HttpStatus.INTERNAL_SERVER_ERROR,
                        "{\"access_token\":\"t\",\"token_type\":\"DPoP\"}").block(TIMEOUT));

        assertEquals("invalid_token_response", failure.getError().getErrorCode());
    }

    @Test
    void refusesATokenBesideAnErrorMemberOfAnyType() {
        OAuth2AuthorizationException failure = assertThrows(OAuth2AuthorizationException.class,
                () -> extract(HttpStatus.OK,
                        "{\"error\":{\"code\":1},\"access_token\":\"t\",\"token_type\":\"DPoP\"}").block(TIMEOUT));

        assertEquals("invalid_token_response", failure.getError().getErrorCode());
    }

    @Test
    void reportsTheErrorOfTheServer() {
        OAuth2AuthorizationException failure = assertThrows(OAuth2AuthorizationException.class,
                () -> extract(HttpStatus.UNAUTHORIZED,
                        "{\"error\":\"invalid_client\",\"error_description\":\"unknown\"}").block(TIMEOUT));

        assertEquals("invalid_client", failure.getError().getErrorCode());
        assertEquals("unknown", failure.getError().getDescription());
    }

    @Test
    void refusesAnUnreadableTokenResponse() {
        OAuth2AuthorizationException failure = assertThrows(OAuth2AuthorizationException.class,
                () -> extract(HttpStatus.OK, "not json").block(TIMEOUT));

        assertEquals("invalid_token_response", failure.getError().getErrorCode());
    }

    @Test
    void readsOnlyTheStartOfALargeErrorBody() {
        String large = "{\"error\":\"invalid_client\",\"padding\":\"" + "x".repeat(64 * 1024) + "\"}";
        responses.add(ClientResponse.create(HttpStatus.BAD_REQUEST)
                .header("DPoP-Nonce", "n-1")
                .body(large)
                .build());

        ClientResponse response = filter.filter(request(), exchange).block(TIMEOUT);

        assertEquals(DpopTokenRequests.MAX_ERROR_BODY, response.bodyToMono(byte[].class).block(TIMEOUT).length);
        assertEquals(1, sentProofs.size());
    }

    @Test
    void ignoresNoncesThatAProofCannotCarry() {
        responses.add(nonceError("a b"));
        responses.add(nonceError("n".repeat(1025)));

        filter.filter(request(), exchange).block(TIMEOUT);
        filter.filter(request(), exchange).block(TIMEOUT);

        assertEquals(2, sentProofs.size());
        assertNull(requests.nonce());
    }

    @Test
    void createsTheProofAsynchronously() {
        DpopProofProvider asynchronous = new DpopProofProvider() {
            @Override
            public String proof(DpopProofParameters parameters) {
                throw new AssertionError("the filter must not wait for a proof");
            }

            @Override
            public CompletionStage<String> proofAsync(DpopProofParameters parameters) {
                return CompletableFuture.supplyAsync(() -> signed.proof(parameters));
            }
        };
        responses.add(ok(null));

        new DpopTokenRequestFilter(new DpopTokenRequests(asynchronous)).filter(request(), exchange).block(TIMEOUT);

        assertEquals(1, sentProofs.size());
        assertTrue(DpopProofs.claims(sentProofs.get(0)).containsKey("jti"));
    }

    @Test
    void failsWhenTheProofIsNotACompactJws() {
        DpopTokenRequestFilter broken = new DpopTokenRequestFilter(
                new DpopTokenRequests(parameters -> "a.b.c\r\nInjected: header"));

        DpopException failure = assertThrows(DpopException.class,
                () -> broken.filter(request(), exchange).block(TIMEOUT));

        assertTrue(failure.getMessage().contains("not a compact JWS"));
        assertTrue(sentProofs.isEmpty());
    }

    @Test
    void wrapsAFailingAsynchronousProofProvider() {
        DpopProofProvider failing = new DpopProofProvider() {
            @Override
            public String proof(DpopProofParameters parameters) {
                throw new AssertionError("not called");
            }

            @Override
            public CompletionStage<String> proofAsync(DpopProofParameters parameters) {
                return CompletableFuture.failedFuture(new IllegalStateException("key unavailable"));
            }
        };

        DpopException failure = assertThrows(DpopException.class, () -> new DpopTokenRequestFilter(
                new DpopTokenRequests(failing)).filter(request(), exchange).block(TIMEOUT));

        assertEquals("key unavailable", failure.getCause().getMessage());
        assertTrue(sentProofs.isEmpty());
    }

    @Test
    void failsWhenTheProviderReturnsNoStage() {
        DpopProofProvider empty = new DpopProofProvider() {
            @Override
            public String proof(DpopProofParameters parameters) {
                throw new AssertionError("not called");
            }

            @Override
            public CompletionStage<String> proofAsync(DpopProofParameters parameters) {
                return null;
            }
        };

        assertThrows(DpopException.class, () -> new DpopTokenRequestFilter(new DpopTokenRequests(empty))
                .filter(request(), exchange).block(TIMEOUT));
        assertTrue(sentProofs.isEmpty());
    }

    private static Mono<OAuth2AccessTokenResponse> extract(HttpStatus status, String body) {
        MockClientHttpResponse response = new MockClientHttpResponse(status);
        response.getHeaders().setContentType(MediaType.APPLICATION_JSON);
        response.setBody(body);
        ExchangeStrategies strategies = ExchangeStrategies.withDefaults();
        return DpopTokenRequestFilter.tokenResponse(response, new BodyExtractor.Context() {
            @Override
            public List<HttpMessageReader<?>> messageReaders() {
                return strategies.messageReaders();
            }

            @Override
            public Optional<ServerHttpResponse> serverResponse() {
                return Optional.empty();
            }

            @Override
            public Map<String, Object> hints() {
                return Map.of();
            }
        });
    }

    private static ClientRequest request() {
        return ClientRequest.create(HttpMethod.POST, TOKEN_URI).build();
    }

    private static ClientResponse ok(String nonce) {
        ClientResponse.Builder builder = ClientResponse.create(HttpStatus.OK)
                .header("Content-Type", MediaType.APPLICATION_JSON_VALUE)
                .body("{\"access_token\":\"t\",\"token_type\":\"DPoP\"}");
        if (nonce != null) {
            builder.header("DPoP-Nonce", nonce);
        }
        return builder.build();
    }

    private static ClientResponse nonceError(String nonce) {
        return ClientResponse.create(HttpStatus.BAD_REQUEST)
                .header("Content-Type", MediaType.APPLICATION_JSON_VALUE)
                .header("DPoP-Nonce", nonce)
                .body("{\"error\":\"use_dpop_nonce\"}")
                .build();
    }
}
