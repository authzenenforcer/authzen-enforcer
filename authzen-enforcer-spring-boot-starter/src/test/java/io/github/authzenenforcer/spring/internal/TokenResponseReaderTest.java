package io.github.authzenenforcer.spring.internal;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.codec.HttpMessageReader;
import org.springframework.http.server.reactive.ServerHttpResponse;
import org.springframework.mock.http.client.reactive.MockClientHttpResponse;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.OAuth2AuthorizationException;
import org.springframework.security.oauth2.core.endpoint.OAuth2AccessTokenResponse;
import org.springframework.web.reactive.function.BodyExtractor;
import org.springframework.web.reactive.function.client.ExchangeStrategies;

import reactor.core.publisher.Mono;

import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class TokenResponseReaderTest {

    private static final Duration TIMEOUT = Duration.ofSeconds(5);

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

    private static Mono<OAuth2AccessTokenResponse> extract(HttpStatus status, String body) {
        MockClientHttpResponse response = new MockClientHttpResponse(status);
        response.getHeaders().setContentType(MediaType.APPLICATION_JSON);
        response.setBody(body);
        ExchangeStrategies strategies = ExchangeStrategies.withDefaults();
        return TokenResponseReader.read(response, new BodyExtractor.Context() {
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
}
