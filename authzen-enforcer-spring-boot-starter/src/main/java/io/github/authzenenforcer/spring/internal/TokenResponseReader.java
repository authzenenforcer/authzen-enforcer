package io.github.authzenenforcer.spring.internal;

import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.ReactiveHttpInputMessage;
import org.springframework.http.client.reactive.ClientHttpResponse;
import org.springframework.security.oauth2.core.OAuth2AuthorizationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.endpoint.DefaultMapOAuth2AccessTokenResponseConverter;
import org.springframework.security.oauth2.core.endpoint.OAuth2AccessTokenResponse;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.web.reactive.function.BodyExtractor;
import org.springframework.web.reactive.function.BodyExtractors;

import reactor.core.publisher.Mono;

import java.util.Map;

/**
 * Reads the token response of Spring Security's reactive client-credentials token client, so that
 * a DPoP token type survives; see {@link #read(ReactiveHttpInputMessage, BodyExtractor.Context)}.
 */
final class TokenResponseReader {

    private static final String INVALID_TOKEN_RESPONSE = "invalid_token_response";
    private static final ParameterizedTypeReference<Map<String, Object>> MEMBERS = new ParameterizedTypeReference<>() {
    };
    private static final DefaultMapOAuth2AccessTokenResponseConverter MEMBER_CONVERTER =
            new DefaultMapOAuth2AccessTokenResponseConverter();

    private TokenResponseReader() {
    }

    // Spring Security's reactive extractor (up to 7.2.0 at least) maps only the bearer token type and
    // fails on DPoP; this one maps the members as its servlet token client does, which knows DPoP
    // Unlike Spring Security's reactive extractor, and like its servlet client, a response that is not
    // 2xx or that has an error member is an error even if it also carries a token
    static Mono<OAuth2AccessTokenResponse> read(ReactiveHttpInputMessage message,
            BodyExtractor.Context context) {
        boolean successful = !(message instanceof ClientHttpResponse response)
                || response.getStatusCode().is2xxSuccessful();
        return BodyExtractors.toMono(MEMBERS).extract(message, context)
                .onErrorMap(e -> !(e instanceof OAuth2AuthorizationException), e -> new OAuth2AuthorizationException(
                        new OAuth2Error(INVALID_TOKEN_RESPONSE, "The token response could not be read", null), e))
                .switchIfEmpty(Mono.error(() -> new OAuth2AuthorizationException(
                        new OAuth2Error(INVALID_TOKEN_RESPONSE, "The token response is empty", null))))
                .flatMap(members -> {
                    if (!successful || members.containsKey(OAuth2ParameterNames.ERROR)) {
                        String error = text(members.get(OAuth2ParameterNames.ERROR));
                        return Mono.error(new OAuth2AuthorizationException(new OAuth2Error(
                                error == null || error.isEmpty() ? INVALID_TOKEN_RESPONSE : error,
                                text(members.get(OAuth2ParameterNames.ERROR_DESCRIPTION)),
                                text(members.get(OAuth2ParameterNames.ERROR_URI)))));
                    }
                    try {
                        return Mono.just(MEMBER_CONVERTER.convert(members));
                    } catch (RuntimeException e) {
                        return Mono.error(new OAuth2AuthorizationException(new OAuth2Error(INVALID_TOKEN_RESPONSE,
                                "The token response could not be read", null), e));
                    }
                });
    }

    private static String text(Object value) {
        return value instanceof String string ? string : null;
    }
}
