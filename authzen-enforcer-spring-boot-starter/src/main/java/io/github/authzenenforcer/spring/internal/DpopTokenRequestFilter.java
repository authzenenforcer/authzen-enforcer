package io.github.authzenenforcer.spring.internal;

import org.springframework.core.io.buffer.DataBuffer;
import org.springframework.core.io.buffer.DataBufferUtils;
import org.springframework.core.io.buffer.DefaultDataBufferFactory;
import org.springframework.security.oauth2.client.endpoint.OAuth2ClientCredentialsGrantRequest;
import org.springframework.security.oauth2.client.endpoint.ReactiveOAuth2AccessTokenResponseClient;
import org.springframework.security.oauth2.client.endpoint.WebClientReactiveClientCredentialsTokenResponseClient;
import org.springframework.web.reactive.function.BodyExtractors;
import org.springframework.web.reactive.function.client.ClientRequest;
import org.springframework.web.reactive.function.client.ClientResponse;
import org.springframework.web.reactive.function.client.ExchangeFilterFunction;
import org.springframework.web.reactive.function.client.ExchangeFunction;
import org.springframework.web.reactive.function.client.WebClient;

import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import java.util.Objects;

/**
 * Adds a DPoP proof to every token request of Spring Security's reactive token client; see
 * {@link DpopTokenRequests}.
 *
 * <p>The proof is built from the outgoing request, so that {@code htm} and {@code htu} are those the
 * server sees, and a repeated request gets a new one. No thread waits for a proof: it comes from
 * the provider's {@code proofAsync}.
 */
public final class DpopTokenRequestFilter implements ExchangeFilterFunction {

    private final DpopTokenRequests requests;

    /**
     * Creates the filter.
     *
     * @param requests the proofs and the nonce of the token requests
     */
    public DpopTokenRequestFilter(DpopTokenRequests requests) {
        this.requests = Objects.requireNonNull(requests, "requests must not be null");
    }

    /**
     * Creates the reactive client credentials token client of Spring Security with a
     * {@link WebClient} that sends the proofs, configured as Spring Security configures its default
     * one.
     *
     * @param requests the proofs and the nonce of the token requests
     * @return the token client
     */
    public static ReactiveOAuth2AccessTokenResponseClient<OAuth2ClientCredentialsGrantRequest> tokenResponseClient(
            DpopTokenRequests requests) {
        WebClientReactiveClientCredentialsTokenResponseClient client =
                new WebClientReactiveClientCredentialsTokenResponseClient();
        client.setWebClient(WebClient.builder().filter(new DpopTokenRequestFilter(requests)).build());
        client.setBodyExtractor(TokenResponseReader::read);
        return client;
    }

    @Override
    public Mono<ClientResponse> filter(ClientRequest request, ExchangeFunction next) {
        return Mono.defer(() -> {
            String sent = requests.nonce();
            return send(request, next, sent).flatMap(response -> inspect(request, next, sent, response));
        });
    }

    private Mono<ClientResponse> inspect(ClientRequest request, ExchangeFunction next, String sent,
            ClientResponse response) {
        String received = requests.accept(response.headers().asHttpHeaders().getFirst(DpopTokenRequests.DPOP_NONCE));
        int status = response.statusCode().value();
        if (received == null || received.equals(sent) || status != 400) {
            return Mono.just(response);
        }
        // Taking only the start cancels the rest of the body, which releases the connection
        return DataBufferUtils.join(DataBufferUtils.takeUntilByteCount(
                        response.body(BodyExtractors.toDataBuffers()), DpopTokenRequests.MAX_ERROR_BODY))
                .map(DpopTokenRequestFilter::bytes)
                .defaultIfEmpty(new byte[0])
                .flatMap(error -> {
                    if (!DpopTokenRequests.asksForNonce(status, received, sent, error)) {
                        // The body extractor reads the error as the server sent it. The function form
                        // replaces the body that was already read without subscribing to it again
                        return Mono.just(response.mutate()
                                .body(read -> Flux.just(DefaultDataBufferFactory.sharedInstance.wrap(error)))
                                .build());
                    }
                    // Its nonce, if any, goes into the next token request; there is no second repeat
                    return send(request, next, received).doOnNext(repeated -> requests.accept(
                            repeated.headers().asHttpHeaders().getFirst(DpopTokenRequests.DPOP_NONCE)));
                });
    }

    private Mono<ClientResponse> send(ClientRequest request, ExchangeFunction next, String nonce) {
        return Mono.fromCompletionStage(() -> requests.proofAsync(request.method().name(), request.url(), nonce))
                .flatMap(proof -> next.exchange(ClientRequest.from(request)
                        .headers(headers -> headers.set(DpopTokenRequests.DPOP, proof))
                        .build()));
    }

    private static byte[] bytes(DataBuffer buffer) {
        try {
            byte[] bytes = new byte[buffer.readableByteCount()];
            buffer.read(bytes);
            return bytes;
        } finally {
            DataBufferUtils.release(buffer);
        }
    }
}
