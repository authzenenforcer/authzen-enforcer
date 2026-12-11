package io.github.authzenenforcer.spring.internal;

import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpRequest;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.client.ClientHttpRequestExecution;
import org.springframework.http.client.ClientHttpRequestInterceptor;
import org.springframework.http.client.ClientHttpResponse;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.http.converter.FormHttpMessageConverter;
import org.springframework.security.oauth2.client.endpoint.OAuth2AccessTokenResponseClient;
import org.springframework.security.oauth2.client.endpoint.OAuth2ClientCredentialsGrantRequest;
import org.springframework.security.oauth2.client.endpoint.RestClientClientCredentialsTokenResponseClient;
import org.springframework.security.oauth2.client.http.OAuth2ErrorResponseErrorHandler;
import org.springframework.security.oauth2.core.http.converter.OAuth2AccessTokenResponseHttpMessageConverter;
import org.springframework.web.client.RestClient;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.http.HttpClient;
import java.time.Duration;
import java.util.Objects;

/**
 * Adds a DPoP proof to every token request of Spring Security's servlet token client; see
 * {@link DpopTokenRequests}.
 *
 * <p>The proof is built from the outgoing request, so that {@code htm} and {@code htu} are those the
 * server sees, and a repeated request gets a new one.
 */
public final class DpopTokenRequestInterceptor implements ClientHttpRequestInterceptor {

    private final DpopTokenRequests requests;

    /**
     * Creates the interceptor.
     *
     * @param requests the proofs and the nonce of the token requests
     */
    public DpopTokenRequestInterceptor(DpopTokenRequests requests) {
        this.requests = Objects.requireNonNull(requests, "requests must not be null");
    }

    /**
     * Creates the client credentials token client of Spring Security with a {@link RestClient} that
     * sends the proofs, configured as Spring Security configures its default one, but with timeouts
     * and a limit on the size of the response: the application cannot replace this client to set them.
     *
     * @param requests       the proofs and the nonce of the token requests
     * @param connectTimeout how long connecting to the authorization server may take
     * @param readTimeout    how long a token response may take
     * @return the token client
     */
    public static OAuth2AccessTokenResponseClient<OAuth2ClientCredentialsGrantRequest> tokenResponseClient(
            DpopTokenRequests requests, Duration connectTimeout, Duration readTimeout) {
        JdkClientHttpRequestFactory requestFactory = new JdkClientHttpRequestFactory(
                HttpClient.newBuilder().connectTimeout(connectTimeout).build());
        requestFactory.setReadTimeout(readTimeout);
        RestClient restClient = RestClient.builder()
                .requestFactory(requestFactory)
                .configureMessageConverters(converters -> converters
                        .addCustomConverter(new FormHttpMessageConverter())
                        .addCustomConverter(new OAuth2AccessTokenResponseHttpMessageConverter()))
                .defaultStatusHandler(new OAuth2ErrorResponseErrorHandler())
                // First, so that it bounds the response that the token client reads
                .requestInterceptor(new BoundedResponseInterceptor())
                .requestInterceptor(new DpopTokenRequestInterceptor(requests))
                .build();
        RestClientClientCredentialsTokenResponseClient client = new RestClientClientCredentialsTokenResponseClient();
        client.setRestClient(restClient);
        return client;
    }

    @Override
    public ClientHttpResponse intercept(HttpRequest request, byte[] body, ClientHttpRequestExecution execution)
            throws IOException {
        String sent = requests.nonce();
        ClientHttpResponse response = send(request, body, execution, sent);
        String received;
        int status;
        byte[] error;
        // A response that this method does not return is closed here, since no one else can
        try {
            received = requests.accept(response.getHeaders().getFirst(DpopTokenRequests.DPOP_NONCE));
            status = response.getStatusCode().value();
            if (received == null || received.equals(sent) || status != 400) {
                return response;
            }
            try (InputStream in = response.getBody()) {
                error = in.readNBytes(DpopTokenRequests.MAX_ERROR_BODY);
            }
        } catch (IOException | RuntimeException e) {
            response.close();
            throw e;
        }
        if (!DpopTokenRequests.asksForNonce(status, received, sent, error)) {
            // The error handler reads the body as the server sent it
            return new Buffered(response, error);
        }
        response.close();
        ClientHttpResponse repeated = send(request, body, execution, received);
        // Its nonce, if any, goes into the next token request; there is no second repeat
        requests.accept(repeated.getHeaders().getFirst(DpopTokenRequests.DPOP_NONCE));
        return repeated;
    }

    private ClientHttpResponse send(HttpRequest request, byte[] body, ClientHttpRequestExecution execution,
            String nonce) throws IOException {
        String proof = requests.proof(request.getMethod().name(), request.getURI(), nonce);
        request.getHeaders().set(DpopTokenRequests.DPOP, proof);
        return execution.execute(request, body);
    }

    /** A response whose body was read up to a limit; that part is read again, the server's response is closed. */
    private static final class Buffered implements ClientHttpResponse {

        private final ClientHttpResponse response;
        private final byte[] body;

        private Buffered(ClientHttpResponse response, byte[] body) {
            this.response = response;
            this.body = body;
        }

        @Override
        public HttpStatusCode getStatusCode() throws IOException {
            return response.getStatusCode();
        }

        @Override
        public String getStatusText() throws IOException {
            return response.getStatusText();
        }

        @Override
        public HttpHeaders getHeaders() {
            return response.getHeaders();
        }

        @Override
        public InputStream getBody() {
            return new ByteArrayInputStream(body);
        }

        @Override
        public void close() {
            response.close();
        }
    }
}
