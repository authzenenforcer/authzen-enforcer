package io.github.authzenenforcer.spring.internal;

import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.client.ClientHttpResponse;

import java.io.IOException;

/** A response that forwards to another one; a subclass gives the body. */
abstract class ForwardingClientHttpResponse implements ClientHttpResponse {

    private final ClientHttpResponse response;

    ForwardingClientHttpResponse(ClientHttpResponse response) {
        this.response = response;
    }

    /**
     * Returns the response that this one forwards to.
     *
     * @return the response
     */
    final ClientHttpResponse getResponse() {
        return response;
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
    public void close() {
        response.close();
    }
}
