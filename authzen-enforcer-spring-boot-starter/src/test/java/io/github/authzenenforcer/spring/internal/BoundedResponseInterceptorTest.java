package io.github.authzenenforcer.spring.internal;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.client.ClientHttpRequestExecution;
import org.springframework.http.client.ClientHttpResponse;
import org.springframework.mock.http.client.MockClientHttpRequest;
import org.springframework.mock.http.client.MockClientHttpResponse;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class BoundedResponseInterceptorTest {

    private final BoundedResponseInterceptor interceptor = new BoundedResponseInterceptor();

    @Test
    void readsABodyOfTheLongestLength() throws IOException {
        try (ClientHttpResponse response = intercept(BoundedResponseInterceptor.MAX_BODY);
                InputStream body = response.getBody()) {
            assertEquals(HttpStatus.OK, response.getStatusCode());
            assertEquals(BoundedResponseInterceptor.MAX_BODY, body.readAllBytes().length);
        }
    }

    @Test
    void failsOnALongerBody() throws IOException {
        try (ClientHttpResponse response = intercept(BoundedResponseInterceptor.MAX_BODY + 1);
                InputStream body = response.getBody()) {
            assertThrows(IOException.class, body::readAllBytes);
        }
    }

    @Test
    void countsBytesReadOneAtATimeAndSkipped() throws IOException {
        try (ClientHttpResponse response = intercept(BoundedResponseInterceptor.MAX_BODY + 1);
                InputStream body = response.getBody()) {
            assertEquals(BoundedResponseInterceptor.MAX_BODY, body.skip(BoundedResponseInterceptor.MAX_BODY));
            assertThrows(IOException.class, body::read);
        }
    }

    private ClientHttpResponse intercept(int length) throws IOException {
        ClientHttpRequestExecution execution = (request, body) -> new MockClientHttpResponse(new byte[length],
                HttpStatus.OK);
        return interceptor.intercept(new MockClientHttpRequest(HttpMethod.POST, URI.create("https://as.example/token")),
                new byte[0], execution);
    }
}
