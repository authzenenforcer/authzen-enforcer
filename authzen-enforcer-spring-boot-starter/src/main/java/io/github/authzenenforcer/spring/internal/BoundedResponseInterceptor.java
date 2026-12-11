package io.github.authzenenforcer.spring.internal;

import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpRequest;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.client.ClientHttpRequestExecution;
import org.springframework.http.client.ClientHttpRequestInterceptor;
import org.springframework.http.client.ClientHttpResponse;

import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;

/**
 * Fails the reading of a response body that is longer than a limit, so that a token response cannot
 * take unbounded memory. The reactive token client has the same limit through the in-memory limit
 * of the WebClient codecs.
 */
final class BoundedResponseInterceptor implements ClientHttpRequestInterceptor {

    /** The longest body that is read: the default in-memory limit of the WebClient codecs. */
    static final int MAX_BODY = 256 * 1024;

    @Override
    public ClientHttpResponse intercept(HttpRequest request, byte[] body, ClientHttpRequestExecution execution)
            throws IOException {
        return new Bounded(execution.execute(request, body));
    }

    private static final class Bounded implements ClientHttpResponse {

        private final ClientHttpResponse response;

        private Bounded(ClientHttpResponse response) {
            this.response = response;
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
        public InputStream getBody() throws IOException {
            return new BoundedInputStream(response.getBody());
        }

        @Override
        public void close() {
            response.close();
        }
    }

    private static final class BoundedInputStream extends FilterInputStream {

        private long count;

        private BoundedInputStream(InputStream in) {
            super(in);
        }

        @Override
        public int read() throws IOException {
            int b = in.read();
            if (b >= 0) {
                counted(1);
            }
            return b;
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            int n = in.read(b, off, len);
            if (n > 0) {
                counted(n);
            }
            return n;
        }

        @Override
        public long skip(long n) throws IOException {
            long skipped = in.skip(n);
            if (skipped > 0) {
                counted(skipped);
            }
            return skipped;
        }

        private void counted(long n) throws IOException {
            count += n;
            if (count > MAX_BODY) {
                throw new IOException("The response body is longer than " + MAX_BODY + " bytes");
            }
        }
    }
}
