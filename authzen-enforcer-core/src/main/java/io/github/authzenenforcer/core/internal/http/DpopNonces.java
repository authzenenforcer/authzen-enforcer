package io.github.authzenenforcer.core.internal.http;

import java.net.URI;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.locks.ReentrantLock;
import java.util.regex.Pattern;

/**
 * The DPoP nonces the PDP supplied, one per origin (RFC 9449 section 9).
 *
 * <p>A client talks to a handful of origins at most: the PDP and the hosts its metadata names. The
 * store still keeps at most {@link #MAX_ORIGINS}, so that metadata naming many hosts cannot grow
 * it; beyond that, the origin used least recently loses its nonce, and its next request asks for it
 * again.
 *
 * <p>Instances are thread-safe. The lock guards only the map; no I/O runs under it.
 */
final class DpopNonces {

    /** Longest nonce kept; RFC 9449 sets no limit, but every proof carries it. */
    private static final int MAX_NONCE_LENGTH = 1024;

    static final int MAX_ORIGINS = 32;

    // RFC 9449 section 8.1: nonce = 1*NQCHAR
    private static final Pattern NONCE = Pattern.compile("[\\x21\\x23-\\x5B\\x5D-\\x7E]{1," + MAX_NONCE_LENGTH + "}");

    private final ReentrantLock lock = new ReentrantLock();
    // In access order, so that the eldest entry is the origin used least recently
    private final Map<String, String> nonces = new LinkedHashMap<>(16, 0.75f, true) {
        private static final long serialVersionUID = 1L;

        @Override
        protected boolean removeEldestEntry(Map.Entry<String, String> eldest) {
            return size() > MAX_ORIGINS;
        }
    };

    /**
     * Returns the nonce for the origin of an endpoint.
     *
     * @param endpoint the endpoint
     * @return the nonce, if the PDP supplied one
     */
    Optional<String> get(URI endpoint) {
        String origin = origin(endpoint);
        lock.lock();
        try {
            return Optional.ofNullable(nonces.get(origin));
        } finally {
            lock.unlock();
        }
    }

    /**
     * Keeps a nonce for the origin of an endpoint.
     *
     * @param endpoint the endpoint
     * @param nonce    a valid nonce, see {@link #valid(String)}
     */
    void put(URI endpoint, String nonce) {
        String origin = origin(endpoint);
        lock.lock();
        try {
            nonces.put(origin, nonce);
        } finally {
            lock.unlock();
        }
    }

    /**
     * Returns a header value if it is a nonce this client keeps: RFC 9449 syntax and at most
     * {@link #MAX_NONCE_LENGTH} characters.
     *
     * @param value the {@code DPoP-Nonce} header value
     * @return the nonce, or empty if it is missing or invalid
     */
    static Optional<String> valid(String value) {
        return value != null && NONCE.matcher(value).matches() ? Optional.of(value) : Optional.empty();
    }

    // RFC 6454 origin: scheme, host and port, with the default port made explicit
    private static String origin(URI endpoint) {
        String scheme = endpoint.getScheme().toLowerCase(Locale.ROOT);
        int port = endpoint.getPort();
        if (port == -1) {
            port = "https".equals(scheme) ? 443 : 80;
        }
        return scheme + "://" + endpoint.getHost().toLowerCase(Locale.ROOT) + ":" + port;
    }
}
