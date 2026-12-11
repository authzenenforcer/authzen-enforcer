package io.github.authzenenforcer.core.internal.http;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.net.URI;
import java.util.Optional;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class DpopNoncesTest {

    @ParameterizedTest
    @CsvSource({
            "https://PDP.example.com/a, https://pdp.example.com:443",
            "HTTPS://pdp.example.com:443/b, https://pdp.example.com:443",
            "http://pdp.example.com/a, http://pdp.example.com:80",
            "http://127.0.0.1:8080/a, http://127.0.0.1:8080",
            "https://[::1]:8443/a, https://[::1]:8443"})
    void keysByOrigin(String endpoint, String origin) {
        DpopNonces nonces = new DpopNonces();

        nonces.put(URI.create(endpoint), "n1");

        assertEquals(Optional.of("n1"), nonces.get(URI.create(origin + "/other")));
    }

    @Test
    void sharesANonceWithinAnOriginOnly() {
        DpopNonces nonces = new DpopNonces();

        nonces.put(URI.create("https://pdp.example.com/access/v1/evaluation"), "n1");

        assertEquals(Optional.of("n1"), nonces.get(URI.create("https://pdp.example.com:443/access/v1/evaluations")));
        assertEquals(Optional.empty(), nonces.get(URI.create("https://other.example.com/access/v1/evaluation")));
        assertEquals(Optional.empty(), nonces.get(URI.create("http://pdp.example.com/access/v1/evaluation")));
        assertEquals(Optional.empty(), nonces.get(URI.create("https://pdp.example.com:8443/access/v1/evaluation")));
    }

    @Test
    void forgetsTheOriginUsedLeastRecently() {
        DpopNonces nonces = new DpopNonces();
        for (int i = 0; i < DpopNonces.MAX_ORIGINS; i++) {
            nonces.put(URI.create("https://pdp" + i + ".example.com/e"), "n" + i);
        }
        // Using pdp0 makes pdp1 the least recently used origin
        assertEquals(Optional.of("n0"), nonces.get(URI.create("https://pdp0.example.com/e")));

        nonces.put(URI.create("https://new.example.com/e"), "new");

        assertEquals(Optional.of("new"), nonces.get(URI.create("https://new.example.com/e")));
        assertEquals(Optional.of("n0"), nonces.get(URI.create("https://pdp0.example.com/e")));
        assertEquals(Optional.empty(), nonces.get(URI.create("https://pdp1.example.com/e")));
        assertEquals(Optional.of("n2"), nonces.get(URI.create("https://pdp2.example.com/e")));
    }

    @Test
    void neverKeepsMoreThanTheLimit() {
        DpopNonces nonces = new DpopNonces();
        for (int i = 0; i < 3 * DpopNonces.MAX_ORIGINS; i++) {
            nonces.put(URI.create("https://pdp" + i + ".example.com/e"), "n" + i);
        }
        int kept = 0;
        for (int i = 0; i < 3 * DpopNonces.MAX_ORIGINS; i++) {
            if (nonces.get(URI.create("https://pdp" + i + ".example.com/e")).isPresent()) {
                kept++;
            }
        }

        assertEquals(DpopNonces.MAX_ORIGINS, kept);
    }

    @Test
    void acceptsNoncesUpTo1024Characters() {
        assertEquals(Optional.of("a".repeat(1024)), DpopNonces.valid("a".repeat(1024)));
        assertEquals(Optional.empty(), DpopNonces.valid("a".repeat(1025)));
        assertEquals(Optional.of("eyJ7S_zG.eyJH0-Z.HX4w-7v"), DpopNonces.valid("eyJ7S_zG.eyJH0-Z.HX4w-7v"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"", " ", "a b", "a\"b", "a\\b", "ä", "a\tb"})
    void rejectsNoncesOutsideTheSyntax(String nonce) {
        assertEquals(Optional.empty(), DpopNonces.valid(nonce));
    }
}
