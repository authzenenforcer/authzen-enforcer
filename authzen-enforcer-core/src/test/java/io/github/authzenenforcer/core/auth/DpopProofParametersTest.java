package io.github.authzenenforcer.core.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.net.URI;
import java.util.Optional;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class DpopProofParametersTest {

    @Test
    void holdsTheValues() {
        DpopProofParameters parameters = DpopProofParameters.builder()
                .htm("POST")
                .htu(URI.create("https://pdp.example.com/access/v1/evaluation"))
                .ath("fUHyO2r2Z3DZ53EsNrWBb0xWXoaNy59IiKCAqksmQEo")
                .nonce("eyJ7S_zG.eyJH0-Z.HX4w-7v")
                .build();

        assertEquals("POST", parameters.getHtm());
        assertEquals(URI.create("https://pdp.example.com/access/v1/evaluation"), parameters.getHtu());
        assertEquals(Optional.of("fUHyO2r2Z3DZ53EsNrWBb0xWXoaNy59IiKCAqksmQEo"), parameters.getAth());
        assertEquals(Optional.of("eyJ7S_zG.eyJH0-Z.HX4w-7v"), parameters.getNonce());
    }

    @Test
    void athAndNonceAreOptional() {
        DpopProofParameters parameters = DpopProofParameters.builder()
                .htm("POST")
                .htu(URI.create("https://as.example.com/token"))
                .build();

        assertEquals(Optional.empty(), parameters.getAth());
        assertEquals(Optional.empty(), parameters.getNonce());
    }

    @ParameterizedTest
    @CsvSource({
            "https://pdp.example.com/a?b=c, https://pdp.example.com/a",
            "https://pdp.example.com/a#f, https://pdp.example.com/a",
            "https://pdp.example.com/a?b=c#f, https://pdp.example.com/a",
            "https://pdp.example.com/a#f?b, https://pdp.example.com/a",
            "http://localhost:8080/a%20b, http://localhost:8080/a%20b",
            "https://pdp.example.com, https://pdp.example.com"
    })
    void removesQueryAndFragment(String given, String expected) {
        DpopProofParameters parameters = DpopProofParameters.builder().htm("GET").htu(URI.create(given)).build();

        assertEquals(URI.create(expected), parameters.getHtu());
    }

    @ParameterizedTest
    @ValueSource(strings = {"/relative", "ftp://pdp.example.com/a", "mailto:pdp@example.com",
            "https://user:secret@pdp.example.com/a"})
    void rejectsUnsuitableUris(String uri) {
        DpopProofParameters.Builder builder = DpopProofParameters.builder();
        URI value = URI.create(uri);

        assertThrows(IllegalArgumentException.class, () -> builder.htu(value));
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "PO ST", "POST\r\n", "PÖST"})
    void rejectsInvalidMethods(String method) {
        DpopProofParameters.Builder builder = DpopProofParameters.builder();

        assertThrows(IllegalArgumentException.class, () -> builder.htm(method));
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "a b", "a\"b", "a\\b", "ä"})
    void rejectsInvalidNonces(String nonce) {
        DpopProofParameters.Builder builder = DpopProofParameters.builder();

        assertThrows(IllegalArgumentException.class, () -> builder.nonce(nonce));
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "abc=", "a+b", "a/b"})
    void rejectsInvalidAth(String ath) {
        DpopProofParameters.Builder builder = DpopProofParameters.builder();

        assertThrows(IllegalArgumentException.class, () -> builder.ath(ath));
    }

    @Test
    void requiresMethodAndUri() {
        DpopProofParameters.Builder noMethod = DpopProofParameters.builder().htu(URI.create("https://a.example"));
        DpopProofParameters.Builder noUri = DpopProofParameters.builder().htm("GET");

        assertEquals("htm must not be null", assertThrows(NullPointerException.class, noMethod::build).getMessage());
        assertEquals("htu must not be null", assertThrows(NullPointerException.class, noUri::build).getMessage());
        assertThrows(NullPointerException.class, () -> DpopProofParameters.builder().htm(null));
        assertThrows(NullPointerException.class, () -> DpopProofParameters.builder().htu(null));
    }

    @Test
    void comparesByValue() {
        DpopProofParameters a = DpopProofParameters.builder().htm("POST").htu(URI.create("https://a.example/x"))
                .nonce("n").build();
        DpopProofParameters b = DpopProofParameters.builder().htm("POST").htu(URI.create("https://a.example/x?q"))
                .nonce("n").build();
        DpopProofParameters c = DpopProofParameters.builder().htm("POST").htu(URI.create("https://a.example/x"))
                .build();

        assertEquals(a, b);
        assertEquals(a.hashCode(), b.hashCode());
        assertNotEquals(a, c);
    }

    @Test
    void toStringHidesHashAndNonce() {
        DpopProofParameters parameters = DpopProofParameters.builder()
                .htm("POST")
                .htu(URI.create("https://pdp.example.com/e"))
                .ath("abc")
                .nonce("secret-nonce")
                .build();

        assertEquals("DpopProofParameters{htm=POST, htu=https://pdp.example.com/e, ath=***, nonce=***}",
                parameters.toString());
    }
}
