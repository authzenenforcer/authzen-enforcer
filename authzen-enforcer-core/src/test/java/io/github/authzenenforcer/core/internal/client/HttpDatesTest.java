package io.github.authzenenforcer.core.internal.client;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.time.Instant;
import java.util.Optional;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class HttpDatesTest {

    private static final Instant NOW = Instant.parse("2026-11-02T12:00:00Z");

    @Test
    void readsTheThreeHttpDateForms() {
        assertEquals(Optional.of(Instant.parse("2026-11-02T12:10:00Z")),
                HttpDates.parse("Mon, 02 Nov 2026 12:10:00 GMT", NOW));
        assertEquals(Optional.of(Instant.parse("2026-11-02T12:10:00Z")),
                HttpDates.parse("Monday, 02-Nov-26 12:10:00 GMT", NOW));
        assertEquals(Optional.of(Instant.parse("1999-11-02T12:10:00Z")),
                HttpDates.parse("Tuesday, 02-Nov-99 12:10:00 GMT", NOW), "more than 50 years ahead means the past");
        assertEquals(Optional.of(Instant.parse("2026-11-02T08:49:37Z")),
                HttpDates.parse("Mon Nov  2 08:49:37 2026", NOW));
    }

    @ParameterizedTest
    @ValueSource(strings = {"Mon, 02 Nov 2026 12:10:00 +0000", "02 Nov 2026 12:10:00 GMT", "Tue, 02 Nov 2026 12:10:00 GMT",
            "Mon, 2 Nov 2026 12:10 GMT", "yesterday", ""})
    void rejectsOtherDateForms(String value) {
        assertEquals(Optional.empty(), HttpDates.parse(value, NOW));
    }
}
