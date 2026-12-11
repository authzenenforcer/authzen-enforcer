package io.github.authzenenforcer.core.internal.client;

import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeFormatterBuilder;
import java.time.format.DateTimeParseException;
import java.time.temporal.ChronoField;
import java.util.Locale;
import java.util.Optional;

/**
 * Reads HTTP dates in the three forms RFC 9110 section 5.6.7 requires recipients to accept:
 * IMF-fixdate, rfc850 and asctime. Any other date is invalid.
 *
 * <p>The dates come from the PDP, so parsing never throws.
 */
final class HttpDates {

    private static final DateTimeFormatter IMF_FIXDATE =
            DateTimeFormatter.ofPattern("EEE, dd MMM yyyy HH:mm:ss 'GMT'", Locale.US);
    private static final DateTimeFormatter ASCTIME =
            DateTimeFormatter.ofPattern("EEE MMM ppd HH:mm:ss yyyy", Locale.US);

    private HttpDates() {
    }

    /**
     * Parses an HTTP date.
     *
     * @param value the header value
     * @param now   the current time, which places the two-digit year of an rfc850 date
     * @return the instant, or empty if the value is none of the three forms
     */
    static Optional<Instant> parse(String value, Instant now) {
        String text = value.trim();
        try {
            return Optional.of(ZonedDateTime.parse(text, IMF_FIXDATE.withZone(ZoneOffset.UTC)).toInstant());
        } catch (DateTimeParseException e) {
            // Try the obsolete forms
        }
        try {
            return Optional.of(LocalDateTime.parse(text, ASCTIME).toInstant(ZoneOffset.UTC));
        } catch (DateTimeParseException e) {
            // Try rfc850
        }
        return rfc850(text, now);
    }

    // A two-digit year more than 50 years ahead is the most recent past year with those digits
    private static Optional<Instant> rfc850(String text, Instant now) {
        int nowYear = now.atZone(ZoneOffset.UTC).getYear();
        for (int century : new int[] {nowYear / 100 * 100, nowYear / 100 * 100 - 100}) {
            try {
                LocalDateTime parsed = LocalDateTime.parse(text, new DateTimeFormatterBuilder()
                        .appendPattern("EEEE, dd-MMM-")
                        .appendValueReduced(ChronoField.YEAR, 2, 2, century)
                        .appendPattern(" HH:mm:ss 'GMT'")
                        .toFormatter(Locale.US));
                if (parsed.getYear() <= nowYear + 50) {
                    return Optional.of(parsed.toInstant(ZoneOffset.UTC));
                }
            } catch (DateTimeParseException e) {
                // Not this century; the weekday may only match the previous one
            }
        }
        return Optional.empty();
    }
}
