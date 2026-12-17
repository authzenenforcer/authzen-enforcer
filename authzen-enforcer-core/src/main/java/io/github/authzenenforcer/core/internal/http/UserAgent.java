package io.github.authzenenforcer.core.internal.http;

import java.io.IOException;
import java.io.InputStream;
import java.lang.System.Logger.Level;
import java.util.Properties;
import java.util.function.Supplier;
import java.util.regex.Pattern;

/**
 * The {@code User-Agent} header value: {@code authzen-enforcer/<version>}, with the version of core.
 *
 * <p>The version comes from a resource in this package that the build fills in, not from the jar
 * manifest: when the classes are merged into one jar with the application (a shaded jar, an uber-jar),
 * the manifest is the application's, and its version would be sent as the SDK's. The resource moves
 * with the classes, also when they are relocated. If it cannot be read, or holds no plausible version,
 * the value carries no version, so the header is never wrong.
 */
final class UserAgent {

    /** The product token, sent alone when the version is unknown. */
    static final String PRODUCT = "authzen-enforcer";

    private static final String RESOURCE = "version.properties";

    // A Maven version; anything else (an unfiltered placeholder, a stray character) is not sent
    private static final Pattern VERSION = Pattern.compile("[0-9][0-9A-Za-z.+_-]{0,63}");

    private static final System.Logger LOGGER = System.getLogger(UserAgent.class.getName());

    private UserAgent() {
    }

    /**
     * Returns the header value for this copy of core.
     *
     * @return {@code authzen-enforcer/<version>}, or {@code authzen-enforcer} if the version is unknown
     */
    static String value() {
        return from(() -> UserAgent.class.getResourceAsStream(RESOURCE));
    }

    /**
     * Returns the header value for the version resource that {@code resource} opens.
     *
     * @param resource opens the resource; may return {@code null} if it does not exist
     * @return {@code authzen-enforcer/<version>}, or {@code authzen-enforcer} if the version is unknown
     */
    static String from(Supplier<InputStream> resource) {
        String version = read(resource);
        if (version == null || !VERSION.matcher(version).matches()) {
            LOGGER.log(Level.DEBUG, "Version of authzen-enforcer unknown; the User-Agent header carries none");
            return PRODUCT;
        }
        return PRODUCT + "/" + version;
    }

    private static String read(Supplier<InputStream> resource) {
        try (InputStream in = resource.get()) {
            if (in == null) {
                return null;
            }
            Properties properties = new Properties();
            properties.load(in);
            return properties.getProperty("version");
        } catch (IOException | IllegalArgumentException e) {
            return null;
        }
    }
}
