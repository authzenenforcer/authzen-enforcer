package io.github.authzenenforcer.core.internal.http;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class UserAgentTest {

    @Test
    void carriesTheVersionOfCoreFromTheBuild() {
        String version = System.getProperty("authzen-enforcer.version");
        assertNotNull(version, "the build passes the project version to the tests");

        assertEquals("authzen-enforcer/" + version, UserAgent.value());
    }

    @Test
    void carriesTheVersionFromTheResource() {
        assertEquals("authzen-enforcer/1.2.3-SNAPSHOT", UserAgent.from(() -> resource("version=1.2.3-SNAPSHOT\n")));
    }

    @Test
    void carriesNoVersionWithoutTheResource() {
        assertEquals("authzen-enforcer", UserAgent.from(() -> null));
    }

    @Test
    void carriesNoVersionWhenTheResourceCannotBeRead() {
        InputStream failing = new InputStream() {
            @Override
            public int read() throws IOException {
                throw new IOException("unreadable");
            }
        };

        assertEquals("authzen-enforcer", UserAgent.from(() -> failing));
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "",                              // no version key
            "version=",                      // empty
            "version=${project.version}",    // not filtered
            "version=1.0 beta",              // space
            "version=1.0\\r\\nX-Injected: 1", // line break, as Properties unescapes it
            "version=\\u00e71.0",            // not ASCII
            "version=\\uZZZZ",               // malformed escape: Properties.load throws
    })
    void carriesNoVersionForAnImplausibleValue(String content) {
        assertEquals("authzen-enforcer", UserAgent.from(() -> resource(content)));
    }

    @Test
    void carriesNoVersionForAnOverlongValue() {
        assertEquals("authzen-enforcer", UserAgent.from(() -> resource("version=1" + "0".repeat(64))));
    }

    private static InputStream resource(String content) {
        return new ByteArrayInputStream(content.getBytes(StandardCharsets.ISO_8859_1));
    }
}
