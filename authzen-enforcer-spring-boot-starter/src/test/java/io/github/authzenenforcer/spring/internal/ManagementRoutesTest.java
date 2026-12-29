package io.github.authzenenforcer.spring.internal;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.mock.env.MockEnvironment;

import static org.junit.jupiter.api.Assertions.assertEquals;

class ManagementRoutesTest {

    @ParameterizedTest
    @CsvSource({
            ",, , /actuator/info, false",
            "8080, , , /actuator/info, false",
            "9000, 9000, , /actuator/info, false",
            "-1, , , /actuator/info, false",
            "9000, , , /actuator/info, true",
            "9000, 8443, , /actuator, true",
            "0, 0, , /actuator/info, true",
            "9000, , , /actuators/info, false",
            "9000, , , /documents, false",
            "9000, , /manage, /manage/info, true",
            "9000, , /manage, /actuator/info, false",
            "9000, , /, /info, true"})
    void tellsEndpointsOnAManagementPortOfTheirOwn(String managementPort, String serverPort, String basePath,
            String pattern, boolean unchecked) {
        MockEnvironment environment = new MockEnvironment();
        set(environment, "management.server.port", managementPort);
        set(environment, "server.port", serverPort);
        set(environment, "management.endpoints.web.base-path", basePath);

        assertEquals(unchecked, ManagementRoutes.unchecked(environment).test(pattern));
    }

    private static void set(MockEnvironment environment, String name, String value) {
        if (value != null) {
            environment.setProperty(name, value);
        }
    }
}
