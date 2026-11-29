package io.github.authzenenforcer.core.internal.http;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class ChallengesTest {

    @Test
    void parsesParametersOfSeveralChallenges() {
        List<Challenges.Challenge> challenges = Challenges.parse(
                "Bearer realm=\"pdp\", error=invalid_token, DPoP algs=\"ES256 PS256\", error=\"use_dpop_nonce\"");

        assertEquals(2, challenges.size());
        assertEquals("Bearer", challenges.get(0).scheme());
        assertEquals(Map.of("realm", "pdp", "error", "invalid_token"), challenges.get(0).parameters());
        assertEquals("DPoP", challenges.get(1).scheme());
        assertEquals(Map.of("algs", "ES256 PS256", "error", "use_dpop_nonce"), challenges.get(1).parameters());
    }

    @Test
    void parsesToken68AndBareSchemes() {
        List<Challenges.Challenge> challenges = Challenges.parse("Negotiate YIIB==, Basic, DPoP error=\"use_dpop_nonce\"");

        assertEquals(List.of("Negotiate", "Basic", "DPoP"), challenges.stream().map(Challenges.Challenge::scheme).toList());
        assertEquals(Map.of(), challenges.get(0).parameters());
        assertEquals("use_dpop_nonce", challenges.get(2).parameters().get("error"));
    }

    @Test
    void unescapesQuotedPairsAndLowerCasesNames() {
        Challenges.Challenge challenge = Challenges.parse("DPoP ERROR = \"use_\\dpop_nonce\" , x=\"a\\\"b\"").get(0);

        assertEquals("use_dpop_nonce", challenge.parameters().get("error"));
        assertEquals("a\"b", challenge.parameters().get("x"));
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "DPoP error=\"use_dpop_nonce\"",
            "dpop error=use_dpop_nonce",
            "Bearer realm=\"x\", DPoP error=\"use_dpop_nonce\"",
            "DPoP algs=\"ES256\", error=\"use_dpop_nonce\", error_description=\"a, b\""})
    void findsTheNonceError(String value) {
        assertTrue(Challenges.hasError(List.of(value), "DPoP", "use_dpop_nonce"));
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "Bearer error=\"use_dpop_nonce\"",
            "DPoP error=\"invalid_token\"",
            "DPoP error_description=\"error=use_dpop_nonce\"",
            "DPoP realm=\"error=\\\"use_dpop_nonce\\\"\"",
            "DPoP error=\"USE_DPOP_NONCE\"",
            "DPoP error=\"use_dpop_nonce",
            "DPoP x=\"\u0001\", error=\"use_dpop_nonce\"",
            ""})
    void findsNoNonceErrorWhereThereIsNone(String value) {
        assertFalse(Challenges.hasError(List.of(value), "DPoP", "use_dpop_nonce"));
    }

    @Test
    void keepsTheFirstValueOfARepeatedParameter() {
        assertFalse(Challenges.hasError(List.of("DPoP error=\"invalid_token\", error=\"use_dpop_nonce\""),
                "DPoP", "use_dpop_nonce"));
    }

    @Test
    void looksAtEveryHeaderValue() {
        assertTrue(Challenges.hasError(List.of("Bearer realm=\"x\"", "DPoP error=\"use_dpop_nonce\""),
                "DPoP", "use_dpop_nonce"));
    }

    @Test
    void ignoresOverlongValues() {
        String value = "DPoP error=\"use_dpop_nonce\", x=\"" + "a".repeat(9000) + "\"";

        assertEquals(List.of(), Challenges.parse(value));
    }
}
