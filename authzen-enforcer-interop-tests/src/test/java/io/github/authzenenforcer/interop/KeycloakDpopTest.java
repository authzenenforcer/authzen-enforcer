package io.github.authzenenforcer.interop;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.authzenenforcer.core.PdpAuthenticationException;
import io.github.authzenenforcer.core.auth.AccessCredential;
import io.github.authzenenforcer.core.auth.CredentialProvider;
import io.github.authzenenforcer.core.auth.DpopSigner;
import io.github.authzenenforcer.core.client.AuthZenClient;
import io.github.authzenenforcer.core.model.Action;
import io.github.authzenenforcer.core.model.EvaluationItem;
import io.github.authzenenforcer.core.model.EvaluationRequest;
import io.github.authzenenforcer.core.model.EvaluationsRequest;
import io.github.authzenenforcer.core.model.Resource;
import io.github.authzenenforcer.core.model.Subject;
import io.github.authzenenforcer.core.spi.JsonCodec;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.interfaces.ECPublicKey;
import java.util.Base64;
import java.util.Map;
import java.util.TreeMap;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/**
 * Keycloak as the PDP with a DPoP-bound PEP token (RFC 9449): the token request carries a proof of
 * the PEP's key, and every request to the AuthZEN API a new proof of the same key.
 */
class KeycloakDpopTest {

    private static KeycloakPdp pdp;
    private static DpopClientCredentialsProvider credentials;
    private static AuthZenClient client;

    @BeforeAll
    static void connect() {
        pdp = KeycloakPdp.get();
        credentials = DpopClientCredentialsProvider.forPep(pdp);
        client = clientWith(credentials);
    }

    private static AuthZenClient clientWith(CredentialProvider provider) {
        return AuthZenClient.builder()
                .pdpUrl(pdp.realmUrl())
                .credentials(provider)
                .build();
    }

    private static EvaluationRequest request(String subject, String action) {
        return EvaluationRequest.of(Subject.of("user", subject), Action.of(action), Resource.of("document", "doc-1"));
    }

    @Test
    void keycloakBindsTheTokenToTheKey() throws Exception {
        assertEquals("DPoP", credentials.tokenType());
        String[] parts = credentials.token().split("\\.");
        Map<?, ?> claims = (Map<?, ?>) JsonCodec.defaultCodec()
                .read(new String(Base64.getUrlDecoder().decode(parts[1]), StandardCharsets.UTF_8));
        Map<?, ?> confirmation = (Map<?, ?>) claims.get("cnf");
        assertEquals(thumbprint((ECPublicKey) credentials.publicKey()), confirmation.get("jkt"));
    }

    // RFC 7638 from the key itself, not from the SDK's JWK: SHA-256 of the required members in
    // lexicographic order, without whitespace, with P-256 coordinates of 32 bytes
    private static String thumbprint(ECPublicKey key) throws Exception {
        Base64.Encoder base64url = Base64.getUrlEncoder().withoutPadding();
        Map<String, String> required = new TreeMap<>();
        required.put("crv", "P-256");
        required.put("kty", "EC");
        required.put("x", base64url.encodeToString(coordinate(key.getW().getAffineX())));
        required.put("y", base64url.encodeToString(coordinate(key.getW().getAffineY())));
        String json = JsonCodec.defaultCodec().write(required);
        return base64url.encodeToString(MessageDigest.getInstance("SHA-256").digest(json.getBytes(StandardCharsets.UTF_8)));
    }

    private static byte[] coordinate(BigInteger value) {
        byte[] bytes = value.toByteArray();
        byte[] padded = new byte[32];
        int length = Math.min(bytes.length, 32);
        System.arraycopy(bytes, bytes.length - length, padded, 32 - length, length);
        return padded;
    }

    @ParameterizedTest(name = "{0} {1} -> {2}")
    @CsvSource({
            "alice, delete, true",
            "bob,   update, true",
            "bob,   delete, false",
            "carol, read,   true",
            "dave,  read,   false"
    })
    void decidesWithADpopBoundToken(String subject, String action, boolean expected) {
        assertEquals(expected, client.evaluate(request(subject, action)).getDecision());
    }

    @Test
    void evaluatesBatchesWithADpopBoundToken() {
        EvaluationsRequest batch = EvaluationsRequest.builder()
                .subject(Subject.of("user", "bob"))
                .resource(Resource.of("document", "doc-1"))
                .evaluation(EvaluationItem.builder().action(Action.of("read")).build())
                .evaluation(EvaluationItem.builder().action(Action.of("delete")).build())
                .build();

        var decisions = client.evaluations(batch);

        assertTrue(decisions.isPermitted(0));
        assertEquals(false, decisions.isPermitted(1));
    }

    // Keycloak sends no WWW-Authenticate challenge on the AuthZEN API yet, so the refusal tests first
    // show that the same token string is accepted with its own proof, whatever the test order
    private static String acceptedToken() {
        String token = credentials.token();
        AccessCredential bound = AccessCredential.dpop(token, credentials.signer());
        assertTrue(clientWith(() -> bound).evaluate(request("alice", "read")).getDecision());
        return token;
    }

    @Test
    void rejectsTheBoundTokenPresentedAsABearerToken() {
        AccessCredential bearer = AccessCredential.bearer(acceptedToken());
        AuthZenClient withoutProof = clientWith(() -> bearer);

        PdpAuthenticationException e = assertThrows(PdpAuthenticationException.class,
                () -> withoutProof.evaluate(request("alice", "read")));
        assertEquals(401, e.getStatusCode());
    }

    @Test
    void rejectsProofsOfAnotherKey() {
        AccessCredential stolen = AccessCredential.dpop(acceptedToken(),
                DpopSigner.of(DpopClientCredentialsProvider.newKeyPair()));
        AuthZenClient thief = clientWith(() -> stolen);

        PdpAuthenticationException e = assertThrows(PdpAuthenticationException.class,
                () -> thief.evaluate(request("alice", "read")));
        assertEquals(401, e.getStatusCode());
    }
}
