package io.github.authzenenforcer.core.client;

import static io.github.authzenenforcer.core.client.FakePdp.json;
import static io.github.authzenenforcer.core.client.FakePdp.sequence;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.authzenenforcer.core.AuthZenException;
import io.github.authzenenforcer.core.DpopException;
import io.github.authzenenforcer.core.PdpAuthenticationException;
import io.github.authzenenforcer.core.auth.AccessCredential;
import io.github.authzenenforcer.core.auth.CredentialProvider;
import io.github.authzenenforcer.core.auth.DpopProofProvider;
import io.github.authzenenforcer.core.auth.DpopSigner;
import io.github.authzenenforcer.core.client.FakePdp.RecordedRequest;
import io.github.authzenenforcer.core.client.FakePdp.Responder;
import io.github.authzenenforcer.core.event.AttemptCompleted;
import io.github.authzenenforcer.core.internal.json.JsonParser;
import io.github.authzenenforcer.core.model.Action;
import io.github.authzenenforcer.core.model.EvaluationRequest;
import io.github.authzenenforcer.core.model.Resource;
import io.github.authzenenforcer.core.model.Subject;
import io.github.authzenenforcer.core.spi.PepListener;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class AuthZenClientDpopTest {

    private static final EvaluationRequest REQUEST = EvaluationRequest.of(
            Subject.of("user", "alice"), Action.of("can_read"), Resource.of("account", "123"));
    private static final String USE_NONCE = "DPoP error=\"use_dpop_nonce\", error_description=\"Nonce required\"";
    private static final String INVALID_TOKEN = "DPoP error=\"invalid_token\", algs=\"ES256\"";

    private FakePdp pdp;
    private KeyPair keyPair;
    private DpopSigner signer;

    @BeforeEach
    void start() throws Exception {
        pdp = FakePdp.start();
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        keyPair = generator.generateKeyPair();
        signer = DpopSigner.of(keyPair);
    }

    @AfterEach
    void stop() {
        pdp.close();
    }

    private AuthZenClient client(CredentialProvider credentials) {
        return AuthZenClient.builder()
                .pdpUrl(pdp.url())
                .credentials(credentials)
                .requestTimeout(Duration.ofSeconds(2))
                .build();
    }

    private AuthZenClient client(String token) {
        AccessCredential credential = AccessCredential.dpop(token, signer);
        return client(() -> credential);
    }

    /** Answers with extra response headers. */
    private static Responder with(Responder responder, String... headers) {
        return (request, exchange) -> {
            for (int i = 0; i < headers.length; i += 2) {
                exchange.getResponseHeaders().add(headers[i], headers[i + 1]);
            }
            responder.respond(request, exchange);
        };
    }

    private static Responder nonceRequired(String nonce) {
        return with(json(401, ""), "WWW-Authenticate", USE_NONCE, "DPoP-Nonce", nonce);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> part(String proof, int index) {
        String json = new String(Base64.getUrlDecoder().decode(proof.split("\\.")[index]), StandardCharsets.UTF_8);
        return (Map<String, Object>) new JsonParser().parse(json);
    }

    private static Map<String, Object> claims(RecordedRequest request) {
        return part(request.header("DPoP"), 1);
    }

    private static String hash(String token) throws Exception {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(
                MessageDigest.getInstance("SHA-256").digest(token.getBytes(StandardCharsets.US_ASCII)));
    }

    @Test
    void presentsTheTokenWithAVerifiableProof() throws Exception {
        assertTrue(client("dpop-token-1").evaluate(REQUEST).getDecision());

        RecordedRequest request = pdp.requests().get(0);
        assertEquals("DPoP dpop-token-1", request.header("Authorization"));
        String proof = request.header("DPoP");
        Map<String, Object> header = part(proof, 0);
        assertEquals("dpop+jwt", header.get("typ"));
        assertEquals("ES256", header.get("alg"));
        assertEquals(signer.publicJwk(), header.get("jwk"));
        Map<String, Object> claims = claims(request);
        assertEquals("POST", claims.get("htm"));
        assertEquals(pdp.url() + "/access/v1/evaluation", claims.get("htu"));
        assertEquals(hash("dpop-token-1"), claims.get("ath"));
        assertFalse(claims.containsKey("nonce"));
        String[] parts = proof.split("\\.");
        Signature verifier = Signature.getInstance("SHA256withECDSAinP1363Format");
        verifier.initVerify(keyPair.getPublic());
        verifier.update((parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII));
        assertTrue(verifier.verify(Base64.getUrlDecoder().decode(parts[2])));
    }

    @Test
    void createsANewProofForEveryExchange() {
        pdp.respond(sequence(json(503, ""), json(200, "{\"decision\": true}")));

        assertTrue(client("token").evaluate(REQUEST).getDecision());

        List<RecordedRequest> requests = pdp.requests();
        assertEquals(2, requests.size());
        assertNotEquals(requests.get(0).header("DPoP"), requests.get(1).header("DPoP"));
        assertNotEquals(claims(requests.get(0)).get("jti"), claims(requests.get(1)).get("jti"));
    }

    @Test
    void repeatsWithTheNonceThePdpAsksFor() throws InterruptedException {
        List<AccessCredential> invalidated = new CopyOnWriteArrayList<>();
        AccessCredential credential = AccessCredential.dpop("token", signer);
        List<AttemptCompleted> attempts = new CopyOnWriteArrayList<>();
        AuthZenClient client = AuthZenClient.builder()
                .pdpUrl(pdp.url())
                .credentials(new CredentialProvider() {
                    @Override
                    public AccessCredential getCredential() {
                        return credential;
                    }

                    @Override
                    public void invalidate(AccessCredential rejected) {
                        invalidated.add(rejected);
                    }
                })
                .listener(new PepListener() {
                    @Override
                    public void onAttemptCompleted(AttemptCompleted event) {
                        // Without the metadata request
                        if (event.getMethod().equals("POST")) {
                            attempts.add(event);
                        }
                    }
                })
                .listenerExecutor(Runnable::run)
                .build();
        pdp.respond(sequence(nonceRequired("nonce-1"), json(200, "{\"decision\": true}")));

        assertTrue(client.evaluate(REQUEST).getDecision());

        List<RecordedRequest> requests = pdp.requests();
        assertEquals(2, requests.size());
        assertFalse(claims(requests.get(0)).containsKey("nonce"));
        assertEquals("nonce-1", claims(requests.get(1)).get("nonce"));
        assertEquals(List.of(), invalidated, "a nonce request is not a rejected token");
        // Listeners get the events from a hand-off thread, after the call completed
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (attempts.size() < 2 && System.nanoTime() - deadline < 0) {
            Thread.sleep(10);
        }
        assertEquals(2, attempts.size());
        assertEquals(AttemptCompleted.Next.USE_DPOP_NONCE, attempts.get(0).getNext());
        assertEquals(AttemptCompleted.Next.NONE, attempts.get(1).getNext());
    }

    @Test
    void keepsTheNonceOfEveryResponseForTheNextRequest() {
        AuthZenClient client = client("token");
        pdp.respond(sequence(with(json(200, "{\"decision\": true}"), "DPoP-Nonce", "nonce-2"),
                json(200, "{\"decision\": true}")));

        client.evaluate(REQUEST);
        client.evaluate(REQUEST);

        assertEquals("nonce-2", claims(pdp.requests().get(1)).get("nonce"));
    }

    @Test
    void failsWhenThePdpAsksAgainForTheSameNonce() {
        pdp.respond(nonceRequired("nonce-1"));

        PdpAuthenticationException e = assertThrows(PdpAuthenticationException.class,
                () -> client("token").evaluate(REQUEST));

        assertTrue(e.getMessage().startsWith("PDP rejected the DPoP nonce it supplied itself"), e.getMessage());
        assertEquals(401, e.getStatusCode());
        assertEquals(2, pdp.requests().size());
        assertEquals("nonce-1", claims(pdp.requests().get(1)).get("nonce"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "with space", "with\"quote", "back\\slash"})
    void failsWhenThePdpSuppliesNoValidNonce(String nonce) {
        pdp.respond(nonce.isEmpty()
                ? with(json(401, ""), "WWW-Authenticate", USE_NONCE)
                : nonceRequired(nonce));

        PdpAuthenticationException e = assertThrows(PdpAuthenticationException.class,
                () -> client("token").evaluate(REQUEST));

        assertTrue(e.getMessage().startsWith("PDP asked for a DPoP nonce without supplying a valid one"), e.getMessage());
        assertEquals(1, pdp.requests().size());
    }

    @Test
    void refusesNoncesLongerThan1024Characters() {
        pdp.respond(sequence(nonceRequired("n".repeat(1024)), nonceRequired("n".repeat(1025))));

        assertThrows(PdpAuthenticationException.class, () -> client("token").evaluate(REQUEST));

        assertEquals(2, pdp.requests().size());
        assertEquals("n".repeat(1024), claims(pdp.requests().get(1)).get("nonce"));
    }

    @Test
    void repeatsOnceMoreWhenTheNonceRotated() {
        pdp.respond(sequence(nonceRequired("nonce-1"), nonceRequired("nonce-2"), json(200, "{\"decision\": true}")));

        assertTrue(client("token").evaluate(REQUEST).getDecision());

        assertEquals(3, pdp.requests().size());
        assertEquals("nonce-2", claims(pdp.requests().get(2)).get("nonce"));
    }

    @Test
    void stopsAfterTwoNonceRepeats() {
        pdp.respond(sequence(nonceRequired("nonce-1"), nonceRequired("nonce-2"), nonceRequired("nonce-3")));

        PdpAuthenticationException e = assertThrows(PdpAuthenticationException.class,
                () -> client("token").evaluate(REQUEST));

        assertTrue(e.getMessage().startsWith("PDP kept asking for new DPoP nonces"), e.getMessage());
        assertEquals(3, pdp.requests().size());
    }

    /** Hands out dpop-token-1, dpop-token-2, ... and moves on when its current token is invalidated. */
    private final class RotatingDpopTokens implements CredentialProvider {

        private int generation = 1;
        private final List<AccessCredential> invalidated = new ArrayList<>();
        private volatile AccessCredential current = AccessCredential.dpop("dpop-token-1", signer);

        @Override
        public AccessCredential getCredential() {
            return current;
        }

        @Override
        public synchronized void invalidate(AccessCredential rejected) {
            invalidated.add(rejected);
            if (rejected == current) {
                current = AccessCredential.dpop("dpop-token-" + ++generation, signer);
            }
        }
    }

    @Test
    void refreshesARejectedTokenAndUsesTheRotatedNonce() {
        RotatingDpopTokens credentials = new RotatingDpopTokens();
        pdp.respond(sequence(
                nonceRequired("nonce-1"),
                with(json(401, ""), "WWW-Authenticate", INVALID_TOKEN),
                nonceRequired("nonce-2"),
                json(200, "{\"decision\": true}")));

        assertTrue(client(credentials).evaluate(REQUEST).getDecision());

        List<RecordedRequest> requests = pdp.requests();
        assertEquals(4, requests.size());
        assertEquals(List.of("DPoP dpop-token-1", "DPoP dpop-token-1", "DPoP dpop-token-2", "DPoP dpop-token-2"),
                requests.stream().map(r -> r.header("Authorization")).toList());
        assertNull(claims(requests.get(0)).get("nonce"));
        assertEquals("nonce-1", claims(requests.get(1)).get("nonce"));
        assertEquals("nonce-1", claims(requests.get(2)).get("nonce"));
        assertEquals("nonce-2", claims(requests.get(3)).get("nonce"));
        assertEquals(1, credentials.invalidated.size());
    }

    @Test
    void neverMakesMoreThanFourExchangesForAuthentication() {
        RotatingDpopTokens credentials = new RotatingDpopTokens();
        pdp.respond(sequence(
                nonceRequired("nonce-1"),
                with(json(401, ""), "WWW-Authenticate", INVALID_TOKEN),
                nonceRequired("nonce-2"),
                nonceRequired("nonce-3"),
                with(json(401, ""), "WWW-Authenticate", INVALID_TOKEN)));

        assertThrows(PdpAuthenticationException.class, () -> client(credentials).evaluate(REQUEST));

        assertEquals(4, pdp.requests().size());
        assertEquals(1, credentials.invalidated.size());
    }

    /** Answers after a delay. */
    private static Responder slow(Responder responder) {
        return (request, exchange) -> {
            try {
                Thread.sleep(300);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            responder.respond(request, exchange);
        };
    }

    @Test
    void doesNotRepeatForANonceAfterTheBudget() {
        pdp.respond(sequence(slow(nonceRequired("nonce-1")), slow(nonceRequired("nonce-2"))));
        AccessCredential credential = AccessCredential.dpop("token", signer);
        AuthZenClient client = AuthZenClient.builder()
                .pdpUrl(pdp.url())
                .credentials(() -> credential)
                .requestTimeout(Duration.ofMillis(500))
                .build();

        assertThrows(PdpAuthenticationException.class, () -> client.evaluate(REQUEST));

        // The first repeat starts within the budget of 500 ms, a second one would start after it
        assertEquals(2, pdp.requests().size());
    }

    @Test
    void doesNotRefreshABearerTokenAfterTheBudget() {
        AtomicInteger invalidations = new AtomicInteger();
        pdp.respond(sequence(slow(json(503, "")), slow(json(401, ""))));
        AuthZenClient client = AuthZenClient.builder()
                .pdpUrl(pdp.url())
                .credentials(new CredentialProvider() {
                    @Override
                    public AccessCredential getCredential() {
                        return AccessCredential.bearer("bearer");
                    }

                    @Override
                    public void invalidate(AccessCredential rejected) {
                        invalidations.incrementAndGet();
                    }
                })
                .requestTimeout(Duration.ofMillis(500))
                .build();

        assertThrows(PdpAuthenticationException.class, () -> client.evaluate(REQUEST));

        // The 401 arrives about 600 ms after the first attempt, beyond the budget of 500 ms
        assertEquals(2, pdp.requests().size());
        assertEquals(0, invalidations.get());
    }

    @Test
    void treatsANonceRequestToABearerTokenAsARejection() {
        AtomicInteger invalidations = new AtomicInteger();
        pdp.respond(sequence(nonceRequired("nonce-1"), json(200, "{\"decision\": true}")));
        AuthZenClient client = client(new CredentialProvider() {
            @Override
            public AccessCredential getCredential() {
                return AccessCredential.bearer("bearer");
            }

            @Override
            public void invalidate(AccessCredential rejected) {
                invalidations.incrementAndGet();
            }
        });

        assertTrue(client.evaluate(REQUEST).getDecision());

        assertEquals(1, invalidations.get());
        assertNull(pdp.requests().get(1).header("DPoP"));
    }

    @Test
    void sendsNothingWhenNoProofCanBeCreated() {
        DpopProofProvider failing = parameters -> {
            throw new IllegalStateException("HSM offline");
        };
        AccessCredential credential = AccessCredential.dpop("token", failing);

        DpopException e = assertThrows(DpopException.class, () -> client(() -> credential).evaluate(REQUEST));

        assertEquals("DPoP proof provider failed to create a proof", e.getMessage());
        assertInstanceOf(IllegalStateException.class, e.getCause());
        assertEquals(0, pdp.requests().size());
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "a.b", "a.b.c.d", "a.b.c\r\nX-Injected: 1", "a.b.c d"})
    void sendsNothingForSomethingOtherThanACompactJws(String proof) {
        AccessCredential credential = AccessCredential.dpop("token", parameters -> proof);

        DpopException e = assertThrows(DpopException.class, () -> client(() -> credential).evaluate(REQUEST));

        assertEquals("DPoP proof provider returned no compact JWS", e.getMessage());
        assertEquals(0, pdp.requests().size());
    }

    @Test
    void sendsNothingForAMissingProof() {
        AccessCredential nullProof = AccessCredential.dpop("token", parameters -> null);
        AccessCredential nullStage = AccessCredential.dpop("token", new DpopProofProvider() {
            @Override
            public String proof(io.github.authzenenforcer.core.auth.DpopProofParameters parameters) {
                return null;
            }

            @Override
            public java.util.concurrent.CompletionStage<String> proofAsync(
                    io.github.authzenenforcer.core.auth.DpopProofParameters parameters) {
                return null;
            }
        });

        assertThrows(DpopException.class, () -> client(() -> nullProof).evaluate(REQUEST));
        assertThrows(DpopException.class, () -> client(() -> nullStage).evaluate(REQUEST));
        assertEquals(0, pdp.requests().size());
    }

    @Test
    void failsWhenTheProofDoesNotArriveInTime() {
        AccessCredential credential = AccessCredential.dpop("token", new DpopProofProvider() {
            @Override
            public String proof(io.github.authzenenforcer.core.auth.DpopProofParameters parameters) {
                throw new AssertionError("not used");
            }

            @Override
            public java.util.concurrent.CompletionStage<String> proofAsync(
                    io.github.authzenenforcer.core.auth.DpopProofParameters parameters) {
                return new CompletableFuture<>();
            }
        });
        AuthZenClient client = AuthZenClient.builder()
                .pdpUrl(pdp.url())
                .credentials(() -> credential)
                .requestTimeout(Duration.ofMillis(200))
                .build();

        DpopException e = assertThrows(DpopException.class, () -> client.evaluate(REQUEST));

        assertEquals("DPoP proof provider supplied no proof within the request timeout of 200 ms", e.getMessage());
        assertEquals(0, pdp.requests().size());
    }

    @Test
    void sendsNoProofThatArrivesAfterTheCallerCancelled() throws Exception {
        CompletableFuture<String> pending = new CompletableFuture<>();
        CountDownLatch asked = new CountDownLatch(1);
        AccessCredential credential = AccessCredential.dpop("token", new DpopProofProvider() {
            @Override
            public String proof(io.github.authzenenforcer.core.auth.DpopProofParameters parameters) {
                throw new AssertionError("not used");
            }

            @Override
            public java.util.concurrent.CompletionStage<String> proofAsync(
                    io.github.authzenenforcer.core.auth.DpopProofParameters parameters) {
                asked.countDown();
                return pending;
            }
        });
        String validProof = io.github.authzenenforcer.core.auth.SignerDpopProofProvider.of(signer).proof(
                io.github.authzenenforcer.core.auth.DpopProofParameters.builder()
                        .htm("POST").htu(java.net.URI.create(pdp.url() + "/access/v1/evaluation")).build());
        AuthZenClient client = client(() -> credential);

        CompletableFuture<?> call = client.evaluateAsync(REQUEST).toCompletableFuture();
        assertTrue(asked.await(5, TimeUnit.SECONDS));
        assertTrue(call.cancel(true));
        pending.complete(validProof);

        assertThrows(CancellationException.class, call::join);
        Thread.sleep(200);
        assertEquals(0, pdp.requests().size(), "a proof that arrives after the cancel must not be sent");
    }

    @Test
    void neverPutsTokenOrProofIntoErrorMessages() {
        pdp.respond(nonceRequired("nonce-1"));

        AuthZenException e = assertThrows(AuthZenException.class, () -> client("secret-dpop-token").evaluate(REQUEST));

        String proof = pdp.requests().get(0).header("DPoP");
        assertFalse(e.getMessage().contains("secret-dpop-token"));
        assertFalse(e.getMessage().contains(proof));
        assertFalse(e.getMessage().contains("nonce-1"));
    }

    @Test
    void sendsNoProofWithTheMetadataRequest() throws IOException {
        client("token").evaluate(REQUEST);

        RecordedRequest metadata = pdp.metadataRequests().get(0);
        assertNull(metadata.header("Authorization"));
        assertNull(metadata.header("DPoP"));
    }
}
