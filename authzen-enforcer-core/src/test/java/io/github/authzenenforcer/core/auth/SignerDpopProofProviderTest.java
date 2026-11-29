package io.github.authzenenforcer.core.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.authzenenforcer.core.DpopException;
import io.github.authzenenforcer.core.internal.json.JsonParser;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.CompletionStage;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class SignerDpopProofProviderTest {

    private static final Clock CLOCK = Clock.fixed(Instant.ofEpochSecond(1_767_225_600L), ZoneOffset.UTC);
    private static final DpopProofParameters PDP_REQUEST = DpopProofParameters.builder()
            .htm("POST")
            .htu(URI.create("https://pdp.example.com/access/v1/evaluation"))
            .ath("fUHyO2r2Z3DZ53EsNrWBb0xWXoaNy59IiKCAqksmQEo")
            .nonce("server-nonce")
            .build();

    @ParameterizedTest
    @CsvSource({"secp256r1, ", "secp384r1, ", ", RS256", ", PS256"})
    void createsVerifiableProofs(String curve, String rsaAlgorithm) throws Exception {
        KeyPair keyPair = curve != null ? DpopSignerTest.ecKeyPair(curve) : DpopSignerTest.rsaKeyPair(2048);
        DpopSigner signer = curve != null ? DpopSigner.of(keyPair) : DpopSigner.of(keyPair, rsaAlgorithm);

        String proof = new SignerDpopProofProvider(signer, CLOCK).proof(PDP_REQUEST);

        String[] parts = proof.split("\\.", -1);
        assertEquals(3, parts.length);
        Map<String, Object> header = decode(parts[0]);
        assertEquals(List.of("typ", "alg", "jwk"), List.copyOf(header.keySet()));
        assertEquals("dpop+jwt", header.get("typ"));
        assertEquals(signer.algorithm(), header.get("alg"));
        @SuppressWarnings("unchecked")
        Map<String, Object> jwk = (Map<String, Object>) header.get("jwk");
        assertEquals(signer.publicJwk(), jwk);
        // The signature verifies with the key in the header, as a PDP checks it
        assertTrue(DpopSignerTest.verify(signer.algorithm(), DpopSignerTest.publicKey(jwk),
                (parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII),
                Base64.getUrlDecoder().decode(parts[2])));
    }

    @Test
    void containsTheClaims() throws Exception {
        DpopSigner signer = DpopSigner.of(DpopSignerTest.ecKeyPair("secp256r1"));

        Map<String, Object> claims = claims(new SignerDpopProofProvider(signer, CLOCK).proof(PDP_REQUEST));

        assertEquals(List.of("jti", "htm", "htu", "iat", "ath", "nonce"), List.copyOf(claims.keySet()));
        assertEquals("POST", claims.get("htm"));
        assertEquals("https://pdp.example.com/access/v1/evaluation", claims.get("htu"));
        assertEquals(1_767_225_600L, ((Number) claims.get("iat")).longValue());
        assertEquals("fUHyO2r2Z3DZ53EsNrWBb0xWXoaNy59IiKCAqksmQEo", claims.get("ath"));
        assertEquals("server-nonce", claims.get("nonce"));
        // 128 random bits, unpadded base64url
        assertTrue(((String) claims.get("jti")).matches("[A-Za-z0-9_-]{22}"));
    }

    @Test
    void leavesOutAbsentAthAndNonce() throws Exception {
        DpopSigner signer = DpopSigner.of(DpopSignerTest.ecKeyPair("secp256r1"));
        DpopProofParameters tokenRequest = DpopProofParameters.builder()
                .htm("POST")
                .htu(URI.create("https://as.example.com/token"))
                .build();

        Map<String, Object> claims = claims(SignerDpopProofProvider.of(signer).proof(tokenRequest));

        assertEquals(List.of("jti", "htm", "htu", "iat"), List.copyOf(claims.keySet()));
    }

    @Test
    void everyProofHasANewJti() throws Exception {
        SignerDpopProofProvider provider = SignerDpopProofProvider.of(DpopSigner.of(DpopSignerTest.ecKeyPair("secp256r1")));
        Set<Object> ids = new HashSet<>();

        for (int i = 0; i < 100; i++) {
            ids.add(claims(provider.proof(PDP_REQUEST)).get("jti"));
        }

        assertEquals(100, ids.size());
    }

    @Test
    void createsProofsAsynchronously() throws Exception {
        DpopSigner signer = DpopSigner.of(DpopSignerTest.ecKeyPair("secp256r1"));
        CompletableFuture<byte[]> remote = new CompletableFuture<>();
        DpopSigner remoteSigner = new DelegatingSigner(signer) {
            @Override
            public CompletionStage<byte[]> signAsync(byte[] signingInput) {
                return remote.thenApply(ignored -> signer.sign(signingInput));
            }

            @Override
            public byte[] sign(byte[] signingInput) {
                throw new AssertionError("the asynchronous path must not sign synchronously");
            }
        };

        CompletableFuture<String> proof = new SignerDpopProofProvider(remoteSigner, CLOCK)
                .proofAsync(PDP_REQUEST).toCompletableFuture();

        assertFalse(proof.isDone());
        remote.complete(new byte[0]);
        assertEquals("POST", claims(proof.join()).get("htm"));
    }

    @Test
    void rejectsAMissingSignature() throws Exception {
        DpopSigner signer = DpopSigner.of(DpopSignerTest.ecKeyPair("secp256r1"));
        SignerDpopProofProvider empty = SignerDpopProofProvider.of(new DelegatingSigner(signer) {
            @Override
            public byte[] sign(byte[] signingInput) {
                return new byte[0];
            }
        });
        SignerDpopProofProvider none = SignerDpopProofProvider.of(new DelegatingSigner(signer) {
            @Override
            public byte[] sign(byte[] signingInput) {
                return null;
            }

            @Override
            public CompletionStage<byte[]> signAsync(byte[] signingInput) {
                return null;
            }
        });

        assertThrows(DpopException.class, () -> empty.proof(PDP_REQUEST));
        assertThrows(DpopException.class, () -> none.proof(PDP_REQUEST));
        for (SignerDpopProofProvider provider : List.of(empty, none)) {
            CompletionException e = assertThrows(CompletionException.class,
                    () -> provider.proofAsync(PDP_REQUEST).toCompletableFuture().join());
            assertTrue(e.getCause() instanceof DpopException);
        }
    }

    @Test
    void reportsAThrowingAsynchronousSignerThroughTheStage() throws Exception {
        DpopSigner signer = DpopSigner.of(DpopSignerTest.ecKeyPair("secp256r1"));
        IllegalStateException failure = new IllegalStateException("KMS unavailable");
        SignerDpopProofProvider provider = SignerDpopProofProvider.of(new DelegatingSigner(signer) {
            @Override
            public CompletionStage<byte[]> signAsync(byte[] signingInput) {
                throw failure;
            }
        });

        CompletionStage<String> proof = provider.proofAsync(PDP_REQUEST);

        CompletionException e = assertThrows(CompletionException.class, () -> proof.toCompletableFuture().join());
        assertSame(failure, e.getCause());
        assertThrows(NullPointerException.class, () -> provider.proofAsync(null));
    }

    @Test
    void passesSignerFailuresOn() throws Exception {
        DpopSigner signer = DpopSigner.of(DpopSignerTest.ecKeyPair("secp256r1"));
        IllegalStateException failure = new IllegalStateException("HSM offline");
        SignerDpopProofProvider provider = SignerDpopProofProvider.of(new DelegatingSigner(signer) {
            @Override
            public byte[] sign(byte[] signingInput) {
                throw failure;
            }
        });

        assertSame(failure, assertThrows(IllegalStateException.class, () -> provider.proof(PDP_REQUEST)));
    }

    @ParameterizedTest
    @ValueSource(strings = {"none", "NONE", "HS256", "hs512", "", "ES 256", "ES256\n", "es256", "A128KW", "dir",
            "RSA-OAEP", "RS1"})
    void rejectsUnsuitableAlgorithms(String algorithm) throws Exception {
        DpopSigner signer = withAlgorithm(DpopSigner.of(DpopSignerTest.ecKeyPair("secp256r1")), algorithm);

        assertThrows(IllegalArgumentException.class, () -> SignerDpopProofProvider.of(signer));
    }

    @ParameterizedTest
    @ValueSource(strings = {"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512",
            "ES256K", "EdDSA", "Ed25519", "Ed448"})
    void acceptsTheAsymmetricAlgorithms(String algorithm) throws Exception {
        DpopSigner signer = withAlgorithm(DpopSigner.of(DpopSignerTest.ecKeyPair("secp256r1")), algorithm);

        assertEquals(algorithm, decode(SignerDpopProofProvider.of(signer).proof(PDP_REQUEST).split("\\.")[0]).get("alg"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"d", "p", "q", "dp", "dq", "qi", "oth", "k"})
    void rejectsPrivateKeyMembers(String member) throws Exception {
        DpopSigner signer = DpopSigner.of(DpopSignerTest.ecKeyPair("secp256r1"));
        Map<String, String> jwk = new LinkedHashMap<>(signer.publicJwk());
        jwk.put(member, "c2VjcmV0");

        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> SignerDpopProofProvider.of(withJwk(signer, jwk)));
        assertFalse(e.getMessage().contains("c2VjcmV0"));
    }

    @Test
    void rejectsJwksWithoutKty() throws Exception {
        DpopSigner signer = DpopSigner.of(DpopSignerTest.ecKeyPair("secp256r1"));
        Map<String, String> jwk = new LinkedHashMap<>(signer.publicJwk());
        jwk.remove("kty");

        assertThrows(IllegalArgumentException.class, () -> SignerDpopProofProvider.of(withJwk(signer, jwk)));
        assertThrows(IllegalArgumentException.class, () -> SignerDpopProofProvider.of(withJwk(signer, Map.of())));
        assertThrows(NullPointerException.class, () -> SignerDpopProofProvider.of(withJwk(signer, null)));
        assertThrows(NullPointerException.class, () -> SignerDpopProofProvider.of(withAlgorithm(signer, null)));
        assertThrows(NullPointerException.class, () -> SignerDpopProofProvider.of(null));
    }

    @Test
    void readsTheKeyOnce() throws Exception {
        DpopSigner signer = DpopSigner.of(DpopSignerTest.ecKeyPair("secp256r1"));
        Map<String, String> jwk = new LinkedHashMap<>(signer.publicJwk());
        SignerDpopProofProvider provider = SignerDpopProofProvider.of(withJwk(signer, jwk));
        String before = provider.proof(PDP_REQUEST).split("\\.")[0];

        jwk.put("x", "changed");

        assertEquals(before, provider.proof(PDP_REQUEST).split("\\.")[0]);
    }

    @Test
    void differentKeysGiveDifferentHeaders() throws Exception {
        String first = SignerDpopProofProvider.of(DpopSigner.of(DpopSignerTest.ecKeyPair("secp256r1")))
                .proof(PDP_REQUEST).split("\\.")[0];
        String second = SignerDpopProofProvider.of(DpopSigner.of(DpopSignerTest.ecKeyPair("secp256r1")))
                .proof(PDP_REQUEST).split("\\.")[0];

        assertNotEquals(first, second);
    }

    @Test
    void doesNotRevealKeyMaterial() throws Exception {
        SignerDpopProofProvider provider = SignerDpopProofProvider.of(DpopSigner.of(DpopSignerTest.ecKeyPair("secp256r1")));

        assertEquals("SignerDpopProofProvider{signer=KeyPairDpopSigner{alg=ES256, kty=EC}}", provider.toString());
    }

    @Test
    void proofProviderDefaultsToASynchronousProof() {
        DpopProofProvider provider = parameters -> "proof-for-" + parameters.getHtm();

        assertEquals("proof-for-POST", provider.proofAsync(PDP_REQUEST).toCompletableFuture().join());
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> decode(String part) {
        String json = new String(Base64.getUrlDecoder().decode(part), StandardCharsets.UTF_8);
        return (Map<String, Object>) new JsonParser().parse(json);
    }

    private static Map<String, Object> claims(String proof) {
        return decode(proof.split("\\.")[1]);
    }

    private static DpopSigner withAlgorithm(DpopSigner signer, String algorithm) {
        return new DelegatingSigner(signer) {
            @Override
            public String algorithm() {
                return algorithm;
            }
        };
    }

    private static DpopSigner withJwk(DpopSigner signer, Map<String, String> jwk) {
        return new DelegatingSigner(signer) {
            @Override
            public Map<String, String> publicJwk() {
                return jwk;
            }
        };
    }

    private static class DelegatingSigner implements DpopSigner {

        private final DpopSigner delegate;

        DelegatingSigner(DpopSigner delegate) {
            this.delegate = delegate;
        }

        @Override
        public String algorithm() {
            return delegate.algorithm();
        }

        @Override
        public Map<String, String> publicJwk() {
            return delegate.publicJwk();
        }

        @Override
        public byte[] sign(byte[] signingInput) {
            return delegate.sign(signingInput);
        }
    }
}
