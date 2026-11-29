package io.github.authzenenforcer.interop;

import io.github.authzenenforcer.core.auth.AccessCredential;
import io.github.authzenenforcer.core.auth.CredentialProvider;
import io.github.authzenenforcer.core.auth.DpopProofParameters;
import io.github.authzenenforcer.core.auth.DpopProofProvider;
import io.github.authzenenforcer.core.auth.DpopSigner;
import io.github.authzenenforcer.core.auth.SignerDpopProofProvider;
import io.github.authzenenforcer.core.spi.JsonCodec;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.spec.ECGenParameterSpec;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Obtains DPoP-bound PEP tokens with the OAuth 2.0 client credentials grant, as an application
 * would: the token request carries a proof of the PEP's key, so the authorization server binds
 * the token to that key (RFC 9449 section 5).
 *
 * <p>Lives in the tests on purpose: the SDK never talks to the authorization server. The same proof
 * provider signs the token request and, through the credential, every request to the PDP. Like the
 * provider in docs/credentials.md, it lets one caller refresh at a time with a {@link ReentrantLock},
 * which does not pin a virtual thread.
 */
final class DpopClientCredentialsProvider implements CredentialProvider {

    private static final Duration EXPIRY_MARGIN = Duration.ofSeconds(30);

    private final HttpClient httpClient = HttpClient.newHttpClient();
    private final URI tokenEndpoint;
    private final String clientId;
    private final String clientSecret;
    private final PublicKey publicKey;
    private final DpopSigner signer;
    private final DpopProofProvider proofs;
    private final ReentrantLock lock = new ReentrantLock();

    private AccessCredential current;
    private Instant expiresAt = Instant.MIN;
    private String tokenType;
    private String token;

    DpopClientCredentialsProvider(URI tokenEndpoint, String clientId, String clientSecret, KeyPair keyPair) {
        this.tokenEndpoint = tokenEndpoint;
        this.clientId = clientId;
        this.clientSecret = clientSecret;
        this.publicKey = keyPair.getPublic();
        this.signer = DpopSigner.of(keyPair);
        this.proofs = SignerDpopProofProvider.of(signer);
    }

    static DpopClientCredentialsProvider forPep(KeycloakPdp pdp) {
        return new DpopClientCredentialsProvider(pdp.tokenEndpoint(), KeycloakPdp.CLIENT_ID, pdp.clientSecret(),
                newKeyPair());
    }

    static KeyPair newKeyPair() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
            generator.initialize(new ECGenParameterSpec("secp256r1"));
            return generator.generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    DpopSigner signer() {
        return signer;
    }

    /** The public key the token is bound to, read from the key pair rather than from the signer. */
    PublicKey publicKey() {
        return publicKey;
    }

    /** The token type of the last token response, {@code DPoP} for a bound token. */
    String tokenType() {
        lock.lock();
        try {
            getCredential();
            return tokenType;
        } finally {
            lock.unlock();
        }
    }

    /** The current access token itself, for tests that present it otherwise. */
    String token() {
        lock.lock();
        try {
            getCredential();
            return token;
        } finally {
            lock.unlock();
        }
    }

    @Override
    public AccessCredential getCredential() {
        lock.lock();
        try {
            if (current == null || Instant.now().isAfter(expiresAt.minus(EXPIRY_MARGIN))) {
                fetch();
            }
            return current;
        } finally {
            lock.unlock();
        }
    }

    @Override
    public void invalidate(AccessCredential rejected) {
        lock.lock();
        try {
            if (rejected == current) {
                current = null;
            }
        } finally {
            lock.unlock();
        }
    }

    private void fetch() {
        HttpResponse<String> response = send(null);
        // The server may require a nonce of its own for the token request (RFC 9449 section 8)
        Optional<String> nonce = response.headers().firstValue("DPoP-Nonce");
        if (response.statusCode() == 400 && nonce.isPresent() && "use_dpop_nonce".equals(error(response.body()))) {
            response = send(nonce.get());
        }
        if (response.statusCode() != 200) {
            throw new IllegalStateException("Token endpoint returned HTTP " + response.statusCode());
        }
        Map<?, ?> body = (Map<?, ?>) JsonCodec.defaultCodec().read(response.body());
        token = (String) body.get("access_token");
        tokenType = (String) body.get("token_type");
        current = AccessCredential.dpop(token, proofs);
        expiresAt = Instant.now().plusSeconds(((Number) body.get("expires_in")).longValue());
    }

    // The error member of an OAuth 2.0 error response (RFC 6749 section 5.2)
    private static String error(String body) {
        try {
            Object parsed = JsonCodec.defaultCodec().read(body);
            return parsed instanceof Map<?, ?> map && map.get("error") instanceof String error ? error : null;
        } catch (RuntimeException e) {
            return null;
        }
    }

    private HttpResponse<String> send(String nonce) {
        String proof = proofs.proof(DpopProofParameters.builder()
                .htm("POST")
                .htu(tokenEndpoint)
                .nonce(nonce)
                .build());
        String form = "grant_type=client_credentials"
                + "&client_id=" + URLEncoder.encode(clientId, StandardCharsets.UTF_8)
                + "&client_secret=" + URLEncoder.encode(clientSecret, StandardCharsets.UTF_8);
        HttpRequest request = HttpRequest.newBuilder(tokenEndpoint)
                .header("Content-Type", "application/x-www-form-urlencoded")
                .header("DPoP", proof)
                .POST(HttpRequest.BodyPublishers.ofString(form))
                .build();
        try {
            return httpClient.send(request, HttpResponse.BodyHandlers.ofString());
        } catch (IOException e) {
            throw new UncheckedIOException("Token request failed", e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Interrupted while requesting a token", e);
        }
    }
}
