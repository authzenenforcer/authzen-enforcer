package io.github.authzenenforcer.core.internal.dpop;

import io.github.authzenenforcer.core.DpopException;
import io.github.authzenenforcer.core.auth.DpopSigner;

import java.nio.charset.StandardCharsets;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.ProviderException;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Signs DPoP proofs with a JDK key pair: ES256 and ES384 for EC keys on P-256 and P-384, RS256 and
 * PS256 for RSA keys of at least 2048 bits.
 *
 * <p>Instances are immutable and thread-safe; every signature uses its own {@link Signature}.
 */
public final class KeyPairDpopSigner implements DpopSigner {

    private static final int MIN_RSA_BITS = 2048;
    private static final byte[] PROBE = "authzen-enforcer key pair check".getBytes(StandardCharsets.US_ASCII);

    private final Algorithm algorithm;
    private final PrivateKey privateKey;
    private final Map<String, String> publicJwk;

    private KeyPairDpopSigner(Algorithm algorithm, PrivateKey privateKey, Map<String, String> publicJwk) {
        this.algorithm = algorithm;
        this.privateKey = privateKey;
        this.publicJwk = publicJwk;
    }

    /**
     * Creates a signer for a key pair.
     *
     * @param keyPair   the key pair
     * @param algorithm the JWS algorithm, or {@code null} for the default of the key: ES256 or
     *                  ES384 for EC keys, RS256 for RSA keys
     * @return the signer
     * @throws IllegalArgumentException if the key or the algorithm is not supported, or the keys do
     *                                  not belong together
     */
    public static KeyPairDpopSigner create(KeyPair keyPair, String algorithm) {
        Objects.requireNonNull(keyPair, "keyPair must not be null");
        PublicKey publicKey = Objects.requireNonNull(keyPair.getPublic(), "keyPair public key must not be null");
        PrivateKey privateKey = Objects.requireNonNull(keyPair.getPrivate(), "keyPair private key must not be null");
        Algorithm chosen;
        Map<String, String> jwk = new LinkedHashMap<>();
        if (publicKey instanceof ECPublicKey ec) {
            if (ec.getParams() == null) {
                throw new IllegalArgumentException("The EC key names no curve; use P-256 or P-384");
            }
            Curve curve = Curve.of(ec.getParams());
            chosen = curve.algorithm;
            jwk.put("kty", "EC");
            jwk.put("crv", curve.name);
            jwk.put("x", Jose.base64url(Jose.unsigned(ec.getW().getAffineX(), curve.size)));
            jwk.put("y", Jose.base64url(Jose.unsigned(ec.getW().getAffineY(), curve.size)));
        } else if (publicKey instanceof RSAPublicKey rsa) {
            if (rsa.getModulus().bitLength() < MIN_RSA_BITS) {
                throw new IllegalArgumentException("RSA keys must have at least " + MIN_RSA_BITS + " bits");
            }
            chosen = Algorithm.RS256;
            jwk.put("kty", "RSA");
            jwk.put("n", Jose.base64url(Jose.unsigned(rsa.getModulus())));
            jwk.put("e", Jose.base64url(Jose.unsigned(rsa.getPublicExponent())));
        } else {
            throw new IllegalArgumentException("Unsupported key type " + publicKey.getAlgorithm()
                    + "; use an EC key on P-256 or P-384, or an RSA key");
        }
        if (algorithm != null) {
            chosen = choose(chosen, algorithm);
        }
        KeyPairDpopSigner signer = new KeyPairDpopSigner(chosen, privateKey, Collections.unmodifiableMap(jwk));
        signer.checkPair(publicKey);
        return signer;
    }

    private static Algorithm choose(Algorithm keyDefault, String requested) {
        Algorithm algorithm;
        try {
            algorithm = Algorithm.valueOf(requested);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Unsupported DPoP algorithm " + requested
                    + "; use ES256, ES384, RS256 or PS256");
        }
        boolean rsaKey = keyDefault == Algorithm.RS256;
        if (algorithm.rsa != rsaKey || (!rsaKey && algorithm != keyDefault)) {
            throw new IllegalArgumentException("Algorithm " + requested + " does not fit the key; use "
                    + (rsaKey ? "RS256 or PS256" : keyDefault.name()));
        }
        return algorithm;
    }

    // A private key that does not belong to the public key would make every proof invalid; a
    // probe signature finds that out once, also for keys whose values cannot be read, as in an HSM
    private void checkPair(PublicKey publicKey) {
        boolean valid;
        try {
            byte[] signature = signature(PROBE);
            Signature verifier = algorithm.signature();
            verifier.initVerify(publicKey);
            verifier.update(PROBE);
            valid = verifier.verify(signature);
        } catch (GeneralSecurityException | RuntimeException e) {
            throw new IllegalArgumentException("The key pair cannot sign " + algorithm.name() + " signatures", e);
        }
        if (!valid) {
            throw new IllegalArgumentException("The private key does not belong to the public key");
        }
    }

    @Override
    public String algorithm() {
        return algorithm.name();
    }

    @Override
    public Map<String, String> publicJwk() {
        return publicJwk;
    }

    @Override
    public byte[] sign(byte[] signingInput) {
        Objects.requireNonNull(signingInput, "signingInput must not be null");
        try {
            byte[] signature = signature(signingInput);
            return algorithm.coordinateSize > 0 ? Jose.derToJose(signature, algorithm.coordinateSize) : signature;
        } catch (GeneralSecurityException | IllegalArgumentException | ProviderException e) {
            // ProviderException: an HSM provider reports session or token failures this way
            throw new DpopException("Signing the DPoP proof with " + algorithm.name() + " failed", e);
        }
    }

    private byte[] signature(byte[] input) throws GeneralSecurityException {
        Signature signer = algorithm.signature();
        signer.initSign(privateKey);
        signer.update(input);
        return signer.sign();
    }

    /**
     * Returns a description without key material.
     */
    @Override
    public String toString() {
        return "KeyPairDpopSigner{alg=" + algorithm.name() + ", kty=" + publicJwk.get("kty") + "}";
    }

    private enum Algorithm {
        ES256("SHA256withECDSA", 32, false),
        ES384("SHA384withECDSA", 48, false),
        RS256("SHA256withRSA", 0, true),
        PS256("RSASSA-PSS", 0, true);

        private final String jdkName;
        private final int coordinateSize;
        private final boolean rsa;

        private Algorithm(String jdkName, int coordinateSize, boolean rsa) {
            this.jdkName = jdkName;
            this.coordinateSize = coordinateSize;
            this.rsa = rsa;
        }

        private Signature signature() throws GeneralSecurityException {
            Signature signature = Signature.getInstance(jdkName);
            if (this == PS256) {
                // RFC 7518 section 3.5: SHA-256, MGF1 with SHA-256, a salt as long as the hash
                signature.setParameter(new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1));
            }
            return signature;
        }
    }

    private enum Curve {
        P256("P-256", "secp256r1", 32, Algorithm.ES256),
        P384("P-384", "secp384r1", 48, Algorithm.ES384);

        private final String name;
        private final String jdkName;
        private final int size;
        private final Algorithm algorithm;

        private Curve(String name, String jdkName, int size, Algorithm algorithm) {
            this.name = name;
            this.jdkName = jdkName;
            this.size = size;
            this.algorithm = algorithm;
        }

        private static Curve of(ECParameterSpec params) {
            for (Curve curve : values()) {
                if (curve.matches(params)) {
                    return curve;
                }
            }
            throw new IllegalArgumentException("Unsupported EC curve; use P-256 or P-384");
        }

        private boolean matches(ECParameterSpec params) {
            ECParameterSpec standard;
            try {
                AlgorithmParameters parameters = AlgorithmParameters.getInstance("EC");
                parameters.init(new ECGenParameterSpec(jdkName));
                standard = parameters.getParameterSpec(ECParameterSpec.class);
            } catch (GeneralSecurityException e) {
                return false;
            }
            return standard.getCurve().equals(params.getCurve())
                    && standard.getGenerator().equals(params.getGenerator())
                    && standard.getOrder().equals(params.getOrder())
                    && standard.getCofactor() == params.getCofactor();
        }
    }
}
