package io.github.authzenenforcer.core.internal.dpop;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.HexFormat;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class JoseTest {

    private static final HexFormat HEX = HexFormat.of();

    @Test
    void encodesBase64urlWithoutPadding() {
        assertEquals("-_8", Jose.base64url(new byte[] {(byte) 0xFB, (byte) 0xFF}));
        assertEquals("", Jose.base64url(new byte[0]));
    }

    @Test
    void padsAndStripsUnsignedIntegers() {
        assertArrayEquals(HEX.parseHex("0001"), Jose.unsigned(BigInteger.ONE, 2));
        // toByteArray() adds a sign byte for a set high bit
        assertArrayEquals(HEX.parseHex("ff"), Jose.unsigned(BigInteger.valueOf(255), 1));
        assertArrayEquals(HEX.parseHex("010001"), Jose.unsigned(BigInteger.valueOf(65537)));
        assertArrayEquals(HEX.parseHex("00"), Jose.unsigned(BigInteger.ZERO));
        assertThrows(IllegalArgumentException.class, () -> Jose.unsigned(BigInteger.valueOf(256), 1));
        assertThrows(IllegalArgumentException.class, () -> Jose.unsigned(BigInteger.valueOf(-1), 1));
    }

    @ParameterizedTest
    @CsvSource({
            // Both values with a set high bit: a leading zero byte each, removed
            "3008020200ff020200fe, 00ff00fe, 2",
            // Short values are left-padded
            "3006020101020102, 00010002, 2",
            // Values of full length without a sign byte
            "30080202010202020304, 01020304, 2"
    })
    void convertsDerToJose(String der, String jose, int length) {
        assertArrayEquals(HEX.parseHex(jose), Jose.derToJose(HEX.parseHex(der), length));
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "",                         // empty
            "31060201010201ff",         // not a SEQUENCE
            "3007020101020101",         // sequence length too long
            "3005020101020101",         // sequence length too short
            "300602010102010100",       // trailing byte
            "3006030101020101",         // not an INTEGER
            "3006020181020101",         // negative r
            "3006020100020101",         // zero r
            "300702020001020101",       // non-minimal r
            "30050200020101",           // empty integer
            "3006020101020901",         // integer longer than the data
            "300702010102020101",       // s longer than the coordinate
            "3081060201010201ff",       // long form for a short length
            "3082000602010102017f",     // two-byte length
            "30060201010201"            // truncated
    })
    void rejectsInvalidDer(String der) {
        assertThrows(IllegalArgumentException.class, () -> Jose.derToJose(HEX.parseHex(der), 1));
    }

    @Test
    void rejectsValuesLongerThanTheCurve() {
        // 3-byte r for a 2-byte coordinate
        assertThrows(IllegalArgumentException.class,
                () -> Jose.derToJose(HEX.parseHex("3009020301020302020102"), 2));
    }

    @Test
    void acceptsTheOneByteLongForm() {
        byte[] r = new byte[64];
        byte[] s = new byte[64];
        r[0] = 0x11;
        s[0] = 0x22;
        byte[] der = new byte[3 + 2 * (2 + 64)];
        der[0] = 0x30;
        der[1] = (byte) 0x81;
        der[2] = (byte) (2 * (2 + 64));
        der[3] = 0x02;
        der[4] = 64;
        System.arraycopy(r, 0, der, 5, 64);
        der[69] = 0x02;
        der[70] = 64;
        System.arraycopy(s, 0, der, 71, 64);

        byte[] jose = Jose.derToJose(der, 64);

        assertEquals(0x11, jose[0]);
        assertEquals(0x22, jose[64]);
    }

    // The JDK's P1363 format is R || S as JWS uses it, so it checks the conversion independently
    @ParameterizedTest
    @CsvSource({"secp256r1, SHA256withECDSA, 32", "secp384r1, SHA384withECDSA, 48"})
    void matchesTheJdkP1363Format(String curve, String algorithm, int length) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec(curve));
        KeyPair keyPair = generator.generateKeyPair();
        // About one in 128 signatures has a value with a leading zero byte; signing until one
        // appears exercises the padding without a fixed, possibly too small number of rounds
        boolean sawShortValue = false;
        for (int i = 0; i < 100 || (!sawShortValue && i < 20_000); i++) {
            byte[] data = ("message " + i).getBytes();
            Signature signer = Signature.getInstance(algorithm);
            signer.initSign(keyPair.getPrivate());
            signer.update(data);
            byte[] der = signer.sign();
            sawShortValue |= der.length < 2 * length + 6;

            byte[] jose = Jose.derToJose(der, length);

            assertEquals(2 * length, jose.length);
            Signature verifier = Signature.getInstance(algorithm + "inP1363Format");
            verifier.initVerify(keyPair.getPublic());
            verifier.update(data);
            assertTrue(verifier.verify(jose));
        }
        assertTrue(sawShortValue);
    }
}
