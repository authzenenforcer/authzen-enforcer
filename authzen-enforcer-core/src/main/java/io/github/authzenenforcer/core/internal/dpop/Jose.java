package io.github.authzenenforcer.core.internal.dpop;

import java.math.BigInteger;
import java.util.Base64;

/**
 * JOSE encodings: unpadded base64url (RFC 7515 section 2), JWK integers (RFC 7518 section 6) and
 * the conversion of DER-encoded ECDSA signatures to the {@code R || S} form of JWS (RFC 7518
 * section 3.4).
 */
public final class Jose {

    private static final Base64.Encoder BASE64URL = Base64.getUrlEncoder().withoutPadding();

    private static final int SEQUENCE = 0x30;
    private static final int INTEGER = 0x02;

    private Jose() {
    }

    /**
     * Encodes bytes as unpadded base64url.
     *
     * @param bytes the bytes
     * @return the encoded text
     */
    public static String base64url(byte[] bytes) {
        return BASE64URL.encodeToString(bytes);
    }

    /**
     * Returns the unsigned big-endian bytes of a non-negative integer, left-padded with zeros to
     * {@code length} bytes, as JWK coordinates require.
     *
     * @param value  the integer
     * @param length the length in bytes
     * @return the bytes
     * @throws IllegalArgumentException if the value is negative or does not fit
     */
    public static byte[] unsigned(BigInteger value, int length) {
        if (value.signum() < 0) {
            throw new IllegalArgumentException("Negative integer");
        }
        byte[] bytes = value.toByteArray();
        int start = bytes.length > 1 && bytes[0] == 0 ? 1 : 0;
        int size = bytes.length - start;
        if (size > length) {
            throw new IllegalArgumentException("Integer does not fit into " + length + " bytes");
        }
        byte[] result = new byte[length];
        System.arraycopy(bytes, start, result, length - size, size);
        return result;
    }

    /**
     * Returns the unsigned big-endian bytes of a positive integer without leading zeros, as JWK
     * RSA parameters require.
     *
     * @param value the integer
     * @return the bytes
     */
    public static byte[] unsigned(BigInteger value) {
        return unsigned(value, Math.max(1, (value.bitLength() + 7) / 8));
    }

    /**
     * Converts a DER-encoded ECDSA signature, {@code SEQUENCE { INTEGER r, INTEGER s }}, to the
     * {@code R || S} form of JWS, each value left-padded to {@code length} bytes.
     *
     * <p>The encoding must be strict DER: minimal lengths and integers, positive values, no
     * trailing bytes.
     *
     * @param der    the DER signature
     * @param length the length of each value in bytes, 32 for P-256 and 48 for P-384
     * @return the JWS signature of {@code 2 * length} bytes
     * @throws IllegalArgumentException if the signature is not a strict DER ECDSA signature or a
     *                                  value does not fit
     */
    public static byte[] derToJose(byte[] der, int length) {
        Reader reader = new Reader(der);
        reader.expect(SEQUENCE);
        int sequenceLength = reader.length();
        if (sequenceLength != der.length - reader.position) {
            throw new IllegalArgumentException("Invalid DER signature: wrong sequence length");
        }
        byte[] result = new byte[2 * length];
        reader.integer(result, 0, length);
        reader.integer(result, length, length);
        if (reader.position != der.length) {
            throw new IllegalArgumentException("Invalid DER signature: trailing bytes");
        }
        return result;
    }

    private static final class Reader {

        private final byte[] der;
        private int position;

        private Reader(byte[] der) {
            this.der = der;
        }

        private int next() {
            if (position >= der.length) {
                throw new IllegalArgumentException("Invalid DER signature: truncated");
            }
            return der[position++] & 0xFF;
        }

        private void expect(int tag) {
            if (next() != tag) {
                throw new IllegalArgumentException("Invalid DER signature: unexpected tag");
            }
        }

        // Short form, or the long form with one byte for lengths of 128 to 255; anything else is
        // never needed for P-256 and P-384 and is not minimal DER
        private int length() {
            int first = next();
            if (first < 0x80) {
                return first;
            }
            if (first == 0x81) {
                int value = next();
                if (value < 0x80) {
                    throw new IllegalArgumentException("Invalid DER signature: non-minimal length");
                }
                return value;
            }
            throw new IllegalArgumentException("Invalid DER signature: unsupported length");
        }

        private void integer(byte[] target, int offset, int length) {
            expect(INTEGER);
            int size = length();
            if (size == 0 || size > der.length - position) {
                throw new IllegalArgumentException("Invalid DER signature: bad integer length");
            }
            int start = position;
            position += size;
            if ((der[start] & 0x80) != 0) {
                throw new IllegalArgumentException("Invalid DER signature: negative integer");
            }
            if (der[start] == 0) {
                if (size == 1) {
                    throw new IllegalArgumentException("Invalid DER signature: zero integer");
                }
                if ((der[start + 1] & 0x80) == 0) {
                    throw new IllegalArgumentException("Invalid DER signature: non-minimal integer");
                }
                start++;
                size--;
            }
            if (size > length) {
                throw new IllegalArgumentException("Invalid DER signature: integer too large");
            }
            System.arraycopy(der, start, target, offset + length - size, size);
        }
    }
}
