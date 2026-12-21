/*
kv4p HT (see http://kv4p.com)
Copyright (C) 2026 Vance Vagell

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program.  If not, see <http://www.gnu.org/licenses/>.
*/
package com.vagell.kv4pht.crypto;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPrivateKeySpec;
import java.security.spec.ECPublicKeySpec;
import java.util.Arrays;

import javax.crypto.KeyAgreement;

/**
 * Bluetooth pairing crypto, matching the firmware's linkPairing.h and
 * tools/crypto_vectors.py:
 *
 * <pre>
 * commit  = SHA-256("kv4p pair commit v1" || hostPub)        (P-256, uncompressed, 65 bytes)
 * shared  = ECDH x-coordinate (32 bytes)
 * keys    = HKDF-SHA256(ikm=shared, salt=hostPub||devicePub, info="kv4p pair v1", L=96)
 *           -> linkKey | sasKey | confirmKey
 * colours = HMAC(sasKey, "kv4p pair sas v1")[0:2] (big-endian) mod 1296, 4 base-6 digits:
 *           red, green, blue, yellow, purple, white
 * confirm = HMAC(confirmKey, "kv4p pair host confirm v1")[0:16]
 * </pre>
 */
public final class LinkPairing {
    public static final int PUB_LEN = 65;
    public static final int COMMIT_LEN = 32;
    public static final int CONFIRM_LEN = 16;
    public static final int COLOURS = 4;

    public static final int OP_COMMIT = 1;
    public static final int OP_REVEAL = 2;
    public static final int OP_CONFIRM = 3;
    public static final int OP_CANCEL = 4;
    public static final int REPLY_KEY = 1;
    public static final int REPLY_SHOWING = 2;
    public static final int REPLY_RESULT = 3;
    public static final int STATUS_OK = 0;
    public static final int STATUS_WINDOW_CLOSED = 1;
    public static final int STATUS_BUSY = 2;
    public static final int STATUS_BAD_REQUEST = 3;
    public static final int STATUS_REJECTED = 4;
    public static final int STATUS_BUTTON_REQUIRED = 5;
    public static final int STATUS_STORAGE_ERROR = 6;
    public static final int STATUS_TIMEOUT = 7;

    /**
     * Display colours for the four-step check, in protocol order. The radio shows
     * colour {@code c} on its RGB LED (if fitted) and blinks its built-in LED
     * {@code c + 1} times.
     */
    public static final int[] COLOUR_ARGB = {
        0xFFE53935, 0xFF43A047, 0xFF1E88E5, 0xFFFDD835, 0xFF8E24AA, 0xFFFAFAFA,
    };

    /** Whether text on this colour should be dark (yellow and white). */
    public static boolean isLightColour(int colour) {
        return colour == 3 || colour == 5;
    }

    private LinkPairing() {
    }

    /** One side's P-256 key pair for a single pairing attempt. */
    public static final class Ephemeral {
        final PrivateKey privateKey;
        public final byte[] publicKey;
        final ECParameterSpec params;

        Ephemeral(PrivateKey privateKey, byte[] publicKey, ECParameterSpec params) {
            this.privateKey = privateKey;
            this.publicKey = publicKey;
            this.params = params;
        }
    }

    public static final class Keys {
        public final byte[] linkKey;
        final byte[] sasKey;
        final byte[] confirmKey;

        Keys(byte[] okm) {
            linkKey = Arrays.copyOfRange(okm, 0, 32);
            sasKey = Arrays.copyOfRange(okm, 32, 64);
            confirmKey = Arrays.copyOfRange(okm, 64, 96);
        }

        public void destroy() {
            Arrays.fill(linkKey, (byte) 0);
            Arrays.fill(sasKey, (byte) 0);
            Arrays.fill(confirmKey, (byte) 0);
        }
    }

    public static Ephemeral generate() {
        try {
            KeyPairGenerator gen = KeyPairGenerator.getInstance("EC");
            gen.initialize(new ECGenParameterSpec("secp256r1"));
            KeyPair pair = gen.generateKeyPair();
            ECPublicKey pub = (ECPublicKey) pair.getPublic();
            return new Ephemeral(pair.getPrivate(), encode(pub.getW()), pub.getParams());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("P-256 unavailable", e);
        }
    }

    /** For tests: a fixed private scalar, with its known public key. */
    static Ephemeral fromScalar(byte[] scalar, byte[] publicKey) {
        try {
            ECParameterSpec params = generate().params;
            KeyFactory kf = KeyFactory.getInstance("EC");
            PrivateKey priv = kf.generatePrivate(new ECPrivateKeySpec(new BigInteger(1, scalar), params));
            return new Ephemeral(priv, publicKey.clone(), params);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("P-256 unavailable", e);
        }
    }

    public static byte[] commit(byte[] hostPub) {
        try {
            MessageDigest sha = MessageDigest.getInstance("SHA-256");
            sha.update("kv4p pair commit v1".getBytes(StandardCharsets.US_ASCII));
            sha.update(hostPub);
            return sha.digest();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    /** ECDH with the peer's 65-byte public key; null if it isn't a valid P-256 point. */
    public static byte[] sharedSecret(Ephemeral own, byte[] peerPub) {
        if (peerPub == null || peerPub.length != PUB_LEN || peerPub[0] != 0x04) {
            return null;
        }
        try {
            BigInteger x = new BigInteger(1, Arrays.copyOfRange(peerPub, 1, 33));
            BigInteger y = new BigInteger(1, Arrays.copyOfRange(peerPub, 33, 65));
            PublicKey peer = KeyFactory.getInstance("EC")
                .generatePublic(new ECPublicKeySpec(new ECPoint(x, y), own.params));
            KeyAgreement ka = KeyAgreement.getInstance("ECDH");
            ka.init(own.privateKey);
            ka.doPhase(peer, true);
            byte[] secret = ka.generateSecret();
            return secret.length == 32 ? secret : null;
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            return null;  // not on the curve, or otherwise invalid
        }
    }

    public static Keys deriveKeys(byte[] shared, byte[] hostPub, byte[] devicePub) {
        byte[] salt = new byte[2 * PUB_LEN];
        System.arraycopy(hostPub, 0, salt, 0, PUB_LEN);
        System.arraycopy(devicePub, 0, salt, PUB_LEN, PUB_LEN);
        byte[] okm = LinkCrypto.hkdfSha256(salt, shared, "kv4p pair v1".getBytes(StandardCharsets.US_ASCII), 96);
        Keys keys = new Keys(okm);
        Arrays.fill(okm, (byte) 0);
        return keys;
    }

    /** The four steps (colours 0..5, shown as 1..6 blinks) both the radio and the phone show. */
    public static int[] colours(Keys keys) {
        byte[] mac = LinkCrypto.hmacSha256(keys.sasKey, "kv4p pair sas v1".getBytes(StandardCharsets.US_ASCII));
        int n = (((mac[0] & 0xFF) << 8) | (mac[1] & 0xFF)) % 1296;
        return new int[] {(n / 216) % 6, (n / 36) % 6, (n / 6) % 6, n % 6};
    }

    public static byte[] hostConfirm(Keys keys) {
        return Arrays.copyOf(LinkCrypto.hmacSha256(keys.confirmKey,
            "kv4p pair host confirm v1".getBytes(StandardCharsets.US_ASCII)), CONFIRM_LEN);
    }

    static byte[] encode(ECPoint w) {
        byte[] out = new byte[PUB_LEN];
        out[0] = 0x04;
        put32(w.getAffineX(), out, 1);
        put32(w.getAffineY(), out, 33);
        return out;
    }

    private static void put32(BigInteger v, byte[] out, int offset) {
        byte[] b = v.toByteArray();  // may have a leading 0 or be shorter than 32
        int len = Math.min(b.length, 32);
        System.arraycopy(b, b.length - len, out, offset + 32 - len, len);
    }
}
