/*
kv4p HT (see http://kv4p.com)
Copyright (C) 2026 Vance Vagell

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program. If not, see <http://www.gnu.org/licenses/>.
*/

package com.vagell.kv4pht.crypto;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Key schedule for the encrypted phone-to-radio link. Mirrors the firmware's
 * linkCrypto.h; tools/crypto_vectors.py is the shared reference.
 *
 * <pre>
 * keys    = HKDF-SHA256(ikm=linkKey, salt=hostNonce||deviceNonce, info="kv4p link v1", L=96)
 *           -> hostToDevice(32) | deviceToHost(32) | confirm(32)
 * confirm = HMAC-SHA256(confirmKey, "kv4p device confirm v1")[0:16]
 * </pre>
 */
public final class LinkCrypto {
    public static final int KEY_LEN = 32;
    public static final int HANDSHAKE_NONCE_LEN = 16;
    public static final int CONFIRM_LEN = 16;

    // COMMAND_LINK_HELLO status values.
    public static final int STATUS_OK = 0;
    public static final int STATUS_NO_KEY = 1;
    public static final int STATUS_REFUSED = 2;
    public static final int STATUS_STORAGE_ERROR = 3;

    // COMMAND_HOST_SET_LINK_KEY operations and flags.
    public static final int KEY_OP_CLEAR = 0;
    public static final int KEY_OP_SET = 1;
    public static final int KEY_OP_SET_FLAGS = 2;
    public static final int KEY_FLAG_REQUIRE_BLUETOOTH = 1;

    private static final byte[] LINK_INFO = "kv4p link v1".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] CONFIRM_LABEL = "kv4p device confirm v1".getBytes(StandardCharsets.US_ASCII);
    private static final SecureRandom RANDOM = new SecureRandom();

    private LinkCrypto() {
    }

    /** Per-session keys derived from the link key and both handshake nonces. */
    public static final class SessionKeys {
        public final byte[] hostToDevice;
        public final byte[] deviceToHost;
        public final byte[] confirm;

        SessionKeys(byte[] hostToDevice, byte[] deviceToHost, byte[] confirm) {
            this.hostToDevice = hostToDevice;
            this.deviceToHost = deviceToHost;
            this.confirm = confirm;
        }

        public void destroy() {
            Arrays.fill(hostToDevice, (byte) 0);
            Arrays.fill(deviceToHost, (byte) 0);
            Arrays.fill(confirm, (byte) 0);
        }
    }

    public static byte[] randomBytes(int len) {
        byte[] out = new byte[len];
        RANDOM.nextBytes(out);
        return out;
    }

    public static SessionKeys deriveSessionKeys(byte[] linkKey, byte[] hostNonce, byte[] deviceNonce) {
        requireLength(linkKey, KEY_LEN, "link key");
        requireLength(hostNonce, HANDSHAKE_NONCE_LEN, "host nonce");
        requireLength(deviceNonce, HANDSHAKE_NONCE_LEN, "device nonce");
        byte[] salt = new byte[2 * HANDSHAKE_NONCE_LEN];
        System.arraycopy(hostNonce, 0, salt, 0, HANDSHAKE_NONCE_LEN);
        System.arraycopy(deviceNonce, 0, salt, HANDSHAKE_NONCE_LEN, HANDSHAKE_NONCE_LEN);
        byte[] okm = hkdfSha256(salt, linkKey, LINK_INFO, 3 * KEY_LEN);
        SessionKeys keys = new SessionKeys(
            Arrays.copyOfRange(okm, 0, KEY_LEN),
            Arrays.copyOfRange(okm, KEY_LEN, 2 * KEY_LEN),
            Arrays.copyOfRange(okm, 2 * KEY_LEN, 3 * KEY_LEN));
        Arrays.fill(okm, (byte) 0);
        return keys;
    }

    public static byte[] deviceConfirm(SessionKeys keys) {
        return Arrays.copyOf(hmacSha256(keys.confirm, CONFIRM_LABEL), CONFIRM_LEN);
    }

    /** Constant-time comparison. */
    public static boolean equal(byte[] a, byte[] b) {
        return a != null && b != null && MessageDigest.isEqual(a, b);
    }

    /** RFC 5869 HKDF-SHA256. A null or empty salt means 32 zero bytes. */
    public static byte[] hkdfSha256(byte[] salt, byte[] ikm, byte[] info, int length) {
        if (salt == null || salt.length == 0) {
            salt = new byte[32];
        }
        byte[] prk = hmacSha256(salt, ikm);
        byte[] out = new byte[length];
        byte[] t = new byte[0];
        int done = 0;
        for (int counter = 1; done < length; counter++) {
            byte[] block = new byte[t.length + info.length + 1];
            System.arraycopy(t, 0, block, 0, t.length);
            System.arraycopy(info, 0, block, t.length, info.length);
            block[block.length - 1] = (byte) counter;
            t = hmacSha256(prk, block);
            int take = Math.min(t.length, length - done);
            System.arraycopy(t, 0, out, done, take);
            done += take;
        }
        Arrays.fill(prk, (byte) 0);
        return out;
    }

    public static byte[] hmacSha256(byte[] key, byte[]... parts) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            for (byte[] part : parts) {
                mac.update(part);
            }
            return mac.doFinal();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HMAC-SHA256 unavailable", e);
        }
    }

    static void requireLength(byte[] value, int len, String what) {
        if (value == null || value.length != len) {
            throw new IllegalArgumentException(what + " must be " + len + " bytes");
        }
    }
}
