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
import java.util.Arrays;
import java.util.Base64;
import java.util.Locale;
import java.util.regex.Pattern;

import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * On-air encryption for the digital modes: APRS text messages and FreeDV
 * digital voice. Analog FM voice cannot be encrypted this way.
 *
 * <p>Everyone in a group shares one 256-bit group key, entered either as a
 * generated base64url key or as a passphrase. tools/crypto_vectors.py is the
 * reference.
 *
 * <pre>
 * group   = base64url(32 bytes) as given, else
 *           PBKDF2-HMAC-SHA256(passphrase, "kv4p-air-v1", 600000, 32)
 * enc|mac = HKDF-SHA256(group, info="kv4p air msg v1", L=64)
 * voice   = HKDF-SHA256(group, info="kv4p air voice v1", L=32)
 * message = "#E1" + base64url(nonce8 || AES-256-CTR(enc, nonce8||0^8)
 *           || HMAC-SHA256(mac, "kv4p air msg v1"||nonce8||ct)[0:8])
 * </pre>
 *
 * <p>APRS limits message text to 67 characters, so the plaintext is limited to
 * {@link #MAX_MESSAGE_BYTES} UTF-8 bytes and the tag is truncated to 64 bits.
 */
public final class AirCrypto {
    public static final String MESSAGE_PREFIX = "#E1";
    public static final int MAX_MESSAGE_BYTES = 32;
    public static final int PBKDF2_ITERATIONS = 600_000;

    private static final int MSG_NONCE_LEN = 8;
    private static final int MSG_TAG_LEN = 8;
    private static final byte[] PBKDF2_SALT = "kv4p-air-v1".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] MSG_INFO = "kv4p air msg v1".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] VOICE_INFO = "kv4p air voice v1".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] FINGERPRINT_LABEL = "kv4p key fingerprint".getBytes(StandardCharsets.US_ASCII);
    private static final Pattern RAW_KEY = Pattern.compile("[A-Za-z0-9_-]{43}");

    private AirCrypto() {
    }

    /** Keys derived from a group key. */
    public static final class Keys {
        final byte[] messageEnc;
        final byte[] messageMac;
        final byte[] voice;
        public final String fingerprint;

        public Keys(byte[] groupKey) {
            CryptoUtil.requireLength(groupKey, CryptoUtil.KEY_LEN, "group key");
            byte[] msg = CryptoUtil.hkdfSha256(null, groupKey, MSG_INFO, 64);
            messageEnc = Arrays.copyOfRange(msg, 0, 32);
            messageMac = Arrays.copyOfRange(msg, 32, 64);
            Arrays.fill(msg, (byte) 0);
            voice = CryptoUtil.hkdfSha256(null, groupKey, VOICE_INFO, 32);
            fingerprint = fingerprint(groupKey);
        }
    }

    /** A new random group key, as text to share with the group. */
    public static String generateGroupKeyText() {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(CryptoUtil.randomBytes(CryptoUtil.KEY_LEN));
    }

    /**
     * Turns what the user typed into a 32-byte group key. A generated key is used
     * as is; anything else is treated as a passphrase (slow: run off the UI thread).
     */
    public static byte[] deriveGroupKey(String secret) {
        String trimmed = secret == null ? "" : secret.trim();
        if (trimmed.isEmpty()) {
            throw new IllegalArgumentException("Group key is empty");
        }
        if (RAW_KEY.matcher(trimmed).matches()) {
            return Base64.getUrlDecoder().decode(trimmed);
        }
        char[] chars = trimmed.toCharArray();
        PBEKeySpec spec = new PBEKeySpec(chars, PBKDF2_SALT, PBKDF2_ITERATIONS, 256);
        try {
            return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("PBKDF2 unavailable", e);
        } finally {
            spec.clearPassword();
            Arrays.fill(chars, '\0');
        }
    }

    /** Short code group members can read aloud to confirm they share a key, e.g. "9636-5000". */
    public static String fingerprint(byte[] key) {
        byte[] mac = CryptoUtil.hmacSha256(key, FINGERPRINT_LABEL);
        String hex = String.format(Locale.US, "%02X%02X%02X%02X", mac[0], mac[1], mac[2], mac[3]);
        return hex.substring(0, 4) + "-" + hex.substring(4);
    }

    public static boolean fitsInMessage(String text) {
        return text != null && text.getBytes(StandardCharsets.UTF_8).length <= MAX_MESSAGE_BYTES;
    }

    public static boolean isEncryptedMessage(String body) {
        return body != null && body.startsWith(MESSAGE_PREFIX);
    }

    public static String encryptMessage(Keys keys, String text) {
        return encryptMessage(keys, text, CryptoUtil.randomBytes(MSG_NONCE_LEN));
    }

    static String encryptMessage(Keys keys, String text, byte[] nonce) {
        byte[] pt = text.getBytes(StandardCharsets.UTF_8);
        if (pt.length > MAX_MESSAGE_BYTES) {
            throw new IllegalArgumentException("Encrypted messages are limited to " + MAX_MESSAGE_BYTES + " bytes");
        }
        byte[] ct = ctr(keys.messageEnc, nonce, pt);
        byte[] tag = Arrays.copyOf(CryptoUtil.hmacSha256(keys.messageMac, MSG_INFO, nonce, ct), MSG_TAG_LEN);
        byte[] blob = new byte[MSG_NONCE_LEN + ct.length + MSG_TAG_LEN];
        System.arraycopy(nonce, 0, blob, 0, MSG_NONCE_LEN);
        System.arraycopy(ct, 0, blob, MSG_NONCE_LEN, ct.length);
        System.arraycopy(tag, 0, blob, MSG_NONCE_LEN + ct.length, MSG_TAG_LEN);
        return MESSAGE_PREFIX + Base64.getUrlEncoder().withoutPadding().encodeToString(blob);
    }

    /** Returns the plaintext, or null if this is not a message our key can authenticate. */
    public static String decryptMessage(Keys keys, String body) {
        if (keys == null || !isEncryptedMessage(body)) {
            return null;
        }
        byte[] blob;
        try {
            blob = Base64.getUrlDecoder().decode(body.substring(MESSAGE_PREFIX.length()).trim());
        } catch (IllegalArgumentException e) {
            return null;
        }
        if (blob.length < MSG_NONCE_LEN + MSG_TAG_LEN) {
            return null;
        }
        byte[] nonce = Arrays.copyOfRange(blob, 0, MSG_NONCE_LEN);
        byte[] ct = Arrays.copyOfRange(blob, MSG_NONCE_LEN, blob.length - MSG_TAG_LEN);
        byte[] tag = Arrays.copyOfRange(blob, blob.length - MSG_TAG_LEN, blob.length);
        byte[] expected = Arrays.copyOf(CryptoUtil.hmacSha256(keys.messageMac, MSG_INFO, nonce, ct), MSG_TAG_LEN);
        if (!CryptoUtil.equal(tag, expected)) {
            return null;
        }
        return new String(ctr(keys.messageEnc, nonce, ct), StandardCharsets.UTF_8);
    }

    private static byte[] ctr(byte[] key, byte[] nonce, byte[] data) {
        byte[] iv = new byte[16];
        System.arraycopy(nonce, 0, iv, 0, MSG_NONCE_LEN);
        try {
            Cipher cipher = Cipher.getInstance("AES/CTR/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new IvParameterSpec(iv));
            return cipher.doFinal(data);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("AES-CTR unavailable", e);
        }
    }
}
