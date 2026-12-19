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

import java.security.GeneralSecurityException;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * AES-256-GCM framing for one encrypted link session, matching the firmware's
 * LinkCipher: {@code seq(u64 LE) || ciphertext || tag(16)} with nonce
 * {@code 00000000 || seq(u64 LE)} and empty AAD. Each direction has its own key.
 */
public final class LinkCipher {
    public static final int SEQ_LEN = 8;
    public static final int TAG_LEN = 16;
    public static final int OVERHEAD = SEQ_LEN + TAG_LEN;

    private final SecretKeySpec txKey;
    private final SecretKeySpec rxKey;
    private long txSeq = 0;
    private final ReplayWindow rxWindow = new ReplayWindow();

    public LinkCipher(byte[] txKey, byte[] rxKey) {
        LinkCrypto.requireLength(txKey, LinkCrypto.KEY_LEN, "tx key");
        LinkCrypto.requireLength(rxKey, LinkCrypto.KEY_LEN, "rx key");
        this.txKey = new SecretKeySpec(txKey.clone(), "AES");
        this.rxKey = new SecretKeySpec(rxKey.clone(), "AES");
    }

    /** Encrypts {@code len} bytes of an inner frame. */
    public synchronized byte[] seal(byte[] plaintext, int offset, int len) {
        long seq = ++txSeq;
        byte[] out = new byte[len + OVERHEAD];
        putU64Le(out, 0, seq);
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, txKey, new GCMParameterSpec(TAG_LEN * 8, nonceFor(seq)));
            cipher.doFinal(plaintext, offset, len, out, SEQ_LEN);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("AES-GCM unavailable", e);
        }
        return out;
    }

    /**
     * Authenticates and decrypts {@code seq || ciphertext || tag}. Returns null if
     * the frame is malformed, replayed or forged.
     */
    public synchronized byte[] open(byte[] in, int offset, int len) {
        if (len < OVERHEAD) {
            return null;
        }
        long seq = getU64Le(in, offset);
        if (!rxWindow.check(seq)) {
            return null;
        }
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, rxKey, new GCMParameterSpec(TAG_LEN * 8, nonceFor(seq)));
            byte[] plaintext = cipher.doFinal(in, offset + SEQ_LEN, len - SEQ_LEN);
            rxWindow.accept(seq);
            return plaintext;
        } catch (AEADBadTagException e) {
            return null;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("AES-GCM unavailable", e);
        }
    }

    private static byte[] nonceFor(long seq) {
        byte[] nonce = new byte[12];
        putU64Le(nonce, 4, seq);
        return nonce;
    }

    static void putU64Le(byte[] b, int offset, long v) {
        for (int i = 0; i < 8; i++) {
            b[offset + i] = (byte) (v >>> (8 * i));
        }
    }

    static long getU64Le(byte[] b, int offset) {
        long v = 0;
        for (int i = 7; i >= 0; i--) {
            v = (v << 8) | (b[offset + i] & 0xFFL);
        }
        return v;
    }

    /**
     * Anti-replay window (RFC 4303 style), identical to the firmware's. Sequence
     * numbers start at 1 and are compared as unsigned.
     */
    static final class ReplayWindow {
        static final int WIDTH = 64;
        private long highest = 0;
        private long bitmap = 0;

        boolean check(long seq) {
            if (seq == 0) {
                return false;
            }
            if (Long.compareUnsigned(seq, highest) > 0) {
                return true;
            }
            long offset = highest - seq;
            if (Long.compareUnsigned(offset, WIDTH) >= 0) {
                return false;
            }
            return ((bitmap >>> offset) & 1) == 0;
        }

        void accept(long seq) {
            if (Long.compareUnsigned(seq, highest) > 0) {
                long shift = seq - highest;
                bitmap = Long.compareUnsigned(shift, WIDTH) >= 0 ? 0 : (bitmap << shift);
                bitmap |= 1;
                highest = seq;
            } else {
                bitmap |= 1L << (highest - seq);
            }
        }
    }
}
