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

import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;

/**
 * Encrypts FreeDV 2400B digital voice: 7-byte Codec2 1300 frames, of which the
 * modem carries only the first 52 bits.
 *
 * <p>The modem has no spare capacity for an IV and no error correction, so this
 * uses a self-synchronizing cipher feedback: each frame's keystream is
 * {@code AES-256(voiceKey, "KV4Pv1" || 00 00 || previousCiphertextFrame || 00)}.
 * A receiver that joins late or drops a frame recovers after one frame (40 ms),
 * and a bit error garbles at most the next frame too. Each transmission starts
 * with one random frame so the first keystream is unpredictable; receivers mute
 * the first frame after a gap. There is no authentication: there is no room for
 * a tag in a 52-bit frame.
 */
public final class FreeDvCipher {
    public static final int FRAME_BYTES = 7;
    /** A gap longer than this between received frames starts a new transmission. */
    public static final long RX_GAP_MS = 250;

    private static final byte[] MASK = {(byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF,
        (byte) 0xFF, (byte) 0xFF, (byte) 0xF0};
    private static final byte[] LABEL = "KV4Pv1".getBytes(StandardCharsets.US_ASCII);

    private final Cipher aes;
    private final byte[] previous = new byte[FRAME_BYTES];
    private final byte[] block = new byte[16];
    private final byte[] keystream = new byte[16];
    private boolean havePrevious = false;
    private long lastRxMs = Long.MIN_VALUE;
    private long lastTxMs = Long.MIN_VALUE;

    public FreeDvCipher(AirCrypto.Keys keys) {
        try {
            aes = Cipher.getInstance("AES/ECB/NoPadding");
            aes.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(keys.voice, "AES"));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("AES unavailable", e);
        }
    }

    /** Starts a transmission; returns the random lead frame to send first. */
    public synchronized byte[] startTransmission() {
        return startTransmission(LinkCrypto.randomBytes(FRAME_BYTES));
    }

    synchronized byte[] startTransmission(byte[] lead) {
        lead = lead.clone();
        mask(lead);
        System.arraycopy(lead, 0, previous, 0, FRAME_BYTES);
        havePrevious = true;
        return lead;
    }

    /**
     * Returns a lead frame to send before the next voice frame when a new
     * transmission is starting (first call, or more than {@link #RX_GAP_MS}
     * since the previous frame), otherwise null.
     */
    public synchronized byte[] leadFrameIfNewTransmission(long nowMs) {
        boolean newTransmission = !havePrevious || lastTxMs == Long.MIN_VALUE || nowMs - lastTxMs > RX_GAP_MS;
        lastTxMs = nowMs;
        return newTransmission ? startTransmission() : null;
    }

    /** Encrypts one Codec2 frame in place. Call {@link #startTransmission()} first. */
    public synchronized void encrypt(byte[] frame) {
        if (!havePrevious) {
            startTransmission();
        }
        applyKeystream(frame);
        System.arraycopy(frame, 0, previous, 0, FRAME_BYTES);
    }

    /**
     * Decrypts one received frame in place. Returns false if the frame should be
     * muted (first frame of a transmission, or after a gap).
     */
    public synchronized boolean decrypt(byte[] frame, long nowMs) {
        mask(frame);
        boolean continuous = havePrevious && nowMs - lastRxMs <= RX_GAP_MS;
        byte[] ciphertext = frame.clone();
        if (continuous) {
            applyKeystream(frame);
        }
        System.arraycopy(ciphertext, 0, previous, 0, FRAME_BYTES);
        havePrevious = true;
        lastRxMs = nowMs;
        return continuous;
    }

    private void applyKeystream(byte[] frame) {
        System.arraycopy(LABEL, 0, block, 0, LABEL.length);
        block[6] = 0;
        block[7] = 0;
        System.arraycopy(previous, 0, block, 8, FRAME_BYTES);
        block[15] = 0;
        try {
            aes.doFinal(block, 0, 16, keystream, 0);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("AES failed", e);
        }
        for (int i = 0; i < FRAME_BYTES; i++) {
            frame[i] = (byte) ((frame[i] & MASK[i]) ^ (keystream[i] & MASK[i]));
        }
    }

    private static void mask(byte[] frame) {
        for (int i = 0; i < FRAME_BYTES; i++) {
            frame[i] &= MASK[i];
        }
    }
}
