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

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

/** Vectors come from tools/crypto_vectors.py and are shared with the firmware tests. */
public class LinkCryptoTest {

    static byte[] hex(String s) {
        byte[] out = new byte[s.length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) Integer.parseInt(s.substring(2 * i, 2 * i + 2), 16);
        }
        return out;
    }

    static byte[] sequence(int len, int start) {
        byte[] out = new byte[len];
        for (int i = 0; i < len; i++) {
            out[i] = (byte) (start + i);
        }
        return out;
    }

    private static final byte[] INNER = hex("00544553542d41583235");

    private static LinkCrypto.SessionKeys vectorKeys() {
        return LinkCrypto.deriveSessionKeys(sequence(32, 0x00), sequence(16, 0x40), sequence(16, 0x80));
    }

    @Test
    public void sessionKeysAndConfirmMatchReference() {
        LinkCrypto.SessionKeys keys = vectorKeys();
        assertArrayEquals(hex("21edefd79f81338c7d052008a335ff343e0a5ac3e3aa9f597c7a0788954c0340"), keys.hostToDevice);
        assertArrayEquals(hex("6c8af383c7b5b44a5b0f4d3bdee75b26016a5f561df649bcedee0b350ed2f078"), keys.deviceToHost);
        assertArrayEquals(hex("0ad9f8c62b08c384c71195e1fa918f23"), LinkCrypto.deviceConfirm(keys));
    }

    @Test
    public void hostSealMatchesReference() {
        LinkCrypto.SessionKeys keys = vectorKeys();
        LinkCipher host = new LinkCipher(keys.hostToDevice, keys.deviceToHost);
        assertArrayEquals(hex("01000000000000006a89392c8822da5fa9797c3923ce734bd49c4e672624c71fec1e"),
            host.seal(INNER, 0, INNER.length));
    }

    @Test
    public void hostOpensDeviceReferenceFrameOnce() {
        LinkCrypto.SessionKeys keys = vectorKeys();
        LinkCipher host = new LinkCipher(keys.hostToDevice, keys.deviceToHost);
        byte[] frame = hex("07000000000000001210c546cebf5c8bb73225708b986a747958263b279f407ec888");
        assertArrayEquals(INNER, host.open(frame, 0, frame.length));
        assertNull(host.open(frame, 0, frame.length));
    }

    @Test
    public void openHonorsOffsetAndRejectsEveryTamperedByte() {
        LinkCrypto.SessionKeys keys = vectorKeys();
        LinkCipher host = new LinkCipher(keys.hostToDevice, keys.deviceToHost);
        LinkCipher device = new LinkCipher(keys.deviceToHost, keys.hostToDevice);
        byte[] sealed = host.seal(INNER, 0, INNER.length);
        for (int i = 0; i < sealed.length; i++) {
            byte[] copy = sealed.clone();
            copy[i] ^= 1;
            assertNull(device.open(copy, 0, copy.length));
        }
        byte[] padded = new byte[sealed.length + 5];
        System.arraycopy(sealed, 0, padded, 3, sealed.length);
        assertArrayEquals(INNER, device.open(padded, 3, sealed.length));
        assertNull(device.open(new byte[LinkCipher.OVERHEAD - 1], 0, LinkCipher.OVERHEAD - 1));
    }

    @Test
    public void replayWindowAcceptsReorderingButNotDuplicates() {
        LinkCipher.ReplayWindow w = new LinkCipher.ReplayWindow();
        assertFalse(w.check(0));
        for (long s : new long[]{1, 3, 2, 10, 5, 4}) {
            assertTrue(w.check(s));
            w.accept(s);
            assertFalse(w.check(s));
        }
        assertTrue(w.check(9));
        w.accept(100);
        assertFalse(w.check(36));
        assertTrue(w.check(37));
        w.accept(1000);
        assertTrue(w.check(999));
        assertFalse(w.check(1000));
    }

    @Test
    public void outOfOrderDeliveryWithinWindowDecrypts() {
        LinkCrypto.SessionKeys keys = vectorKeys();
        LinkCipher host = new LinkCipher(keys.hostToDevice, keys.deviceToHost);
        LinkCipher device = new LinkCipher(keys.deviceToHost, keys.hostToDevice);
        byte[] first = host.seal(INNER, 0, INNER.length);
        byte[] second = host.seal(INNER, 0, INNER.length);
        assertNotNull(device.open(second, 0, second.length));
        assertNotNull(device.open(first, 0, first.length));
    }

    @Test
    public void hkdfMatchesRfc5869TestCase1() {
        byte[] okm = LinkCrypto.hkdfSha256(hex("000102030405060708090a0b0c"),
            hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"), hex("f0f1f2f3f4f5f6f7f8f9"), 42);
        assertArrayEquals(hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
            + "34007208d5b887185865"), okm);
    }

    @Test
    public void equalIsNullSafe() {
        assertTrue(LinkCrypto.equal(new byte[]{1, 2}, new byte[]{1, 2}));
        assertFalse(LinkCrypto.equal(new byte[]{1, 2}, new byte[]{1, 3}));
        assertFalse(LinkCrypto.equal(null, new byte[]{1}));
        assertEquals(16, LinkCrypto.randomBytes(16).length);
    }

    @Test(expected = IllegalArgumentException.class)
    public void wrongKeyLengthIsRejected() {
        new LinkCipher(new byte[16], new byte[32]);
    }
}
