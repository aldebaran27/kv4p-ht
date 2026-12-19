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

import static com.vagell.kv4pht.crypto.LinkCryptoTest.hex;
import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;

import org.junit.Test;

/** Vectors from tools/crypto_vectors.py, also asserted by the firmware and iOS tests. */
public class LinkPairingTest {
    static final byte[] HOST_PUB = hex("04515c3d6eb9e396b904d3feca7f54fdcd0cc1e997bf375dca515ad0a6c3b4035f"
        + "4536be3a50f318fbf9a5475902a221502bef0d57e08c53b2cc0a56f17d9f9354");
    static final byte[] DEVICE_PUB = hex("041f140146bfb1b251f84f4ddbe0d4cdcfd77afd984a9520e35794021f8312bb9e"
        + "ec995a08b1fa7704df3dcc0b50a9665263fb7711f95f9f8a449c5096e47c892b");

    static byte[] seq(int from, int n) {
        byte[] b = new byte[n];
        for (int i = 0; i < n; i++) b[i] = (byte) (from + i);
        return b;
    }

    @Test
    public void matchesReferenceVectors() {
        assertArrayEquals(hex("2f87e1c6b62e5826ee072dab494ca9a2bd9bcb756f024e50b9b68a1bb46fe2eb"),
            LinkPairing.commit(HOST_PUB));
        LinkPairing.Ephemeral host = LinkPairing.fromScalar(seq(1, 32), HOST_PUB);
        LinkPairing.Ephemeral device = LinkPairing.fromScalar(seq(0x21, 32), DEVICE_PUB);
        byte[] shared = LinkPairing.sharedSecret(host, DEVICE_PUB);
        assertArrayEquals(hex("4fe243908f378aa1c2a69538822e6ed908c3225d8692575507c649901245150a"), shared);
        assertArrayEquals(shared, LinkPairing.sharedSecret(device, HOST_PUB));
        LinkPairing.Keys keys = LinkPairing.deriveKeys(shared, HOST_PUB, DEVICE_PUB);
        assertArrayEquals(hex("43f19392f87f9d306887c34fc492150f98556b8bcd304ddb54f4585be9c7f340"), keys.linkKey);
        assertArrayEquals(hex("43cbef0b056f1efba191f64826512e06ac9b4d8fabf22777e23001eee928c617"), keys.sasKey);
        assertArrayEquals(hex("e8f34a7f00f0ccfc5345791faf0d3676e8ba849647d55989fec05a23c1d219d1"), keys.confirmKey);
        assertArrayEquals(new int[] {4, 4, 4, 2}, LinkPairing.colours(keys));
        assertArrayEquals(hex("bf141484393e50ca4f22760fb0041525"), LinkPairing.hostConfirm(keys));
    }

    @Test
    public void generatedKeysAgree() {
        LinkPairing.Ephemeral a = LinkPairing.generate();
        LinkPairing.Ephemeral b = LinkPairing.generate();
        assertEquals(65, a.publicKey.length);
        assertEquals(0x04, a.publicKey[0]);
        byte[] s1 = LinkPairing.sharedSecret(a, b.publicKey);
        assertNotNull(s1);
        assertArrayEquals(s1, LinkPairing.sharedSecret(b, a.publicKey));
    }

    @Test
    public void invalidPointIsRefused() {
        LinkPairing.Ephemeral host = LinkPairing.fromScalar(seq(1, 32), HOST_PUB);
        byte[] bad = DEVICE_PUB.clone();
        bad[64] ^= 1;
        assertNull(LinkPairing.sharedSecret(host, bad));
        assertNull(LinkPairing.sharedSecret(host, new byte[10]));
    }
}
