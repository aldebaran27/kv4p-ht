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

import static com.vagell.kv4pht.crypto.CryptoTestUtil.hex;
import static com.vagell.kv4pht.crypto.CryptoTestUtil.sequence;
import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.util.Arrays;

import org.junit.Test;

public class FreeDvCipherTest {

    private static final byte[] FRAME = hex("123456789abcd0");
    private static final byte[] LEAD = hex("01020304050670");

    private static FreeDvCipher cipher() {
        return new FreeDvCipher(new AirCrypto.Keys(sequence(32, 0xA0)));
    }

    @Test
    public void ciphertextMatchesReference() {
        FreeDvCipher tx = cipher();
        tx.startTransmission(LEAD);
        byte[] c1 = FRAME.clone();
        tx.encrypt(c1);
        byte[] c2 = FRAME.clone();
        tx.encrypt(c2);
        assertArrayEquals(hex("5043af84377970"), c1);
        assertArrayEquals(hex("282cffaf14f440"), c2);
    }

    @Test
    public void receiverMutesLeadThenDecrypts() {
        FreeDvCipher tx = cipher();
        FreeDvCipher rx = cipher();
        byte[] lead = tx.startTransmission();
        assertEquals(0, lead[6] & 0x0F);
        assertFalse(rx.decrypt(lead.clone(), 1000));
        for (int i = 0; i < 20; i++) {
            byte[] frame = FRAME.clone();
            frame[0] = (byte) i;
            byte[] onAir = frame.clone();
            tx.encrypt(onAir);
            assertNotEquals(Arrays.toString(frame), Arrays.toString(onAir));
            assertTrue(rx.decrypt(onAir, 1040 + 40L * i));
            assertArrayEquals(frame, onAir);
        }
    }

    @Test
    public void lostFrameCostsOnlyTheNextFrame() {
        FreeDvCipher tx = cipher();
        FreeDvCipher rx = cipher();
        long t = 0;
        rx.decrypt(tx.startTransmission(), t);
        byte[][] sent = new byte[6][];
        for (int i = 0; i < sent.length; i++) {
            sent[i] = FRAME.clone();
            tx.encrypt(sent[i]);
        }
        rx.decrypt(sent[0].clone(), t += 40);
        // sent[1] is lost on air.
        byte[] afterLoss = sent[2].clone();
        rx.decrypt(afterLoss, t += 80);
        assertNotEquals(Arrays.toString(FRAME), Arrays.toString(afterLoss));
        for (int i = 3; i < sent.length; i++) {
            byte[] f = sent[i].clone();
            assertTrue(rx.decrypt(f, t += 40));
            assertArrayEquals(FRAME, f);
        }
    }

    @Test
    public void gapStartsNewTransmission() {
        FreeDvCipher tx = cipher();
        FreeDvCipher rx = cipher();
        rx.decrypt(tx.startTransmission(), 0);
        byte[] f = FRAME.clone();
        tx.encrypt(f);
        assertTrue(rx.decrypt(f, 40));
        byte[] lead2 = tx.startTransmission();
        assertFalse(rx.decrypt(lead2, 40 + FreeDvCipher.RX_GAP_MS + 1));
        byte[] g = FRAME.clone();
        tx.encrypt(g);
        assertTrue(rx.decrypt(g, 40 + FreeDvCipher.RX_GAP_MS + 41));
        assertArrayEquals(FRAME, g);
    }

    @Test
    public void leadFrameIsSentAtTheStartOfEachTransmission() {
        FreeDvCipher tx = cipher();
        FreeDvCipher rx = cipher();
        long t = 5000;
        for (int over = 0; over < 2; over++) {
            byte[] lead = tx.leadFrameIfNewTransmission(t);
            assertFalse(rx.decrypt(lead, t));
            for (int i = 0; i < 5; i++) {
                t += 40;
                assertNull(tx.leadFrameIfNewTransmission(t));
                byte[] f = FRAME.clone();
                tx.encrypt(f);
                assertTrue(rx.decrypt(f, t));
                assertArrayEquals(FRAME, f);
            }
            t += 2000;  // un-key, then key up again
        }
    }

    @Test
    public void spareBitsAreNeverTransmitted() {
        FreeDvCipher tx = cipher();
        tx.startTransmission();
        byte[] f = hex("ffffffffffffff");
        tx.encrypt(f);
        assertEquals(0, f[6] & 0x0F);
    }
}
