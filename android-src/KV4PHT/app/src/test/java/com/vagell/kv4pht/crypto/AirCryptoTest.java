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

import static com.vagell.kv4pht.crypto.LinkCryptoTest.hex;
import static com.vagell.kv4pht.crypto.LinkCryptoTest.sequence;
import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.util.Base64;

import org.junit.Test;

public class AirCryptoTest {

    private static final String RAW_KEY_TEXT = "oKGio6SlpqeoqaqrrK2ur7CxsrO0tba3uLm6u7y9vr8";

    private static AirCrypto.Keys vectorKeys() {
        return new AirCrypto.Keys(sequence(32, 0xA0));
    }

    @Test
    public void subkeysAndFingerprintMatchReference() {
        AirCrypto.Keys keys = vectorKeys();
        assertArrayEquals(hex("7a1baccae40a00f3314021a3f7be00d57bb1998f6731538a46227521ab5e66e7"), keys.messageEnc);
        assertArrayEquals(hex("bf4267f0aac020d14d9fe3c81b6c11fb823a47ad290904a2d7c9f51e420412bd"), keys.messageMac);
        assertArrayEquals(hex("7b627abae08f8e9312ebb8eec8cda0e6b47401f6623eff95754d2bbfe9328642"), keys.voice);
        assertEquals("9636-5000", keys.fingerprint);
    }

    @Test
    public void generatedKeyTextIsUsedVerbatim() {
        assertArrayEquals(sequence(32, 0xA0), AirCrypto.deriveGroupKey(RAW_KEY_TEXT));
        assertArrayEquals(sequence(32, 0xA0), AirCrypto.deriveGroupKey("  " + RAW_KEY_TEXT + "\n"));
        String generated = AirCrypto.generateGroupKeyText();
        assertEquals(43, generated.length());
        assertArrayEquals(Base64.getUrlDecoder().decode(generated), AirCrypto.deriveGroupKey(generated));
    }

    @Test
    public void passphraseUsesPbkdf2() {
        assertArrayEquals(hex("8461ced0fac608e10675198faafc1aa687c130eabfabfacdfe668eafb6ec2b74"),
            AirCrypto.deriveGroupKey("correct horse battery staple"));
    }

    @Test(expected = IllegalArgumentException.class)
    public void emptySecretIsRejected() {
        AirCrypto.deriveGroupKey("   ");
    }

    @Test
    public void messageMatchesReference() {
        assertEquals("#E1AQIDBAUGBwgZQHgv3QjSULrPPEctZLbRwQ",
            AirCrypto.encryptMessage(vectorKeys(), "Meet at 5", sequence(8, 1)));
        assertEquals("Meet at 5", AirCrypto.decryptMessage(vectorKeys(), "#E1AQIDBAUGBwgZQHgv3QjSULrPPEctZLbRwQ"));
    }

    @Test
    public void maximumMessageFitsInAprs() {
        String text = "12345678901234567890123456789012";
        assertTrue(AirCrypto.fitsInMessage(text));
        String body = AirCrypto.encryptMessage(vectorKeys(), text);
        assertTrue(body.length() <= 67);
        assertFalse(body.contains("|") || body.contains("~") || body.contains("{"));
        assertEquals(text, AirCrypto.decryptMessage(vectorKeys(), body));
        assertFalse(AirCrypto.fitsInMessage(text + "3"));
        assertFalse(AirCrypto.fitsInMessage("éééééééééééééééééé"));  // 36 UTF-8 bytes
    }

    @Test(expected = IllegalArgumentException.class)
    public void tooLongMessageIsRejected() {
        AirCrypto.encryptMessage(vectorKeys(), "123456789012345678901234567890123");
    }

    @Test
    public void wrongKeyTamperingAndPlainTextAreNotDecrypted() {
        String body = AirCrypto.encryptMessage(vectorKeys(), "secret");
        assertNull(AirCrypto.decryptMessage(new AirCrypto.Keys(sequence(32, 0x10)), body));
        char[] chars = body.toCharArray();
        chars[5] = chars[5] == 'A' ? 'B' : 'A';
        assertNull(AirCrypto.decryptMessage(vectorKeys(), new String(chars)));
        assertNull(AirCrypto.decryptMessage(vectorKeys(), "hello there"));
        assertNull(AirCrypto.decryptMessage(vectorKeys(), "#E1!!notbase64"));
        assertNull(AirCrypto.decryptMessage(vectorKeys(), "#E1AAAA"));
        assertNull(AirCrypto.decryptMessage(null, body));
    }

    @Test
    public void sameTextEncryptsDifferentlyEachTime() {
        assertNotEquals(AirCrypto.encryptMessage(vectorKeys(), "hi"), AirCrypto.encryptMessage(vectorKeys(), "hi"));
    }
}
