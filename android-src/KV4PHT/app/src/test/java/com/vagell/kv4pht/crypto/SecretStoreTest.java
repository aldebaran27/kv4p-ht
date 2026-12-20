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
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import android.content.Context;
import android.content.SharedPreferences;

import java.security.GeneralSecurityException;

import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.annotation.Config;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 28)
public class SecretStoreTest {

    /** Reversible stand-in for the Keystore wrapper, which Robolectric does not provide. */
    private static final class FlipWrapper implements SecretStore.Wrapper {
        boolean broken = false;

        @Override
        public byte[] wrap(byte[] plaintext) {
            byte[] out = plaintext.clone();
            for (int i = 0; i < out.length; i++) out[i] ^= (byte) 0x5A;
            return out;
        }

        @Override
        public byte[] unwrap(byte[] wrapped) throws GeneralSecurityException {
            if (broken) throw new GeneralSecurityException("key lost");
            return wrap(wrapped);
        }
    }

    private SharedPreferences prefs;
    private FlipWrapper wrapper;
    private SecretStore store;

    @Before
    public void setUp() {
        prefs = RuntimeEnvironment.getApplication()
            .getSharedPreferences(SecretStore.PREFS_NAME, Context.MODE_PRIVATE);
        prefs.edit().clear().commit();
        wrapper = new FlipWrapper();
        store = new SecretStore(prefs, wrapper);
    }

    @Test
    public void linkKeysAreStoredPerRadioAndWrapped() {
        byte[] a = LinkCrypto.randomBytes(32);
        byte[] b = LinkCrypto.randomBytes(32);
        assertTrue(store.putLinkKey("kv4p-vhf-AAAAAA", a));
        assertTrue(store.putLinkKey("kv4p-uhf-BBBBBB", b));
        assertArrayEquals(a, store.getLinkKey("kv4p-vhf-AAAAAA"));
        assertArrayEquals(b, store.getLinkKey("kv4p-uhf-BBBBBB"));
        assertNull(store.getLinkKey("kv4p-vhf-CCCCCC"));
        String raw = prefs.getString("link:kv4p-vhf-AAAAAA", "");
        assertFalse(raw.contains(android.util.Base64.encodeToString(a, android.util.Base64.NO_WRAP)));
        store.removeLinkKey("kv4p-vhf-AAAAAA");
        assertNull(store.getLinkKey("kv4p-vhf-AAAAAA"));
    }

    @Test
    public void groupKeyRoundTripsAndRemoves() {
        byte[] k = LinkCrypto.randomBytes(32);
        assertTrue(store.putGroupKey(k));
        assertArrayEquals(k, store.getGroupKey());
        store.removeGroupKey();
        assertNull(store.getGroupKey());
    }

    @Test
    public void wrongLengthsAndNullNamesAreRejected() {
        assertFalse(store.putGroupKey(new byte[16]));
        assertFalse(store.putLinkKey(null, new byte[32]));
        assertNull(store.getLinkKey(null));
    }

    @Test
    public void unreadableSecretIsDiscarded() {
        assertTrue(store.putGroupKey(LinkCrypto.randomBytes(32)));
        wrapper.broken = true;
        assertNull(store.getGroupKey());
        wrapper.broken = false;
        assertNull(store.getGroupKey());
    }
}
