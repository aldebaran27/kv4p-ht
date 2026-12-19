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

import android.content.Context;
import android.content.SharedPreferences;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import android.util.Log;

import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.util.Arrays;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * Stores the per-radio link keys and the on-air group key. Each secret is
 * encrypted with a non-exportable AES key held in the Android Keystore before
 * it is written to private SharedPreferences, and the preferences file is
 * excluded from backups (see res/xml/backup_rules.xml).
 */
public final class SecretStore {
    private static final String TAG = SecretStore.class.getSimpleName();
    static final String PREFS_NAME = "kv4p_secrets";
    private static final String LINK_PREFIX = "link:";
    private static final String GROUP_KEY = "air_group_key";

    /** Encrypts secrets at rest. */
    public interface Wrapper {
        byte[] wrap(byte[] plaintext) throws GeneralSecurityException;
        byte[] unwrap(byte[] wrapped) throws GeneralSecurityException;
    }

    private final SharedPreferences prefs;
    private final Wrapper wrapper;

    public SecretStore(Context context) {
        this(context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE), new KeystoreWrapper());
    }

    public SecretStore(SharedPreferences prefs, Wrapper wrapper) {
        this.prefs = prefs;
        this.wrapper = wrapper;
    }

    /** The link key shared with the radio named {@code deviceName}, or null. */
    public byte[] getLinkKey(String deviceName) {
        return deviceName == null ? null : get(LINK_PREFIX + deviceName);
    }

    public boolean putLinkKey(String deviceName, byte[] key) {
        return deviceName != null && put(LINK_PREFIX + deviceName, key);
    }

    public void removeLinkKey(String deviceName) {
        if (deviceName != null) {
            prefs.edit().remove(LINK_PREFIX + deviceName).apply();
        }
    }

    public byte[] getGroupKey() {
        return get(GROUP_KEY);
    }

    public boolean putGroupKey(byte[] key) {
        return put(GROUP_KEY, key);
    }

    public void removeGroupKey() {
        prefs.edit().remove(GROUP_KEY).apply();
    }

    private byte[] get(String name) {
        String stored = prefs.getString(name, null);
        if (stored == null) {
            return null;
        }
        try {
            byte[] key = wrapper.unwrap(Base64.decode(stored, Base64.NO_WRAP));
            return key.length == LinkCrypto.KEY_LEN ? key : null;
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            // The Keystore key can be lost (for example after a lock-screen reset).
            Log.w(TAG, "Discarding unreadable secret " + name, e);
            prefs.edit().remove(name).apply();
            return null;
        }
    }

    private boolean put(String name, byte[] key) {
        if (key == null || key.length != LinkCrypto.KEY_LEN) {
            return false;
        }
        try {
            String encoded = Base64.encodeToString(wrapper.wrap(key), Base64.NO_WRAP);
            return prefs.edit().putString(name, encoded).commit();
        } catch (GeneralSecurityException e) {
            Log.e(TAG, "Unable to store secret " + name, e);
            return false;
        }
    }

    /** AES-256-GCM with a key that never leaves the Android Keystore. */
    static final class KeystoreWrapper implements Wrapper {
        private static final String ALIAS = "kv4p_secret_wrap";
        private static final int IV_LEN = 12;

        private SecretKey key() throws GeneralSecurityException {
            try {
                KeyStore keyStore = KeyStore.getInstance("AndroidKeyStore");
                keyStore.load(null);
                if (keyStore.getKey(ALIAS, null) instanceof SecretKey) {
                    return (SecretKey) keyStore.getKey(ALIAS, null);
                }
                KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
                generator.init(new KeyGenParameterSpec.Builder(ALIAS,
                        KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(256)
                    .build());
                return generator.generateKey();
            } catch (java.io.IOException e) {
                throw new GeneralSecurityException("Android Keystore unavailable", e);
            }
        }

        @Override
        public byte[] wrap(byte[] plaintext) throws GeneralSecurityException {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, key());
            byte[] iv = cipher.getIV();
            byte[] ct = cipher.doFinal(plaintext);
            byte[] out = Arrays.copyOf(iv, iv.length + ct.length);
            System.arraycopy(ct, 0, out, iv.length, ct.length);
            return out;
        }

        @Override
        public byte[] unwrap(byte[] wrapped) throws GeneralSecurityException {
            if (wrapped.length <= IV_LEN) {
                throw new GeneralSecurityException("Wrapped secret too short");
            }
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, key(), new GCMParameterSpec(128, wrapped, 0, IV_LEN));
            return cipher.doFinal(wrapped, IV_LEN, wrapped.length - IV_LEN);
        }
    }
}
