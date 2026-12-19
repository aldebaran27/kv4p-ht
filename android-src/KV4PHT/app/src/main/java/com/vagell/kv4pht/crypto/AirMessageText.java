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

/**
 * Turns stored APRS message bodies into display text. Encrypted messages are
 * stored as received (ciphertext) and decrypted only for display, so changing
 * or removing the group key never rewrites message history.
 */
public final class AirMessageText {
    public static final String LOCK = "\uD83D\uDD12 ";

    private static volatile AirCrypto.Keys keys;
    private static volatile String undecryptableLabel = "(encrypted message)";

    private AirMessageText() {
    }

    /** The group keys used to read messages, or null to show them as encrypted. */
    public static void setKeys(AirCrypto.Keys newKeys) {
        keys = newKeys;
    }

    public static void setUndecryptableLabel(String label) {
        if (label != null) {
            undecryptableLabel = label;
        }
    }

    public static String display(String body) {
        if (!AirCrypto.isEncryptedMessage(body)) {
            return body;
        }
        String plaintext = AirCrypto.decryptMessage(keys, body);
        return LOCK + (plaintext != null ? plaintext : undecryptableLabel);
    }
}
