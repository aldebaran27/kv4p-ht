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

package com.vagell.kv4pht.radio;

import android.util.Log;

import com.vagell.kv4pht.crypto.LinkCipher;
import com.vagell.kv4pht.crypto.LinkCrypto;
import com.vagell.kv4pht.crypto.SecretStore;

import java.nio.ByteBuffer;

/**
 * App side of the encrypted phone-to-radio link (firmware: linkSession.h).
 *
 * <p>After the radio's plaintext HELLO, if this phone holds a key for that radio
 * it runs the handshake and waits for the radio to re-send HELLO encrypted.
 * Once the connection is up it reconciles the radio's key with the settings:
 * a new key is created over USB when encryption is turned on, the "require on
 * Bluetooth" flag is kept in sync, and the key is cleared when encryption is
 * turned off. Keys are only ever sent over USB or an already-encrypted link.
 *
 * <p>All methods run on the service's main handler thread.
 */
final class LinkSecurityController {
    private static final String TAG = LinkSecurityController.class.getSimpleName();
    static final long HANDSHAKE_TIMEOUT_MS = 3000;
    private static final int LINK_HELLO_REPLY_LEN = 1 + LinkCrypto.HANDSHAKE_NONCE_LEN + LinkCrypto.CONFIRM_LEN;
    private static final int LINK_KEY_STATUS_LEN = 3;

    /** What the controller needs from the service. */
    interface Host {
        Protocol.Sender sender();
        Protocol.KissParser parser();
        boolean isUsbLink();
        /** Continue normal connection setup after HELLO (the rest of validateHello). */
        void proceedWithHello(int handshakeId, Protocol.Hello hello);
        /** Drop the connection and show {@code reason} on the connect screen. */
        void failLink(Problem reason);
        /** Show a non-fatal problem to the user. */
        void warnLink(Problem reason);
        void postDelayed(Runnable task, long delayMs);
        void cancel(Runnable task);
        void onLinkStateChanged();
    }

    enum Problem {
        /** The radio refuses plaintext over Bluetooth and this phone has no key for it. */
        ENCRYPTION_REQUIRED,
        /** This phone's key for the radio is wrong, or the radio did not answer. */
        KEY_MISMATCH,
        /** The radio could not store a new key. */
        KEY_SETUP_FAILED,
    }

    private static final class Handshake {
        final int handshakeId;
        final Protocol.Hello hello;
        final byte[] key;
        final byte[] hostNonce = LinkCrypto.randomBytes(LinkCrypto.HANDSHAKE_NONCE_LEN);

        Handshake(int handshakeId, Protocol.Hello hello, byte[] key) {
            this.handshakeId = handshakeId;
            this.hello = hello;
            this.key = key;
        }
    }

    private final SecretStore store;
    private final Host host;
    // Nothing is provisioned or cleared until the saved settings arrive: acting on
    // the defaults could wipe the radio's key if the radio connects first.
    private boolean settingsApplied = false;
    private boolean enabled = false;
    private boolean requireBluetooth = false;
    private boolean encrypted = false;
    private Handshake handshake;
    private String provisioningName;
    private byte[] provisioningKey;
    private String clearingName;
    private Protocol.Hello lastHello;
    private int lastHandshakeId;
    private final Runnable handshakeTimeout = this::onHandshakeTimeout;

    LinkSecurityController(SecretStore store, Host host) {
        this.store = store;
        this.host = host;
    }

    boolean isEncrypted() {
        return encrypted;
    }

    boolean isEnabled() {
        return enabled;
    }

    /** Applies the settings; reconciles the radio right away if it can. */
    void setSettings(boolean enabled, boolean requireBluetooth) {
        boolean changed = !settingsApplied
            || this.enabled != enabled || this.requireBluetooth != requireBluetooth;
        settingsApplied = true;
        this.enabled = enabled;
        this.requireBluetooth = requireBluetooth;
        if (changed && lastHello != null && handshake == null) {
            reconcile();
        }
    }

    /** Forget all session state (the transport closed). */
    void reset() {
        host.cancel(handshakeTimeout);
        handshake = null;
        provisioningName = null;
        provisioningKey = null;
        clearingName = null;
        lastHello = null;
        setCiphers(null);
    }

    /**
     * Called for every valid HELLO with a matching firmware version. Returns true
     * if the controller took over (handshake started, or the link cannot be used),
     * in which case the caller must not continue connection setup.
     */
    boolean onHello(int handshakeId, Protocol.Hello hello, boolean arrivedEncrypted) {
        lastHello = hello;
        lastHandshakeId = handshakeId;
        if (arrivedEncrypted && encrypted) {
            return false;
        }
        if (encrypted) {
            // A plaintext HELLO on an encrypted link: the radio restarted.
            Log.i(TAG, "Radio restarted; re-keying the link");
            setCiphers(null);
        }
        if (!hello.getVersion().isHasLinkCrypto()) {
            return false;
        }
        byte[] key = store.getLinkKey(hello.getName());
        if (key != null && hello.getVersion().isLinkKeySet()) {
            Protocol.Sender sender = host.sender();
            if (sender != null) {
                sender.setFlowControlWindow(hello.getVersion().getWindowSize());
                startHandshake(handshakeId, hello, key);
                return true;
            }
        }
        if (key != null) {
            // The radio has no key any more (it was cleared or the radio was reflashed).
            store.removeLinkKey(hello.getName());
        }
        if (hello.getDeviceState().getLastError() == Protocol.DEVICE_STATE_ERROR_LINK_ENCRYPTION_REQUIRED) {
            host.failLink(Problem.ENCRYPTION_REQUIRED);
            return true;
        }
        return false;
    }

    /** Called once the connection is fully up. */
    void onConnected() {
        if (handshake == null) {
            reconcile();
        }
    }

    void onLinkHelloReply(ByteBuffer buffer, int offset, int len) {
        Handshake h = handshake;
        if (h == null || len != LINK_HELLO_REPLY_LEN) {
            return;
        }
        handshake = null;
        host.cancel(handshakeTimeout);
        int status = buffer.get(offset) & 0xFF;
        if (status == LinkCrypto.STATUS_NO_KEY) {
            Log.i(TAG, "Radio reports no link key; continuing without encryption");
            store.removeLinkKey(h.hello.getName());
            host.proceedWithHello(h.handshakeId, h.hello);
            return;
        }
        if (status == LinkCrypto.STATUS_OK) {
            byte[] deviceNonce = bytes(buffer, offset + 1, LinkCrypto.HANDSHAKE_NONCE_LEN);
            byte[] confirm = bytes(buffer, offset + 1 + LinkCrypto.HANDSHAKE_NONCE_LEN, LinkCrypto.CONFIRM_LEN);
            LinkCrypto.SessionKeys keys = LinkCrypto.deriveSessionKeys(h.key, h.hostNonce, deviceNonce);
            boolean match = LinkCrypto.equal(confirm, LinkCrypto.deviceConfirm(keys));
            if (match) {
                setCiphers(new LinkCipher(keys.hostToDevice, keys.deviceToHost));
                keys.destroy();
                Log.i(TAG, "Link encrypted with " + h.hello.getName());
                // The radio now re-sends HELLO encrypted; setup continues from there.
                return;
            }
            keys.destroy();
        }
        onKeyRejected(h);
    }

    void onLinkKeyStatus(ByteBuffer buffer, int offset, int len) {
        if (len != LINK_KEY_STATUS_LEN) {
            return;
        }
        int status = buffer.get(offset) & 0xFF;
        boolean keySet = buffer.get(offset + 1) != 0;
        if (provisioningName != null) {
            String name = provisioningName;
            byte[] key = provisioningKey;
            provisioningName = null;
            provisioningKey = null;
            if (status == LinkCrypto.STATUS_OK && keySet && store.putLinkKey(name, key)) {
                Log.i(TAG, "Link key set on " + name + "; starting encryption");
                if (lastHello != null) {
                    startHandshake(lastHandshakeId, lastHello, key);
                }
            } else {
                Log.w(TAG, "Radio did not accept the link key: status=" + status);
                host.warnLink(Problem.KEY_SETUP_FAILED);
            }
        } else if (clearingName != null) {
            if (status == LinkCrypto.STATUS_OK && !keySet) {
                store.removeLinkKey(clearingName);
                Log.i(TAG, "Link key cleared on " + clearingName);
            }
            clearingName = null;
        }
        host.onLinkStateChanged();
    }

    private void startHandshake(int handshakeId, Protocol.Hello hello, byte[] key) {
        Protocol.Sender sender = host.sender();
        if (sender == null) {
            return;
        }
        // The handshake itself is always plaintext in both directions.
        setCiphers(null);
        handshake = new Handshake(handshakeId, hello, key);
        sender.sendLinkHello(handshake.hostNonce);
        host.postDelayed(handshakeTimeout, HANDSHAKE_TIMEOUT_MS);
    }

    private void onHandshakeTimeout() {
        Handshake h = handshake;
        if (h == null) {
            return;
        }
        handshake = null;
        Log.w(TAG, "Link handshake timed out");
        onKeyRejected(h);
    }

    private void onKeyRejected(Handshake h) {
        if (host.isUsbLink()) {
            // USB always accepts plaintext; reconcile() issues a fresh key if wanted.
            Log.w(TAG, "Link key rejected over USB; continuing without encryption");
            store.removeLinkKey(h.hello.getName());
            host.proceedWithHello(h.handshakeId, h.hello);
        } else {
            host.failLink(Problem.KEY_MISMATCH);
        }
    }

    // Brings the radio's key in line with the settings. Needs USB or an encrypted link.
    private void reconcile() {
        Protocol.Hello hello = lastHello;
        Protocol.Sender sender = host.sender();
        if (!settingsApplied || hello == null || sender == null || !hello.getVersion().isHasLinkCrypto()
                || provisioningName != null || clearingName != null) {
            return;
        }
        boolean trusted = encrypted || host.isUsbLink();
        String name = hello.getName();
        if (!trusted) {
            return;
        }
        if (enabled) {
            if (encrypted) {
                sender.sendSetLinkKey(LinkCrypto.KEY_OP_SET_FLAGS, flags(), null);
            } else {
                provisioningName = name;
                provisioningKey = LinkCrypto.randomBytes(LinkCrypto.KEY_LEN);
                sender.sendSetLinkKey(LinkCrypto.KEY_OP_SET, flags(), provisioningKey);
            }
        } else if (encrypted || hello.getVersion().isLinkKeySet()) {
            clearingName = name;
            sender.sendSetLinkKey(LinkCrypto.KEY_OP_CLEAR, 0, null);
        } else {
            store.removeLinkKey(name);
        }
    }

    private int flags() {
        return requireBluetooth ? LinkCrypto.KEY_FLAG_REQUIRE_BLUETOOTH : 0;
    }

    private void setCiphers(LinkCipher cipher) {
        Protocol.Sender sender = host.sender();
        if (sender != null) {
            sender.setLinkCipher(cipher);
        }
        Protocol.KissParser parser = host.parser();
        if (parser != null) {
            parser.setLinkCipher(cipher, true);
        }
        boolean nowEncrypted = cipher != null;
        if (encrypted != nowEncrypted) {
            encrypted = nowEncrypted;
            host.onLinkStateChanged();
        }
    }

    private static byte[] bytes(ByteBuffer buffer, int offset, int len) {
        byte[] out = new byte[len];
        for (int i = 0; i < len; i++) {
            out[i] = buffer.get(offset + i);
        }
        return out;
    }
}
