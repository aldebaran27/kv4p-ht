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
import com.vagell.kv4pht.crypto.LinkPairing;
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
        /** Bluetooth pairing progress, for the UI. */
        void onPairing(PairingUpdate update);
        /** Pairing set a key, so "Encrypt radio link" is now on; persist that setting. */
        void linkEncryptionEnabledByPairing();
    }

    /** What the pairing UI should show next. */
    static final class PairingUpdate {
        enum Kind {
            /** The radio needs pairing before this phone can use it: ask the user. */
            OFFER,
            /** Talking to the radio; nothing to show yet. */
            STARTED,
            /** Show these colours and ask whether the radio's LED shows the same. */
            SHOW_COLOURS,
            /** The colours matched but the radio wants its button pressed first. */
            NEEDS_BUTTON,
            PAIRED,
            FAILED,
        }

        final Kind kind;
        final int[] colours;
        final boolean needsButton;
        final Problem problem;

        PairingUpdate(Kind kind, int[] colours, boolean needsButton, Problem problem) {
            this.kind = kind;
            this.colours = colours;
            this.needsButton = needsButton;
            this.problem = problem;
        }
    }

    enum Problem {
        /** The radio refuses plaintext over Bluetooth and this phone has no key for it. */
        ENCRYPTION_REQUIRED,
        /** This phone's key for the radio is wrong, or the radio did not answer. */
        KEY_MISMATCH,
        /** The radio could not store a new key. */
        KEY_SETUP_FAILED,
        /** The radio isn't accepting pairing right now (power-cycle it, or hold its button). */
        PAIR_WINDOW_CLOSED,
        /** The radio didn't answer a pairing request (its firmware may be too old). */
        PAIR_UNSUPPORTED,
        /** The radio refused the pairing, or the user said the colours didn't match. */
        PAIR_FAILED,
        /** Pairing took too long. */
        PAIR_TIMEOUT,
        /** Another phone is pairing with the radio. */
        PAIR_BUSY,
    }

    private static final long PAIR_REPLY_TIMEOUT_MS = 5000;
    private static final long PAIR_CONFIRM_TIMEOUT_MS = 85000;

    private enum PairStage { COMMITTED, REVEALED, SHOWING, CONFIRMING }

    private static final class Pairing {
        final LinkPairing.Ephemeral ephemeral = LinkPairing.generate();
        PairStage stage = PairStage.COMMITTED;
        byte[] devicePub;
        LinkPairing.Keys keys;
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
    private final Runnable pairingTimeout = this::onPairingTimeout;
    private Pairing pairing;
    /** Set while a radio that needs pairing is waiting for the user to decide. */
    private Problem pendingPairOffer;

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
        host.cancel(pairingTimeout);
        handshake = null;
        clearPairing();
        pendingPairOffer = null;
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
            // Keep the connection and offer to pair over Bluetooth instead of giving up.
            offerPairing(Problem.ENCRYPTION_REQUIRED);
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
            offerPairing(Problem.KEY_MISMATCH);
        }
    }

    // ---- Bluetooth pairing (see crypto/LinkPairing.java and the firmware's linkPairing.h) ----

    boolean isPairing() {
        return pairing != null;
    }

    private void offerPairing(Problem reason) {
        pendingPairOffer = reason;
        host.onPairing(new PairingUpdate(PairingUpdate.Kind.OFFER, null, false, reason));
    }

    /** The user declined the offer to pair: give up on this radio, as before pairing existed. */
    void declinePairing() {
        Problem reason = pendingPairOffer;
        pendingPairOffer = null;
        cancelPairing();
        if (reason != null) {
            host.failLink(reason);  // the radio can't be used without pairing
        }
    }

    /** Starts pairing with the connected radio. The radio must be in its pairing window. */
    void startPairing() {
        Protocol.Sender sender = host.sender();
        Protocol.Hello hello = lastHello;
        if (sender == null || hello == null || !hello.getVersion().isHasLinkCrypto()) {
            failPairing(Problem.PAIR_UNSUPPORTED);
            return;
        }
        host.cancel(handshakeTimeout);
        handshake = null;
        if (pairing != null) {
            sender.sendPair(new byte[] {(byte) LinkPairing.OP_CANCEL});
        }
        pairing = new Pairing();
        byte[] commit = LinkPairing.commit(pairing.ephemeral.publicKey);
        byte[] payload = new byte[1 + commit.length];
        payload[0] = (byte) LinkPairing.OP_COMMIT;
        System.arraycopy(commit, 0, payload, 1, commit.length);
        sender.setFlowControlWindow(hello.getVersion().getWindowSize());
        sender.sendPair(payload);
        host.cancel(pairingTimeout);
        host.postDelayed(pairingTimeout, PAIR_REPLY_TIMEOUT_MS);
        host.onPairing(new PairingUpdate(PairingUpdate.Kind.STARTED, null, false, null));
    }

    /** The user says the radio's LED shows the same colours. */
    void confirmPairing() {
        Pairing p = pairing;
        Protocol.Sender sender = host.sender();
        if (p == null || p.keys == null || sender == null) {
            return;
        }
        p.stage = PairStage.CONFIRMING;
        byte[] mac = LinkPairing.hostConfirm(p.keys);
        byte[] payload = new byte[1 + mac.length];
        payload[0] = (byte) LinkPairing.OP_CONFIRM;
        System.arraycopy(mac, 0, payload, 1, mac.length);
        sender.sendPair(payload);
    }

    /** The user says the colours differ, or closed the pairing dialog. */
    void cancelPairing() {
        Protocol.Sender sender = host.sender();
        if (pairing != null && sender != null) {
            sender.sendPair(new byte[] {(byte) LinkPairing.OP_CANCEL});
        }
        clearPairing();
    }

    void onPairReply(ByteBuffer buffer, int offset, int len) {
        Pairing p = pairing;
        Protocol.Sender sender = host.sender();
        if (p == null || sender == null || len < 2) {
            return;
        }
        int op = buffer.get(offset) & 0xFF;
        int status = buffer.get(offset + 1) & 0xFF;
        if (op == LinkPairing.REPLY_KEY && p.stage == PairStage.COMMITTED) {
            if (status != LinkPairing.STATUS_OK || len != 2 + LinkPairing.PUB_LEN) {
                failPairing(pairProblem(status));
                return;
            }
            p.devicePub = bytes(buffer, offset + 2, LinkPairing.PUB_LEN);
            p.stage = PairStage.REVEALED;
            byte[] payload = new byte[1 + LinkPairing.PUB_LEN];
            payload[0] = (byte) LinkPairing.OP_REVEAL;
            System.arraycopy(p.ephemeral.publicKey, 0, payload, 1, LinkPairing.PUB_LEN);
            sender.sendPair(payload);
            host.cancel(pairingTimeout);
            host.postDelayed(pairingTimeout, PAIR_REPLY_TIMEOUT_MS);
        } else if (op == LinkPairing.REPLY_SHOWING && p.stage == PairStage.REVEALED) {
            byte[] shared = status == LinkPairing.STATUS_OK && len == 3
                ? LinkPairing.sharedSecret(p.ephemeral, p.devicePub) : null;
            if (shared == null) {
                failPairing(pairProblem(status == LinkPairing.STATUS_OK ? LinkPairing.STATUS_BAD_REQUEST : status));
                return;
            }
            p.keys = LinkPairing.deriveKeys(shared, p.ephemeral.publicKey, p.devicePub);
            java.util.Arrays.fill(shared, (byte) 0);
            p.stage = PairStage.SHOWING;
            boolean needsButton = buffer.get(offset + 2) != 0;
            host.cancel(pairingTimeout);
            host.postDelayed(pairingTimeout, PAIR_CONFIRM_TIMEOUT_MS);
            host.onPairing(new PairingUpdate(PairingUpdate.Kind.SHOW_COLOURS,
                LinkPairing.colours(p.keys), needsButton, null));
        } else if (op == LinkPairing.REPLY_RESULT && p.keys != null) {
            if (status == LinkPairing.STATUS_BUTTON_REQUIRED) {
                p.stage = PairStage.SHOWING;
                host.onPairing(new PairingUpdate(PairingUpdate.Kind.NEEDS_BUTTON,
                    LinkPairing.colours(p.keys), true, null));
                return;
            }
            if (status != LinkPairing.STATUS_OK || p.stage != PairStage.CONFIRMING) {
                failPairing(pairProblem(status));
                return;
            }
            Protocol.Hello hello = lastHello;
            byte[] key = p.keys.linkKey.clone();
            clearPairing();
            if (hello == null || !store.putLinkKey(hello.getName(), key)) {
                failPairing(Problem.KEY_SETUP_FAILED);
                return;
            }
            Log.i(TAG, "Paired with " + hello.getName() + " over Bluetooth; starting encryption");
            pendingPairOffer = null;
            enabled = true;
            host.linkEncryptionEnabledByPairing();
            host.onPairing(new PairingUpdate(PairingUpdate.Kind.PAIRED, null, false, null));
            startHandshake(lastHandshakeId, hello, key);
        }
    }

    private void onPairingTimeout() {
        if (pairing == null) {
            return;
        }
        boolean noAnswer = pairing.stage == PairStage.COMMITTED;
        cancelPairing();
        failPairing(noAnswer ? Problem.PAIR_UNSUPPORTED : Problem.PAIR_TIMEOUT);
    }

    private void failPairing(Problem problem) {
        clearPairing();
        host.onPairing(new PairingUpdate(PairingUpdate.Kind.FAILED, null, false, problem));
    }

    private void clearPairing() {
        host.cancel(pairingTimeout);
        if (pairing != null && pairing.keys != null) {
            pairing.keys.destroy();
        }
        pairing = null;
    }

    private static Problem pairProblem(int status) {
        switch (status) {
            case LinkPairing.STATUS_WINDOW_CLOSED:
                return Problem.PAIR_WINDOW_CLOSED;
            case LinkPairing.STATUS_BUSY:
                return Problem.PAIR_BUSY;
            case LinkPairing.STATUS_TIMEOUT:
                return Problem.PAIR_TIMEOUT;
            case LinkPairing.STATUS_STORAGE_ERROR:
                return Problem.KEY_SETUP_FAILED;
            default:
                return Problem.PAIR_FAILED;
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
