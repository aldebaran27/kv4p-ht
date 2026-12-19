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

import static com.vagell.kv4pht.radio.ProtocolLinkEncryptionTest.kissDecode;
import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import android.content.Context;
import android.content.SharedPreferences;

import com.vagell.kv4pht.crypto.LinkCipher;
import com.vagell.kv4pht.crypto.LinkCrypto;
import com.vagell.kv4pht.crypto.LinkPairing;
import com.vagell.kv4pht.crypto.SecretStore;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.annotation.Config;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 28)
public class LinkSecurityControllerTest {
    private static final String NAME = "kv4p-vhf-TEST01";

    private final List<byte[]> sent = new ArrayList<>();
    private Protocol.Sender sender;
    private Protocol.KissParser parser;
    private SecretStore store;
    private FakeHost host;
    private LinkSecurityController controller;

    private final class FakeHost implements LinkSecurityController.Host {
        boolean usb = false;
        int proceedCount = 0;
        LinkSecurityController.Problem failed;
        LinkSecurityController.Problem warned;
        Runnable pending;
        int stateChanges = 0;

        @Override public Protocol.Sender sender() { return sender; }
        @Override public Protocol.KissParser parser() { return parser; }
        @Override public boolean isUsbLink() { return usb; }
        @Override public void proceedWithHello(int handshakeId, Protocol.Hello hello) { proceedCount++; }
        @Override public void failLink(LinkSecurityController.Problem reason) { failed = reason; }
        @Override public void warnLink(LinkSecurityController.Problem reason) { warned = reason; }
        @Override public void postDelayed(Runnable task, long delayMs) { pending = task; }
        @Override public void cancel(Runnable task) { if (pending == task) pending = null; }
        @Override public void onLinkStateChanged() { stateChanges++; }
        final List<LinkSecurityController.PairingUpdate> pairing = new ArrayList<>();
        boolean enabledByPairing = false;
        @Override public void onPairing(LinkSecurityController.PairingUpdate update) { pairing.add(update); }
        @Override public void linkEncryptionEnabledByPairing() { enabledByPairing = true; }
        LinkSecurityController.PairingUpdate lastPairing() { return pairing.get(pairing.size() - 1); }
    }

    private static final class IdentityWrapper implements SecretStore.Wrapper {
        @Override public byte[] wrap(byte[] p) { return p.clone(); }
        @Override public byte[] unwrap(byte[] w) { return w.clone(); }
    }

    @Before
    public void setUp() {
        sender = new Protocol.Sender(sent::add, false);
        parser = new Protocol.KissParser((c, b, o, l) -> { }, (b, o, l) -> { });
        SharedPreferences prefs = RuntimeEnvironment.getApplication()
            .getSharedPreferences("test_secrets", Context.MODE_PRIVATE);
        prefs.edit().clear().commit();
        store = new SecretStore(prefs, new IdentityWrapper());
        host = new FakeHost();
        controller = new LinkSecurityController(store, host);
    }

    private static Protocol.Hello hello(boolean hasCrypto, boolean keySet, int lastError) {
        return Protocol.Hello.builder()
            .name(NAME)
            .version(Protocol.FirmwareVersion.builder()
                .ver((short) 19).windowSize(2048).hasLinkCrypto(hasCrypto).linkKeySet(keySet).build())
            .deviceState(Protocol.DeviceState.builder().lastError(lastError).build())
            .build();
    }

    // Decodes the last frame the app wrote; returns {command, params...}.
    private byte[] lastSentFrame() {
        return kissDecode(sent.get(sent.size() - 1));
    }

    private static ByteBuffer buf(byte[] b) {
        return ByteBuffer.wrap(b);
    }

    /** Answers the app's LINK_HELLO the way the firmware does. Returns the device-side cipher. */
    private LinkCipher answerHello(byte[] radioKey) {
        byte[] frame = lastSentFrame();
        assertEquals(Protocol.SndCommand.COMMAND_HOST_LINK_HELLO.getValue(), frame[6] & 0xFF);
        byte[] hostNonce = Arrays.copyOfRange(frame, 7, 7 + 16);
        byte[] deviceNonce = LinkCrypto.randomBytes(16);
        LinkCrypto.SessionKeys keys = LinkCrypto.deriveSessionKeys(radioKey, hostNonce, deviceNonce);
        byte[] reply = new byte[33];
        reply[0] = (byte) LinkCrypto.STATUS_OK;
        System.arraycopy(deviceNonce, 0, reply, 1, 16);
        System.arraycopy(LinkCrypto.deviceConfirm(keys), 0, reply, 17, 16);
        controller.onLinkHelloReply(buf(reply), 0, reply.length);
        return new LinkCipher(keys.deviceToHost, keys.hostToDevice);
    }

    @Test
    public void oldFirmwareOrNoKeyProceedsInPlaintext() {
        assertFalse(controller.onHello(1, hello(false, false, 0), false));
        assertFalse(controller.onHello(1, hello(true, false, 0), false));
        assertTrue(sent.isEmpty());
    }

    @Test
    public void handshakeEncryptsTheLinkThenEncryptedHelloProceeds() {
        byte[] key = LinkCrypto.randomBytes(32);
        store.putLinkKey(NAME, key);
        assertTrue(controller.onHello(1, hello(true, true, 0), false));
        assertNotNull(host.pending);
        answerHello(key);
        assertTrue(controller.isEncrypted());
        assertTrue(sender.isLinkEncrypted());
        assertNull(host.pending);
        assertEquals(0, host.proceedCount);
        assertFalse(controller.onHello(2, hello(true, true, 0), true));
    }

    @Test
    public void wrongKeyOverBluetoothOffersPairingThenFailsIfDeclined() {
        store.putLinkKey(NAME, LinkCrypto.randomBytes(32));
        controller.onHello(1, hello(true, true, 0), false);
        answerHello(LinkCrypto.randomBytes(32));
        assertFalse(controller.isEncrypted());
        assertNull(host.failed);
        assertEquals(LinkSecurityController.PairingUpdate.Kind.OFFER, host.lastPairing().kind);
        assertEquals(LinkSecurityController.Problem.KEY_MISMATCH, host.lastPairing().problem);
        controller.declinePairing();
        assertEquals(LinkSecurityController.Problem.KEY_MISMATCH, host.failed);
        assertNotNull(store.getLinkKey(NAME));
    }

    @Test
    public void wrongKeyOverUsbContinuesAndIssuesANewKey() {
        host.usb = true;
        store.putLinkKey(NAME, LinkCrypto.randomBytes(32));
        controller.setSettings(true, true);
        controller.onHello(1, hello(true, true, 0), false);
        answerHello(LinkCrypto.randomBytes(32));
        assertNull(host.failed);
        assertEquals(1, host.proceedCount);
        assertNull(store.getLinkKey(NAME));
        controller.onConnected();
        byte[] frame = lastSentFrame();
        assertEquals(Protocol.SndCommand.COMMAND_HOST_SET_LINK_KEY.getValue(), frame[6] & 0xFF);
        assertEquals(LinkCrypto.KEY_OP_SET, frame[7]);
        assertEquals(LinkCrypto.KEY_FLAG_REQUIRE_BLUETOOTH, frame[8]);
        assertEquals(9 + 32, frame.length);
    }

    @Test
    public void radioWithoutKeyContinuesInPlaintextAndForgetsStaleKey() {
        store.putLinkKey(NAME, LinkCrypto.randomBytes(32));
        controller.onHello(1, hello(true, true, 0), false);
        byte[] reply = new byte[33];
        reply[0] = (byte) LinkCrypto.STATUS_NO_KEY;
        controller.onLinkHelloReply(buf(reply), 0, reply.length);
        assertEquals(1, host.proceedCount);
        assertNull(store.getLinkKey(NAME));
    }

    @Test
    public void radioThatClearedItsKeySkipsTheHandshake() {
        store.putLinkKey(NAME, LinkCrypto.randomBytes(32));
        assertFalse(controller.onHello(1, hello(true, false, 0), false));
        assertNull(store.getLinkKey(NAME));
        assertTrue(sent.isEmpty());
    }

    @Test
    public void handshakeTimeoutOverBluetoothOffersPairing() {
        store.putLinkKey(NAME, LinkCrypto.randomBytes(32));
        controller.onHello(1, hello(true, true, 0), false);
        host.pending.run();
        assertEquals(LinkSecurityController.Problem.KEY_MISMATCH, host.lastPairing().problem);
        controller.declinePairing();
        assertEquals(LinkSecurityController.Problem.KEY_MISMATCH, host.failed);
    }

    @Test
    public void requiredEncryptionWithoutKeyOffersPairing() {
        assertTrue(controller.onHello(1, hello(true, true, Protocol.DEVICE_STATE_ERROR_LINK_ENCRYPTION_REQUIRED), false));
        assertNull(host.failed);
        assertEquals(LinkSecurityController.PairingUpdate.Kind.OFFER, host.lastPairing().kind);
        assertEquals(LinkSecurityController.Problem.ENCRYPTION_REQUIRED, host.lastPairing().problem);
        controller.declinePairing();
        assertEquals(LinkSecurityController.Problem.ENCRYPTION_REQUIRED, host.failed);
    }

    /** Plays the radio's side of Bluetooth pairing, as linkPairing.h does. Returns the link key. */
    private byte[] pairWithFakeRadio(boolean needsButton) {
        controller.startPairing();
        byte[] commitFrame = lastSentFrame();
        assertEquals(Protocol.SndCommand.COMMAND_HOST_PAIR.getValue(), commitFrame[6] & 0xFF);
        assertEquals(LinkPairing.OP_COMMIT, commitFrame[7]);
        byte[] commit = Arrays.copyOfRange(commitFrame, 8, 8 + 32);

        LinkPairing.Ephemeral radio = LinkPairing.generate();
        byte[] keyReply = new byte[2 + 65];
        keyReply[0] = (byte) LinkPairing.REPLY_KEY;
        keyReply[1] = (byte) LinkPairing.STATUS_OK;
        System.arraycopy(radio.publicKey, 0, keyReply, 2, 65);
        controller.onPairReply(buf(keyReply), 0, keyReply.length);

        byte[] revealFrame = lastSentFrame();
        assertEquals(LinkPairing.OP_REVEAL, revealFrame[7]);
        byte[] hostPub = Arrays.copyOfRange(revealFrame, 8, 8 + 65);
        assertArrayEquals("reveal must match the commitment", commit, LinkPairing.commit(hostPub));
        byte[] shared = LinkPairing.sharedSecret(radio, hostPub);
        LinkPairing.Keys keys = LinkPairing.deriveKeys(shared, hostPub, radio.publicKey);

        controller.onPairReply(buf(new byte[] {(byte) LinkPairing.REPLY_SHOWING, 0, (byte) (needsButton ? 1 : 0)}), 0, 3);
        LinkSecurityController.PairingUpdate show = host.lastPairing();
        assertEquals(LinkSecurityController.PairingUpdate.Kind.SHOW_COLOURS, show.kind);
        assertArrayEquals("phone and radio show the same colours", LinkPairing.colours(keys), show.colours);
        assertEquals(needsButton, show.needsButton);

        controller.confirmPairing();
        byte[] confirmFrame = lastSentFrame();
        assertEquals(LinkPairing.OP_CONFIRM, confirmFrame[7]);
        assertArrayEquals(LinkPairing.hostConfirm(keys), Arrays.copyOfRange(confirmFrame, 8, 8 + 16));
        return keys.linkKey;
    }

    @Test
    public void pairingSavesKeyThenEncryptsTheLink() {
        assertTrue(controller.onHello(1, hello(true, true, Protocol.DEVICE_STATE_ERROR_LINK_ENCRYPTION_REQUIRED), false));
        byte[] linkKey = pairWithFakeRadio(false);
        controller.onPairReply(buf(new byte[] {(byte) LinkPairing.REPLY_RESULT, 0}), 0, 2);
        assertEquals(LinkSecurityController.PairingUpdate.Kind.PAIRED, host.lastPairing().kind);
        assertArrayEquals(linkKey, store.getLinkKey(NAME));
        assertTrue(host.enabledByPairing);
        answerHello(linkKey);  // the controller went straight on to the link handshake
        assertTrue(controller.isEncrypted());
        assertNull(host.failed);
    }

    @Test
    public void pairingWaitsForTheRadioButton() {
        controller.onHello(1, hello(true, false, 0), false);
        pairWithFakeRadio(true);
        controller.onPairReply(buf(new byte[] {(byte) LinkPairing.REPLY_RESULT, (byte) LinkPairing.STATUS_BUTTON_REQUIRED}), 0, 2);
        assertEquals(LinkSecurityController.PairingUpdate.Kind.NEEDS_BUTTON, host.lastPairing().kind);
        assertNull(store.getLinkKey(NAME));
        controller.confirmPairing();
        controller.onPairReply(buf(new byte[] {(byte) LinkPairing.REPLY_RESULT, 0}), 0, 2);
        assertEquals(LinkSecurityController.PairingUpdate.Kind.PAIRED, host.lastPairing().kind);
        assertNotNull(store.getLinkKey(NAME));
    }

    @Test
    public void closedWindowAndSilentRadioAreReported() {
        controller.onHello(1, hello(true, false, 0), false);
        controller.startPairing();
        controller.onPairReply(buf(new byte[] {(byte) LinkPairing.REPLY_KEY, (byte) LinkPairing.STATUS_WINDOW_CLOSED}), 0, 2);
        assertEquals(LinkSecurityController.Problem.PAIR_WINDOW_CLOSED, host.lastPairing().problem);
        assertFalse(controller.isPairing());

        controller.startPairing();
        host.pending.run();  // no answer: old firmware
        assertEquals(LinkSecurityController.Problem.PAIR_UNSUPPORTED, host.lastPairing().problem);
        assertNull(store.getLinkKey(NAME));
    }

    @Test
    public void provisioningOverUsbStoresKeyAndStartsEncryption() {
        host.usb = true;
        controller.setSettings(true, false);
        assertFalse(controller.onHello(1, hello(true, false, 0), false));
        controller.onConnected();
        byte[] frame = lastSentFrame();
        byte[] key = Arrays.copyOfRange(frame, 9, 9 + 32);
        controller.onLinkKeyStatus(buf(new byte[]{0, 1, 0}), 0, 3);
        assertArrayEquals(key, store.getLinkKey(NAME));
        answerHello(key);
        assertTrue(controller.isEncrypted());
    }

    @Test
    public void rejectedProvisioningWarnsAndStoresNothing() {
        host.usb = true;
        controller.setSettings(true, false);
        controller.onHello(1, hello(true, false, 0), false);
        controller.onConnected();
        controller.onLinkKeyStatus(buf(new byte[]{(byte) LinkCrypto.STATUS_STORAGE_ERROR, 0, 0}), 0, 3);
        assertEquals(LinkSecurityController.Problem.KEY_SETUP_FAILED, host.warned);
        assertNull(store.getLinkKey(NAME));
    }

    @Test
    public void plaintextBluetoothNeverCarriesKeys() {
        controller.setSettings(true, true);
        controller.onHello(1, hello(true, false, 0), false);
        controller.onConnected();
        assertTrue(sent.isEmpty());
    }

    @Test
    public void turningEncryptionOffClearsTheRadioKey() {
        host.usb = true;
        controller.setSettings(false, false);
        store.putLinkKey(NAME, LinkCrypto.randomBytes(32));
        controller.onHello(1, hello(true, false, 0), false);  // radio already lost its key: local key dropped
        assertNull(store.getLinkKey(NAME));

        store.putLinkKey(NAME, LinkCrypto.randomBytes(32));
        controller.setSettings(false, false);
        // Radio has a key but this phone's is wrong; over USB we continue in plaintext.
        controller.onHello(2, hello(true, true, 0), false);
        answerHello(LinkCrypto.randomBytes(32));
        controller.onConnected();
        byte[] frame = lastSentFrame();
        assertEquals(Protocol.SndCommand.COMMAND_HOST_SET_LINK_KEY.getValue(), frame[6] & 0xFF);
        assertEquals(LinkCrypto.KEY_OP_CLEAR, frame[7]);
        controller.onLinkKeyStatus(buf(new byte[]{0, 0, 0}), 0, 3);
    }

    @Test
    public void settingsChangeOnEncryptedLinkSendsFlagsEncrypted() {
        byte[] key = LinkCrypto.randomBytes(32);
        store.putLinkKey(NAME, key);
        controller.setSettings(true, false);
        controller.onHello(1, hello(true, true, 0), false);
        LinkCipher device = answerHello(key);
        controller.onHello(2, hello(true, true, 0), true);
        controller.onConnected();
        sent.clear();
        controller.setSettings(true, true);
        byte[] outer = lastSentFrame();
        assertEquals(Protocol.SndCommand.COMMAND_HOST_ENCRYPTED.getValue(), outer[6] & 0xFF);
        byte[] inner = device.open(outer, 7, outer.length - 7);
        assertNotNull(inner);
        assertEquals(Protocol.SndCommand.COMMAND_HOST_SET_LINK_KEY.getValue(), inner[6] & 0xFF);
        assertEquals(LinkCrypto.KEY_OP_SET_FLAGS, inner[7]);
        assertEquals(LinkCrypto.KEY_FLAG_REQUIRE_BLUETOOTH, inner[8]);
    }

    @Test
    public void plaintextHelloOnEncryptedLinkRekeys() {
        byte[] key = LinkCrypto.randomBytes(32);
        store.putLinkKey(NAME, key);
        controller.onHello(1, hello(true, true, 0), false);
        answerHello(key);
        assertTrue(controller.isEncrypted());
        assertTrue(controller.onHello(2, hello(true, true, 0), false));
        assertFalse(controller.isEncrypted());
        assertEquals(Protocol.SndCommand.COMMAND_HOST_LINK_HELLO.getValue(), lastSentFrame()[6] & 0xFF);
    }

    @Test
    public void nothingIsClearedOrProvisionedBeforeSettingsArrive() {
        host.usb = true;
        byte[] key = LinkCrypto.randomBytes(32);
        store.putLinkKey(NAME, key);
        controller.onHello(1, hello(true, true, 0), false);
        answerHello(key);
        controller.onHello(2, hello(true, true, 0), true);
        sent.clear();
        controller.onConnected();
        assertTrue(sent.isEmpty());  // defaults ("off") must not clear the radio's key
        controller.setSettings(true, false);
        assertEquals(1, sent.size());  // first settings: flags synced over the encrypted link
        assertNotNull(store.getLinkKey(NAME));
    }

    @Test
    public void resetForgetsSession() {
        byte[] key = LinkCrypto.randomBytes(32);
        store.putLinkKey(NAME, key);
        controller.onHello(1, hello(true, true, 0), false);
        answerHello(key);
        controller.reset();
        assertFalse(controller.isEncrypted());
        assertFalse(sender.isLinkEncrypted());
    }
}
