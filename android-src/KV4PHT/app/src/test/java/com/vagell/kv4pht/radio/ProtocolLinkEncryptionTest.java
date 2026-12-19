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

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import com.vagell.kv4pht.crypto.LinkCipher;
import com.vagell.kv4pht.crypto.LinkCrypto;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 28)
public class ProtocolLinkEncryptionTest {

    private LinkCipher host;
    private LinkCipher device;
    private final List<Protocol.RcvCommand> commands = new ArrayList<>();
    private final List<byte[]> payloads = new ArrayList<>();
    private final List<byte[]> ax25 = new ArrayList<>();
    private Protocol.KissParser parser;

    @Before
    public void setUp() {
        LinkCrypto.SessionKeys keys = LinkCrypto.deriveSessionKeys(
            LinkCrypto.randomBytes(32), LinkCrypto.randomBytes(16), LinkCrypto.randomBytes(16));
        host = new LinkCipher(keys.hostToDevice, keys.deviceToHost);
        device = new LinkCipher(keys.deviceToHost, keys.hostToDevice);
        parser = new Protocol.KissParser((cmd, buf, off, len) -> {
            commands.add(cmd);
            byte[] p = new byte[len];
            for (int i = 0; i < len; i++) p[i] = buf.get(off + i);
            payloads.add(p);
        }, (buf, off, len) -> {
            byte[] p = new byte[len];
            for (int i = 0; i < len; i++) p[i] = buf.get(off + i);
            ax25.add(p);
        });
    }

    static byte[] kissEncode(byte[] frame) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(Protocol.KISS_FEND);
        for (byte b : frame) {
            int v = b & 0xFF;
            if (v == Protocol.KISS_FEND) { out.write(Protocol.KISS_FESC); out.write(Protocol.KISS_TFEND); }
            else if (v == Protocol.KISS_FESC) { out.write(Protocol.KISS_FESC); out.write(Protocol.KISS_TFESC); }
            else out.write(v);
        }
        out.write(Protocol.KISS_FEND);
        return out.toByteArray();
    }

    static byte[] kissDecode(byte[] wire) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        boolean esc = false;
        for (byte b : wire) {
            int v = b & 0xFF;
            if (v == Protocol.KISS_FEND) continue;
            if (esc) { out.write(v == Protocol.KISS_TFEND ? Protocol.KISS_FEND : Protocol.KISS_FESC); esc = false; continue; }
            if (v == Protocol.KISS_FESC) { esc = true; continue; }
            out.write(v);
        }
        return out.toByteArray();
    }

    static byte[] vendor(int command, byte[] params) {
        byte[] f = new byte[7 + params.length];
        f[0] = (byte) Protocol.KISS_CMD_SETHARDWARE;
        System.arraycopy(Protocol.KV4P_VENDOR_PREFIX, 0, f, 1, 4);
        f[5] = (byte) Protocol.KV4P_PROTOCOL_VERSION;
        f[6] = (byte) command;
        System.arraycopy(params, 0, f, 7, params.length);
        return f;
    }

    private byte[] deviceEncrypted(byte[] inner) {
        return kissEncode(vendor(Protocol.RcvCommand.COMMAND_ENCRYPTED.getValue(), device.seal(inner, 0, inner.length)));
    }

    @Test
    public void senderEncryptsWholeFramesThatDecryptToThePlaintextFrame() {
        List<byte[]> plainFrames = new ArrayList<>();
        Protocol.Sender plain = new Protocol.Sender(plainFrames::add, false);
        List<byte[]> sentFrames = new ArrayList<>();
        Protocol.Sender sender = new Protocol.Sender(sentFrames::add, false);
        sender.setLinkCipher(host);
        assertTrue(sender.isLinkEncrypted());

        byte[] ax25Packet = {1, 2, (byte) Protocol.KISS_FEND, (byte) Protocol.KISS_FESC, 5};
        byte[] audio = new byte[200];
        Arrays.fill(audio, (byte) 0xC0);
        plain.txAx25(ax25Packet);
        sender.txAx25(ax25Packet);
        plain.txAudio(audio, audio.length);
        sender.txAudio(audio, audio.length);
        plain.sendDesiredState(Protocol.HostDesiredState.builder().sequence(7).build());
        sender.sendDesiredState(Protocol.HostDesiredState.builder().sequence(7).build());

        assertEquals(plainFrames.size(), sentFrames.size());
        for (int i = 0; i < sentFrames.size(); i++) {
            byte[] outer = kissDecode(sentFrames.get(i));
            assertEquals(Protocol.SndCommand.COMMAND_HOST_ENCRYPTED.getValue(), outer[6] & 0xFF);
            byte[] inner = device.open(outer, 7, outer.length - 7);
            assertNotNull(inner);
            assertArrayEquals(kissDecode(plainFrames.get(i)), inner);
        }

        sender.setLinkCipher(null);
        sentFrames.clear();
        plainFrames.clear();
        sender.txAx25(ax25Packet);
        plain.txAx25(ax25Packet);
        assertArrayEquals(plainFrames.get(0), sentFrames.get(0));
    }

    @Test
    public void encryptedFramesUseTheFlowControlWindowAtTheirWireSize() {
        List<byte[]> sentFrames = new ArrayList<>();
        Protocol.Sender sender = new Protocol.Sender(sentFrames::add, true);
        sender.setLinkCipher(host);
        sender.setFlowControlWindow(10_000);
        sender.txAx25(new byte[]{1, 2, 3});
        sender.sendSetLinkKey(LinkCrypto.KEY_OP_SET_FLAGS, 1, null);
        assertEquals(2, sentFrames.size());
    }

    @Test
    public void parserDecryptsCommandsAndAx25() {
        parser.setLinkCipher(host, true);
        ByteBuffer state = ByteBuffer.allocate(26).order(ByteOrder.LITTLE_ENDIAN);
        state.putInt(42);
        byte[] stateBytes = state.array();
        parser.processBytes(deviceEncrypted(vendor(Protocol.RcvCommand.COMMAND_DEVICE_STATE.getValue(), stateBytes)));
        parser.processBytes(deviceEncrypted(new byte[]{0x00, 'A', (byte) 0xC0, 'X'}));
        assertEquals(1, commands.size());
        assertEquals(Protocol.RcvCommand.COMMAND_DEVICE_STATE, commands.get(0));
        assertArrayEquals(stateBytes, payloads.get(0));
        assertEquals(1, ax25.size());
        assertArrayEquals(new byte[]{'A', (byte) 0xC0, 'X'}, ax25.get(0));
    }

    @Test
    public void parserDropsPlaintextOnlyWhenRequired() {
        byte[] plaintext = kissEncode(vendor(Protocol.RcvCommand.COMMAND_WINDOW_UPDATE.getValue(), new byte[4]));
        parser.processBytes(plaintext);
        assertEquals(1, commands.size());
        parser.setLinkCipher(host, true);
        parser.processBytes(plaintext);
        assertEquals(1, commands.size());
        parser.setLinkCipher(host, false);
        parser.processBytes(plaintext);
        assertEquals(2, commands.size());
    }

    @Test
    public void plaintextHelloStillArrivesWhenEncryptionIsRequired() {
        parser.setLinkCipher(host, true);
        parser.processBytes(kissEncode(vendor(Protocol.RcvCommand.COMMAND_HELLO.getValue(), new byte[10])));
        assertEquals(Protocol.RcvCommand.COMMAND_HELLO, commands.get(0));
        assertFalse(parser.isLastFrameEncrypted());
        parser.processBytes(deviceEncrypted(vendor(Protocol.RcvCommand.COMMAND_HELLO.getValue(), new byte[10])));
        assertEquals(2, commands.size());
        assertTrue(parser.isLastFrameEncrypted());
    }

    @Test
    public void parserDropsForgedReplayedAndUnkeyedFrames() {
        byte[] frame = deviceEncrypted(vendor(Protocol.RcvCommand.COMMAND_WINDOW_UPDATE.getValue(), new byte[4]));
        parser.processBytes(frame);  // no cipher yet
        assertEquals(0, commands.size());
        parser.setLinkCipher(host, true);
        parser.processBytes(frame);
        parser.processBytes(frame);  // replay
        assertEquals(1, commands.size());
        byte[] forged = deviceEncrypted(vendor(Protocol.RcvCommand.COMMAND_WINDOW_UPDATE.getValue(), new byte[4]));
        forged[forged.length - 3] ^= 0x01;
        parser.processBytes(forged);
        assertEquals(1, commands.size());
    }

    @Test
    public void linkCommandsAreKnownToTheParser() {
        parser.processBytes(kissEncode(vendor(0x10, new byte[33])));
        parser.processBytes(kissEncode(vendor(0x12, new byte[3])));
        assertEquals(Protocol.RcvCommand.COMMAND_LINK_HELLO, commands.get(0));
        assertEquals(Protocol.RcvCommand.COMMAND_LINK_KEY_STATUS, commands.get(1));
    }

    @Test
    public void firmwareVersionReportsLinkCryptoFeatureBits() {
        ByteBuffer b = ByteBuffer.allocate(17).order(ByteOrder.LITTLE_ENDIAN);
        b.put(16, (byte) ((1 << 4) | (1 << 7)));
        Protocol.FirmwareVersion v = Protocol.FirmwareVersion.from(b, 0, 17).get();
        assertTrue(v.isHasLinkCrypto());
        assertTrue(v.isLinkKeySet());
        b.put(16, (byte) 0);
        v = Protocol.FirmwareVersion.from(b, 0, 17).get();
        assertFalse(v.isHasLinkCrypto());
        assertFalse(v.isLinkKeySet());
    }
}
