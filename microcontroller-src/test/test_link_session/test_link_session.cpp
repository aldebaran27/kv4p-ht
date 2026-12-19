/*
KV4P-HT (see http://kv4p.com)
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

// End-to-end tests of link encryption: the test plays the host byte for byte.

#include <Arduino.h>
#include <unity.h>
#include <vector>

#include "protocol.h"

using namespace kv4pcrypto;
typedef std::vector<uint8_t> Bytes;

static_assert(COMMAND_HOST_LINK_HELLO == 0x10 && COMMAND_LINK_HELLO == 0x10, "must match Android");
static_assert(COMMAND_HOST_ENCRYPTED == 0x11 && COMMAND_ENCRYPTED == 0x11, "must match Android");
static_assert(COMMAND_HOST_SET_LINK_KEY == 0x12 && COMMAND_LINK_KEY_STATUS == 0x12, "must match Android");
static_assert(FEATURE_HAS_LINK_CRYPTO == (1 << 4) && FEATURE_LINK_KEY_SET == (1 << 7), "must match Android");
static_assert(sizeof(LinkHelloReply) == 33 && sizeof(LinkKeyStatus) == 3, "must match Android");

bool freeDv2400bEnabled() { return false; }

static int commandCount;
static RcvCommand lastCommand;
static Bytes lastParams;
static int ax25Count;
static Bytes lastAx25;
static int helloCount;

void handleCommands(ProtocolSession &, RcvCommand command, uint8_t *params, size_t len) {
  commandCount++;
  lastCommand = command;
  lastParams.assign(params, params + len);
}

void handleAx25Data(uint8_t *ax25, size_t len) {
  ax25Count++;
  lastAx25.assign(ax25, ax25 + len);
}

void handleKissParameter(uint8_t, uint8_t) {}

static void sendTestHello(ProtocolSession &session) {
  helloCount++;
  DeviceState state;
  memset(&state, 0, sizeof(state));
  state.freq_rx = 146.52f;
  sendHello(session, 19, 'f', RF_SA818_VHF, 134.0f, 174.0f, FEATURE_HAS_LINK_CRYPTO, state, "kv4p-vhf-TEST01");
}

class PipeStream : public Stream {
public:
  Bytes in;
  size_t pos = 0;
  Bytes out;
  int available() override { return (int)(in.size() - pos); }
  int read() override { return pos < in.size() ? in[pos++] : -1; }
  int peek() override { return pos < in.size() ? in[pos] : -1; }
  void flush() override {}
  size_t write(uint8_t b) override { out.push_back(b); return 1; }
  size_t write(const uint8_t *b, size_t n) override { out.insert(out.end(), b, b + n); return n; }
};

static PipeStream usb;
static PipeStream bt;
static KissParser usbParser(protocolUsbSession, &handleCommands, &handleAx25Data, &handleKissParameter);
static KissParser btParser(protocolBtSession, &handleCommands, &handleAx25Data, &handleKissParameter);

static Bytes kissEncode(const Bytes &frame) {
  Bytes e;
  e.push_back(KISS_FEND);
  for (uint8_t b : frame) {
    if (b == KISS_FEND) { e.push_back(KISS_FESC); e.push_back(KISS_TFEND); }
    else if (b == KISS_FESC) { e.push_back(KISS_FESC); e.push_back(KISS_TFESC); }
    else e.push_back(b);
  }
  e.push_back(KISS_FEND);
  return e;
}

static std::vector<Bytes> kissDecode(const Bytes &wire) {
  std::vector<Bytes> frames;
  Bytes cur;
  bool esc = false;
  for (uint8_t b : wire) {
    if (b == KISS_FEND) { if (!cur.empty()) frames.push_back(cur); cur.clear(); continue; }
    if (esc) { cur.push_back(b == KISS_TFEND ? KISS_FEND : KISS_FESC); esc = false; continue; }
    if (b == KISS_FESC) { esc = true; continue; }
    cur.push_back(b);
  }
  return frames;
}

static Bytes vendor(uint8_t cmd, const Bytes &params) {
  Bytes f = {KISS_CMD_SETHARDWARE, 'K', 'V', '4', 'P', KV4P_PROTOCOL_VERSION, cmd};
  f.insert(f.end(), params.begin(), params.end());
  return f;
}

static void hostSend(PipeStream &s, KissParser &p, const Bytes &frame) {
  Bytes w = kissEncode(frame);
  s.in.insert(s.in.end(), w.begin(), w.end());
  while (s.available() > 0) p.loop();
}

// Host-side view of an encrypted link.
struct Host {
  LinkCipher cipher;
  Bytes seal(const Bytes &inner) {
    Bytes out(inner.size() + LINK_OVERHEAD);
    size_t n = cipher.seal(inner.data(), inner.size(), out.data(), out.size());
    TEST_ASSERT_EQUAL_UINT32(out.size(), n);
    return vendor(COMMAND_HOST_ENCRYPTED, out);
  }
  // Returns the decrypted inner frames from everything the device wrote.
  std::vector<Bytes> open(PipeStream &s, int *plaintextCount = nullptr) {
    std::vector<Bytes> inner;
    for (const Bytes &f : kissDecode(s.out)) {
      if (kv4pVendorCommandOf(f.data(), f.size()) == COMMAND_ENCRYPTED) {
        Bytes pt(f.size());
        int n = cipher.open(f.data() + 7, f.size() - 7, pt.data(), pt.size());
        TEST_ASSERT_GREATER_THAN(0, n);
        pt.resize(n);
        inner.push_back(pt);
      } else if (plaintextCount) {
        (*plaintextCount)++;
      }
    }
    s.out.clear();
    return inner;
  }
};

static Bytes testKey() {
  Bytes k(KEY_LEN);
  for (size_t i = 0; i < k.size(); i++) k[i] = (uint8_t)(0xA0 + i);
  return k;
}

static void provision(bool requireBt) {
  Bytes k = testKey();
  linkKeyConfig.keySet = true;
  linkKeyConfig.requireOnBluetooth = requireBt;
  memcpy(linkKeyConfig.key, k.data(), KEY_LEN);
}

// Runs the handshake on `s` and returns the host keyed for it.
static Host handshake(PipeStream &s, KissParser &p) {
  Bytes hostNonce(HANDSHAKE_NONCE_LEN, 0x42);
  hostSend(s, p, vendor(COMMAND_HOST_LINK_HELLO, hostNonce));
  std::vector<Bytes> frames = kissDecode(s.out);
  TEST_ASSERT_TRUE(frames.size() >= 1);
  const Bytes &reply = frames[0];
  TEST_ASSERT_EQUAL_INT(COMMAND_LINK_HELLO, kv4pVendorCommandOf(reply.data(), reply.size()));
  TEST_ASSERT_EQUAL_UINT32(7 + sizeof(LinkHelloReply), reply.size());
  TEST_ASSERT_EQUAL_UINT8(LINK_STATUS_OK, reply[7]);
  SessionKeys keys;
  Bytes k = testKey();
  deriveSessionKeys(k.data(), hostNonce.data(), reply.data() + 8, keys);
  uint8_t confirm[CONFIRM_LEN];
  deviceConfirm(keys, confirm);
  TEST_ASSERT_EQUAL_UINT8_ARRAY(confirm, reply.data() + 8 + HANDSHAKE_NONCE_LEN, CONFIRM_LEN);
  Host host;
  host.cipher.activate(keys.hostToDevice, keys.deviceToHost);
  // Drop the plaintext reply; the rest is encrypted.
  Bytes wire = s.out;
  s.out.clear();
  std::vector<Bytes> all = kissDecode(wire);
  for (size_t i = 1; i < all.size(); i++) {
    Bytes w = kissEncode(all[i]);
    s.out.insert(s.out.end(), w.begin(), w.end());
  }
  return host;
}

void setUp() {
  usb.in.clear(); usb.pos = 0; usb.out.clear();
  bt.in.clear(); bt.pos = 0; bt.out.clear();
  protocolUsbSession.stream = &usb;
  protocolUsbSession.connected = true;
  protocolBtSession.stream = &bt;
  protocolBtSession.connected = true;
  protocolBleSession.stream = nullptr;
  protocolBleSession.connected = false;
  linkResetSession(protocolUsbSession);
  linkResetSession(protocolBtSession);
  usbParser.reset();
  btParser.reset();
  memset(&linkKeyConfig, 0, sizeof(linkKeyConfig));
  protocolSessionHelloSender = &sendTestHello;
  commandCount = 0; ax25Count = 0; helloCount = 0;
  lastParams.clear(); lastAx25.clear();
}

void tearDown() {}

static void test_hello_without_key_reports_no_key_and_stays_plaintext() {
  hostSend(bt, btParser, vendor(COMMAND_HOST_LINK_HELLO, Bytes(16, 1)));
  std::vector<Bytes> frames = kissDecode(bt.out);
  TEST_ASSERT_EQUAL_INT(COMMAND_LINK_HELLO, kv4pVendorCommandOf(frames[0].data(), frames[0].size()));
  TEST_ASSERT_EQUAL_UINT8(LINK_STATUS_NO_KEY, frames[0][7]);
  TEST_ASSERT_FALSE(protocolBtSession.cipher.active());
  TEST_ASSERT_EQUAL_INT(0, helloCount);
}

static void test_handshake_encrypts_ack_then_sends_encrypted_hello() {
  provision(false);
  Host host = handshake(bt, btParser);
  TEST_ASSERT_TRUE(protocolBtSession.cipher.active());
  int plaintext = 0;
  std::vector<Bytes> inner = host.open(bt, &plaintext);
  TEST_ASSERT_EQUAL_INT(0, plaintext);
  TEST_ASSERT_EQUAL_UINT32(2, inner.size());
  TEST_ASSERT_EQUAL_INT(COMMAND_WINDOW_UPDATE, kv4pVendorCommandOf(inner[0].data(), inner[0].size()));
  TEST_ASSERT_EQUAL_INT(COMMAND_HELLO, kv4pVendorCommandOf(inner[1].data(), inner[1].size()));
  TEST_ASSERT_EQUAL_INT(1, helloCount);
}

static void test_encrypted_commands_and_ax25_are_dispatched_once() {
  provision(false);
  Host host = handshake(bt, btParser);
  host.open(bt);
  Bytes state(sizeof(HostDesiredState), 0x5A);
  Bytes frame = host.seal(vendor(COMMAND_HOST_DESIRED_STATE, state));
  hostSend(bt, btParser, frame);
  TEST_ASSERT_EQUAL_INT(1, commandCount);
  TEST_ASSERT_EQUAL_INT(COMMAND_HOST_DESIRED_STATE, lastCommand);
  TEST_ASSERT_TRUE(lastParams == state);
  hostSend(bt, btParser, frame);  // replay
  TEST_ASSERT_EQUAL_INT(1, commandCount);

  Bytes ax25 = {KISS_CMD_DATA, 'A', 'P', 'R', 'S', KISS_FEND, KISS_FESC};
  hostSend(bt, btParser, host.seal(ax25));
  TEST_ASSERT_EQUAL_INT(1, ax25Count);
  TEST_ASSERT_TRUE(lastAx25 == Bytes(ax25.begin() + 1, ax25.end()));
  // Every reply to the host stays encrypted.
  int plaintext = 0;
  host.open(bt, &plaintext);
  TEST_ASSERT_EQUAL_INT(0, plaintext);
}

static void test_forged_frame_is_ignored_but_still_acked() {
  provision(false);
  Host host = handshake(bt, btParser);
  host.open(bt);
  Bytes frame = host.seal(vendor(COMMAND_HOST_DESIRED_STATE, Bytes(sizeof(HostDesiredState), 1)));
  frame[frame.size() - 1] ^= 0x80;
  hostSend(bt, btParser, frame);
  TEST_ASSERT_EQUAL_INT(0, commandCount);
  std::vector<Bytes> inner = host.open(bt);
  TEST_ASSERT_EQUAL_UINT32(1, inner.size());  // the window ack, so flow control never stalls
  TEST_ASSERT_EQUAL_INT(COMMAND_WINDOW_UPDATE, kv4pVendorCommandOf(inner[0].data(), inner[0].size()));
}

static void test_outbound_radio_data_is_encrypted_per_session() {
  provision(false);
  Host host = handshake(bt, btParser);
  host.open(bt);
  protocolBtSession.flags = HOST_STATE_RX_AUDIO_OPEN;
  protocolUsbSession.flags = HOST_STATE_RX_AUDIO_OPEN;
  uint8_t audio[] = {1, 2, 3, KISS_FEND};
  sendAudio(audio, sizeof(audio));
  // USB has no handshake: plaintext there, encrypted on Bluetooth.
  std::vector<Bytes> usbFrames = kissDecode(usb.out);
  TEST_ASSERT_EQUAL_UINT32(1, usbFrames.size());
  TEST_ASSERT_EQUAL_INT(COMMAND_RX_AUDIO, kv4pVendorCommandOf(usbFrames[0].data(), usbFrames[0].size()));
  int plaintext = 0;
  std::vector<Bytes> inner = host.open(bt, &plaintext);
  TEST_ASSERT_EQUAL_INT(0, plaintext);
  TEST_ASSERT_EQUAL_UINT32(1, inner.size());
  TEST_ASSERT_EQUAL_INT(COMMAND_RX_AUDIO, kv4pVendorCommandOf(inner[0].data(), inner[0].size()));
  TEST_ASSERT_EQUAL_UINT8_ARRAY(audio, inner[0].data() + 7, sizeof(audio));
}

static void test_required_bluetooth_drops_plaintext_and_redacts_hello() {
  provision(true);
  hostSend(bt, btParser, vendor(COMMAND_HOST_DESIRED_STATE, Bytes(sizeof(HostDesiredState), 1)));
  hostSend(bt, btParser, Bytes{KISS_CMD_DATA, 'X'});
  TEST_ASSERT_EQUAL_INT(0, commandCount);
  TEST_ASSERT_EQUAL_INT(0, ax25Count);
  hostSend(usb, usbParser, vendor(COMMAND_HOST_DESIRED_STATE, Bytes(sizeof(HostDesiredState), 1)));
  TEST_ASSERT_EQUAL_INT(1, commandCount);  // USB always accepts plaintext

  bt.out.clear();
  protocolBtSession.flags = HOST_STATE_RX_AUDIO_OPEN | HOST_STATE_ENABLE_STATUS_REPORTS;
  uint8_t audio[] = {9, 9};
  sendAudio(audio, sizeof(audio));
  DeviceState state;
  memset(&state, 0x33, sizeof(state));
  sendDeviceState(*protocolBtSession.stream, state);
  sendKissDataFrame(audio, sizeof(audio));
  TEST_ASSERT_EQUAL_UINT32(0, kissDecode(bt.out).size());

  sendTestHello(protocolBtSession);
  std::vector<Bytes> frames = kissDecode(bt.out);
  TEST_ASSERT_EQUAL_UINT32(1, frames.size());
  const Bytes &hello = frames[0];
  TEST_ASSERT_EQUAL_INT(COMMAND_HELLO, kv4pVendorCommandOf(hello.data(), hello.size()));
  DeviceState sent;
  memcpy(&sent, hello.data() + 7 + sizeof(Version), sizeof(sent));
  TEST_ASSERT_EQUAL_UINT8(DEVICE_STATE_ERROR_LINK_ENCRYPTION_REQUIRED, sent.lastError);
  TEST_ASSERT_EQUAL_FLOAT(0.0f, sent.freq_rx);
}

static void test_required_bluetooth_works_after_handshake() {
  provision(true);
  Host host = handshake(bt, btParser);
  std::vector<Bytes> inner = host.open(bt);
  const Bytes &hello = inner[1];
  DeviceState sent;
  memcpy(&sent, hello.data() + 7 + sizeof(Version), sizeof(sent));
  TEST_ASSERT_EQUAL_FLOAT(146.52f, sent.freq_rx);  // full state once encrypted
  hostSend(bt, btParser, host.seal(vendor(COMMAND_HOST_DESIRED_STATE, Bytes(sizeof(HostDesiredState), 2))));
  TEST_ASSERT_EQUAL_INT(1, commandCount);
  // Plaintext is still refused, and does not tear down the encrypted session.
  hostSend(bt, btParser, vendor(COMMAND_HOST_DESIRED_STATE, Bytes(sizeof(HostDesiredState), 3)));
  TEST_ASSERT_EQUAL_INT(1, commandCount);
  TEST_ASSERT_TRUE(protocolBtSession.cipher.active());
}

static void test_plaintext_fallback_when_not_required() {
  provision(false);
  handshake(bt, btParser);
  hostSend(bt, btParser, vendor(COMMAND_HOST_DESIRED_STATE, Bytes(sizeof(HostDesiredState), 4)));
  TEST_ASSERT_EQUAL_INT(1, commandCount);
  TEST_ASSERT_FALSE(protocolBtSession.cipher.active());
}

static Bytes setKeyParams(uint8_t op, uint8_t flags, bool withKey) {
  Bytes p = {op, flags};
  if (withKey) { Bytes k = testKey(); p.insert(p.end(), k.begin(), k.end()); }
  return p;
}

static uint8_t lastKeyStatus(PipeStream &s, Host *host = nullptr) {
  std::vector<Bytes> frames = host ? host->open(s) : kissDecode(s.out);
  s.out.clear();
  for (const Bytes &f : frames) {
    if (kv4pVendorCommandOf(f.data(), f.size()) == COMMAND_LINK_KEY_STATUS) return f[7];
  }
  TEST_FAIL_MESSAGE("no LINK_KEY_STATUS");
  return 0xFF;
}

static void test_set_key_refused_over_plaintext_bluetooth() {
  hostSend(bt, btParser, vendor(COMMAND_HOST_SET_LINK_KEY, setKeyParams(LINK_KEY_OP_SET, 0, true)));
  TEST_ASSERT_EQUAL_UINT8(LINK_STATUS_REFUSED, lastKeyStatus(bt));
  TEST_ASSERT_FALSE(linkKeyConfig.keySet);
}

static void test_set_key_over_usb_then_update_and_clear_over_encrypted_bluetooth() {
  hostSend(usb, usbParser, vendor(COMMAND_HOST_SET_LINK_KEY,
                                  setKeyParams(LINK_KEY_OP_SET, LINK_KEY_FLAG_REQUIRE_BLUETOOTH, true)));
  TEST_ASSERT_EQUAL_UINT8(LINK_STATUS_OK, lastKeyStatus(usb));
  TEST_ASSERT_TRUE(linkKeyConfig.keySet);
  TEST_ASSERT_TRUE(linkKeyConfig.requireOnBluetooth);
  TEST_ASSERT_EQUAL_UINT8_ARRAY(testKey().data(), linkKeyConfig.key, KEY_LEN);
  TEST_ASSERT_EQUAL_INT(0, commandCount);  // consumed by the link layer

  Host host = handshake(bt, btParser);
  host.open(bt);
  hostSend(bt, btParser, host.seal(vendor(COMMAND_HOST_SET_LINK_KEY, setKeyParams(LINK_KEY_OP_SET_FLAGS, 0, false))));
  TEST_ASSERT_EQUAL_UINT8(LINK_STATUS_OK, lastKeyStatus(bt, &host));
  TEST_ASSERT_FALSE(linkKeyConfig.requireOnBluetooth);
  hostSend(bt, btParser, host.seal(vendor(COMMAND_HOST_SET_LINK_KEY, setKeyParams(LINK_KEY_OP_CLEAR, 0, false))));
  TEST_ASSERT_EQUAL_UINT8(LINK_STATUS_OK, lastKeyStatus(bt, &host));
  TEST_ASSERT_FALSE(linkKeyConfig.keySet);
}

static void test_set_key_storage_failure_keeps_old_config() {
  linkKeyStoreFailNextSave = true;
  hostSend(usb, usbParser, vendor(COMMAND_HOST_SET_LINK_KEY, setKeyParams(LINK_KEY_OP_SET, 0, true)));
  TEST_ASSERT_EQUAL_UINT8(LINK_STATUS_STORAGE_ERROR, lastKeyStatus(usb));
  TEST_ASSERT_FALSE(linkKeyConfig.keySet);
}

static void test_malformed_set_key_is_refused() {
  hostSend(usb, usbParser, vendor(COMMAND_HOST_SET_LINK_KEY, Bytes{LINK_KEY_OP_SET, 0, 1, 2, 3}));
  TEST_ASSERT_EQUAL_UINT8(LINK_STATUS_REFUSED, lastKeyStatus(usb));
  hostSend(usb, usbParser, vendor(COMMAND_HOST_SET_LINK_KEY, Bytes{LINK_KEY_OP_SET_FLAGS, 1}));
  TEST_ASSERT_EQUAL_UINT8(LINK_STATUS_REFUSED, lastKeyStatus(usb));  // no key to update
}

static void test_new_handshake_replaces_session_keys() {
  provision(false);
  Host first = handshake(bt, btParser);
  first.open(bt);
  Host second = handshake(bt, btParser);
  second.open(bt);
  hostSend(bt, btParser, first.seal(vendor(COMMAND_HOST_DESIRED_STATE, Bytes(sizeof(HostDesiredState), 5))));
  TEST_ASSERT_EQUAL_INT(0, commandCount);
  hostSend(bt, btParser, second.seal(vendor(COMMAND_HOST_DESIRED_STATE, Bytes(sizeof(HostDesiredState), 6))));
  TEST_ASSERT_EQUAL_INT(1, commandCount);
}

static int runLinkSessionTests() {
  UNITY_BEGIN();
  RUN_TEST(test_hello_without_key_reports_no_key_and_stays_plaintext);
  RUN_TEST(test_handshake_encrypts_ack_then_sends_encrypted_hello);
  RUN_TEST(test_encrypted_commands_and_ax25_are_dispatched_once);
  RUN_TEST(test_forged_frame_is_ignored_but_still_acked);
  RUN_TEST(test_outbound_radio_data_is_encrypted_per_session);
  RUN_TEST(test_required_bluetooth_drops_plaintext_and_redacts_hello);
  RUN_TEST(test_required_bluetooth_works_after_handshake);
  RUN_TEST(test_plaintext_fallback_when_not_required);
  RUN_TEST(test_set_key_refused_over_plaintext_bluetooth);
  RUN_TEST(test_set_key_over_usb_then_update_and_clear_over_encrypted_bluetooth);
  RUN_TEST(test_set_key_storage_failure_keeps_old_config);
  RUN_TEST(test_malformed_set_key_is_refused);
  RUN_TEST(test_new_handshake_replaces_session_keys);
  return UNITY_END();
}

#ifdef PIO_NATIVE_TEST
int main(int, char **) {
  return runLinkSessionTests();
}
#else
void setup() {
  runLinkSessionTests();
}

void loop() {}
#endif
