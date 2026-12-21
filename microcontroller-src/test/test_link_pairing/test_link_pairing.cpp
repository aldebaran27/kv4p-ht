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

// End-to-end tests of Bluetooth pairing (linkPairing.h): the test plays the phone
// byte for byte. Vectors match tools/crypto_vectors.py.

#include <Arduino.h>
#include <unity.h>
#include <cstdio>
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

static int rememberButtonCalls = 0;
static void countRememberButton() { rememberButtonCalls++; }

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
  nativeMillis() = 1000;
  pairWindowUntilMs = PAIR_WINDOW_MS;
  pairButtonWasDown = false;
  linkPairingBoardHasButton = false;
  linkPairingRememberButton = &countRememberButton;
  rememberButtonCalls = 0;
  ledPairingFlashUntilMs = 0;
  linkPairingReset();
}

void tearDown() {}

static void test_pairing_led_blinks_count_each_colour() {
  // Colours from the reference vectors: purple, purple, purple, blue -> 5, 5, 5, 3 blinks.
  const uint8_t colours[4] = {4, 4, 4, 2};
  int blinks[4] = {0, 0, 0, 0};
  int step = 0;
  bool wasOn = false, inStep = false;
  uint32_t cycle = PAIR_CYCLE_PAUSE_MS + 3 * PAIR_STEP_GAP_MS
      + 3 * pairingStepMs(4) + pairingStepMs(2);
  for (uint32_t t = 0; t < cycle; t += 50) {
    PairingLedFrame f = pairingLedFrame(colours, t);
    if (f.colour >= 0) {
      if (!inStep) inStep = true;
      TEST_ASSERT_EQUAL_INT8(colours[step], f.colour);  // colour held for the whole step
      if (f.builtinOn && !wasOn) blinks[step]++;
    } else if (inStep) {
      inStep = false;
      step++;
    }
    wasOn = f.builtinOn;
  }
  TEST_ASSERT_EQUAL_INT(4, step);
  TEST_ASSERT_EQUAL_INT(5, blinks[0]);
  TEST_ASSERT_EQUAL_INT(5, blinks[1]);
  TEST_ASSERT_EQUAL_INT(5, blinks[2]);
  TEST_ASSERT_EQUAL_INT(3, blinks[3]);
  // The pattern repeats.
  TEST_ASSERT_EQUAL_INT8(4, pairingLedFrame(colours, cycle).colour);
  TEST_ASSERT_TRUE(pairingLedFrame(colours, cycle).builtinOn);
  // Red is one blink, white six.
  TEST_ASSERT_EQUAL_UINT32(PAIR_BLINK_ON_MS, pairingStepMs(0));
  TEST_ASSERT_EQUAL_UINT32(6 * (PAIR_BLINK_ON_MS + PAIR_BLINK_OFF_MS) - PAIR_BLINK_OFF_MS, pairingStepMs(5));
}

static Bytes hexBytes(const char *hex) {
  Bytes out;
  for (size_t i = 0; hex[i] && hex[i + 1]; i += 2) {
    unsigned v;
    sscanf(hex + i, "%2x", &v);
    out.push_back((uint8_t)v);
  }
  return out;
}

static Bytes seq(uint8_t from, size_t n) {
  Bytes b(n);
  for (size_t i = 0; i < n; i++) b[i] = (uint8_t)(from + i);
  return b;
}

static const char *HOST_PUB = "04515c3d6eb9e396b904d3feca7f54fdcd0cc1e997bf375dca515ad0a6c3b4035f4536be3a50f318fbf9a5475902a221502bef0d57e08c53b2cc0a56f17d9f9354";
static const char *DEVICE_PUB = "041f140146bfb1b251f84f4ddbe0d4cdcfd77afd984a9520e35794021f8312bb9eec995a08b1fa7704df3dcc0b50a9665263fb7711f95f9f8a449c5096e47c892b";

static void test_pairing_vectors() {
  Bytes hostPriv = seq(1, 32), devicePriv = seq(0x21, 32);
  uint8_t hostPub[P256_PUB_LEN], devicePub[P256_PUB_LEN];
  TEST_ASSERT_TRUE(p256PublicFromPrivate(hostPriv.data(), hostPub));
  TEST_ASSERT_TRUE(p256PublicFromPrivate(devicePriv.data(), devicePub));
  TEST_ASSERT_EQUAL_UINT8_ARRAY(hexBytes(HOST_PUB).data(), hostPub, P256_PUB_LEN);
  TEST_ASSERT_EQUAL_UINT8_ARRAY(hexBytes(DEVICE_PUB).data(), devicePub, P256_PUB_LEN);
  uint8_t commit[PAIR_COMMIT_LEN];
  pairCommit(hostPub, commit);
  TEST_ASSERT_EQUAL_UINT8_ARRAY(hexBytes("2f87e1c6b62e5826ee072dab494ca9a2bd9bcb756f024e50b9b68a1bb46fe2eb").data(), commit, 32);
  uint8_t s1[32], s2[32];
  TEST_ASSERT_TRUE(p256Shared(hostPriv.data(), devicePub, s1));
  TEST_ASSERT_TRUE(p256Shared(devicePriv.data(), hostPub, s2));
  TEST_ASSERT_EQUAL_UINT8_ARRAY(s1, s2, 32);
  TEST_ASSERT_EQUAL_UINT8_ARRAY(hexBytes("4fe243908f378aa1c2a69538822e6ed908c3225d8692575507c649901245150a").data(), s1, 32);
  PairKeys keys;
  pairDeriveKeys(s1, hostPub, devicePub, keys);
  TEST_ASSERT_EQUAL_UINT8_ARRAY(hexBytes("43f19392f87f9d306887c34fc492150f98556b8bcd304ddb54f4585be9c7f340").data(), keys.linkKey, 32);
  TEST_ASSERT_EQUAL_UINT8_ARRAY(hexBytes("43cbef0b056f1efba191f64826512e06ac9b4d8fabf22777e23001eee928c617").data(), keys.sasKey, 32);
  TEST_ASSERT_EQUAL_UINT8_ARRAY(hexBytes("e8f34a7f00f0ccfc5345791faf0d3676e8ba849647d55989fec05a23c1d219d1").data(), keys.confirmKey, 32);
  uint8_t colours[PAIR_COLOURS];
  pairColours(keys.sasKey, colours);
  const uint8_t expectedColours[] = {4, 4, 4, 2};
  TEST_ASSERT_EQUAL_UINT8_ARRAY(expectedColours, colours, 4);
  uint8_t confirm[PAIR_CONFIRM_LEN];
  pairHostConfirm(keys.confirmKey, confirm);
  TEST_ASSERT_EQUAL_UINT8_ARRAY(hexBytes("bf141484393e50ca4f22760fb0041525").data(), confirm, 16);
}

static void test_invalid_peer_point_is_refused() {
  Bytes priv = seq(1, 32);
  Bytes bad = hexBytes(DEVICE_PUB);
  bad[64] ^= 1;  // no longer on the curve
  uint8_t shared[32];
  TEST_ASSERT_FALSE(p256Shared(priv.data(), bad.data(), shared));
}

// The phone's side of one pairing.
struct Phone {
  Bytes priv = seq(1, 32);
  uint8_t pub[P256_PUB_LEN];
  PairKeys keys;
  uint8_t colours[PAIR_COLOURS];
  Phone() { p256PublicFromPrivate(priv.data(), pub); }

  Bytes commitFrame() {
    uint8_t c[PAIR_COMMIT_LEN];
    pairCommit(pub, c);
    Bytes p = {PAIR_OP_COMMIT};
    p.insert(p.end(), c, c + sizeof(c));
    return vendor(COMMAND_HOST_PAIR, p);
  }
  Bytes revealFrame() {
    Bytes p = {PAIR_OP_REVEAL};
    p.insert(p.end(), pub, pub + sizeof(pub));
    return vendor(COMMAND_HOST_PAIR, p);
  }
  Bytes confirmFrame() {
    uint8_t mac[PAIR_CONFIRM_LEN];
    pairHostConfirm(keys.confirmKey, mac);
    Bytes p = {PAIR_OP_CONFIRM};
    p.insert(p.end(), mac, mac + sizeof(mac));
    return vendor(COMMAND_HOST_PAIR, p);
  }
  void deriveFrom(const uint8_t *devicePub) {
    uint8_t shared[32];
    TEST_ASSERT_TRUE(p256Shared(priv.data(), devicePub, shared));
    pairDeriveKeys(shared, pub, devicePub, keys);
    pairColours(keys.sasKey, colours);
  }
};

// Returns the payloads of COMMAND_PAIR replies written to `s`, and clears it.
static std::vector<Bytes> pairReplies(PipeStream &s) {
  std::vector<Bytes> out;
  for (const Bytes &f : kissDecode(s.out)) {
    if (kv4pVendorCommandOf(f.data(), f.size()) == COMMAND_PAIR) out.push_back(Bytes(f.begin() + 7, f.end()));
  }
  s.out.clear();
  return out;
}

// Runs COMMIT and REVEAL; returns the SHOWING reply.
static Bytes startPairing(Phone &phone) {
  hostSend(bt, btParser, phone.commitFrame());
  std::vector<Bytes> r = pairReplies(bt);
  TEST_ASSERT_EQUAL_UINT32(1, r.size());
  TEST_ASSERT_EQUAL_UINT8(PAIR_REPLY_KEY, r[0][0]);
  TEST_ASSERT_EQUAL_UINT8(PAIR_STATUS_OK, r[0][1]);
  TEST_ASSERT_EQUAL_UINT32(2 + P256_PUB_LEN, r[0].size());
  phone.deriveFrom(r[0].data() + 2);
  hostSend(bt, btParser, phone.revealFrame());
  r = pairReplies(bt);
  TEST_ASSERT_EQUAL_UINT32(1, r.size());
  TEST_ASSERT_EQUAL_UINT8(PAIR_REPLY_SHOWING, r[0][0]);
  return r[0];
}

static void test_pairing_sets_key_and_link_handshake_works() {
  Phone phone;
  Bytes showing = startPairing(phone);
  TEST_ASSERT_EQUAL_UINT8(PAIR_STATUS_OK, showing[1]);
  TEST_ASSERT_EQUAL_UINT8(0, showing[2]);  // no button on this board
  TEST_ASSERT_TRUE(ledPairingActive);
  TEST_ASSERT_EQUAL_UINT8_ARRAY(phone.colours, ledPairingColours, PAIR_COLOURS);

  hostSend(bt, btParser, phone.confirmFrame());
  std::vector<Bytes> r = pairReplies(bt);
  TEST_ASSERT_EQUAL_UINT8(PAIR_REPLY_RESULT, r[0][0]);
  TEST_ASSERT_EQUAL_UINT8(PAIR_STATUS_OK, r[0][1]);
  TEST_ASSERT_TRUE(linkKeyConfig.keySet);
  TEST_ASSERT_EQUAL_UINT8_ARRAY(phone.keys.linkKey, linkKeyConfig.key, KEY_LEN);
  TEST_ASSERT_FALSE(ledPairingActive);
  TEST_ASSERT_FALSE(linkPairingWindowOpen());  // one pairing per window

  // The normal link handshake now works with the paired key.
  Bytes hostNonce(HANDSHAKE_NONCE_LEN, 0x42);
  hostSend(bt, btParser, vendor(COMMAND_HOST_LINK_HELLO, hostNonce));
  std::vector<Bytes> frames = kissDecode(bt.out);
  TEST_ASSERT_EQUAL_UINT8(LINK_STATUS_OK, frames[0][7]);
  SessionKeys keys;
  deriveSessionKeys(phone.keys.linkKey, hostNonce.data(), frames[0].data() + 8, keys);
  uint8_t confirm[CONFIRM_LEN];
  deviceConfirm(keys, confirm);
  TEST_ASSERT_EQUAL_UINT8_ARRAY(confirm, frames[0].data() + 8 + HANDSHAKE_NONCE_LEN, CONFIRM_LEN);
}

static void test_pairing_replaces_existing_key_and_keeps_require_flag() {
  linkKeyConfig.keySet = true;
  linkKeyConfig.requireOnBluetooth = true;
  memset(linkKeyConfig.key, 0x77, KEY_LEN);
  Phone phone;
  startPairing(phone);  // plaintext pairing is accepted even when encryption is required
  hostSend(bt, btParser, phone.confirmFrame());
  TEST_ASSERT_EQUAL_UINT8(PAIR_STATUS_OK, pairReplies(bt)[0][1]);
  TEST_ASSERT_EQUAL_UINT8_ARRAY(phone.keys.linkKey, linkKeyConfig.key, KEY_LEN);
  TEST_ASSERT_TRUE(linkKeyConfig.requireOnBluetooth);
}

static void test_window_closed_after_two_minutes() {
  nativeMillis() = PAIR_WINDOW_MS + 1;
  Phone phone;
  hostSend(bt, btParser, phone.commitFrame());
  std::vector<Bytes> r = pairReplies(bt);
  TEST_ASSERT_EQUAL_UINT8(PAIR_STATUS_WINDOW_CLOSED, r[0][1]);
  TEST_ASSERT_EQUAL_UINT32(2, r[0].size());
}

static void test_button_hold_reopens_window_only_without_a_phone() {
  nativeMillis() = PAIR_WINDOW_MS + 1000;
  TEST_ASSERT_FALSE(linkPairingWindowOpen());
  // With a phone connected the button is PTT: holding it does nothing.
  linkPairingLoop(true, true);
  nativeMillis() += PAIR_BUTTON_HOLD_MS + 100;
  linkPairingLoop(true, true);
  TEST_ASSERT_FALSE(linkPairingWindowOpen());
  linkPairingLoop(false, false);
  // No phone: a 5 s hold opens it and flashes the LED.
  linkPairingLoop(true, false);
  nativeMillis() += PAIR_BUTTON_HOLD_MS - 100;
  linkPairingLoop(true, false);
  TEST_ASSERT_FALSE(linkPairingWindowOpen());
  nativeMillis() += 200;
  linkPairingLoop(true, false);
  TEST_ASSERT_TRUE(linkPairingWindowOpen());
  TEST_ASSERT_TRUE((int32_t)(ledPairingFlashUntilMs - (uint32_t)millis()) > 0);
}

static void test_wrong_commitment_is_refused() {
  Phone phone, other;
  other.priv = seq(9, 32);
  p256PublicFromPrivate(other.priv.data(), other.pub);
  hostSend(bt, btParser, phone.commitFrame());
  pairReplies(bt);
  hostSend(bt, btParser, other.revealFrame());  // a different key than committed to
  std::vector<Bytes> r = pairReplies(bt);
  TEST_ASSERT_EQUAL_UINT8(PAIR_REPLY_SHOWING, r[0][0]);
  TEST_ASSERT_EQUAL_UINT8(PAIR_STATUS_BAD_REQUEST, r[0][1]);
  TEST_ASSERT_FALSE(ledPairingActive);
}

static void test_wrong_confirm_is_rejected_and_key_unchanged() {
  Phone phone;
  startPairing(phone);
  Bytes p = {PAIR_OP_CONFIRM};
  p.insert(p.end(), PAIR_CONFIRM_LEN, 0x00);
  hostSend(bt, btParser, vendor(COMMAND_HOST_PAIR, p));
  TEST_ASSERT_EQUAL_UINT8(PAIR_STATUS_REJECTED, pairReplies(bt)[0][1]);
  TEST_ASSERT_FALSE(linkKeyConfig.keySet);
}

static void test_board_with_button_needs_a_press() {
  linkPairingBoardHasButton = true;
  Phone phone;
  Bytes showing = startPairing(phone);
  TEST_ASSERT_EQUAL_UINT8(1, showing[2]);
  hostSend(bt, btParser, phone.confirmFrame());
  TEST_ASSERT_EQUAL_UINT8(PAIR_STATUS_BUTTON_REQUIRED, pairReplies(bt)[0][1]);
  TEST_ASSERT_FALSE(linkKeyConfig.keySet);
  TEST_ASSERT_TRUE(ledPairingActive);
  linkPairingLoop(true, true);  // user presses the radio's button
  hostSend(bt, btParser, phone.confirmFrame());
  TEST_ASSERT_EQUAL_UINT8(PAIR_STATUS_OK, pairReplies(bt)[0][1]);
  TEST_ASSERT_EQUAL_UINT8_ARRAY(phone.keys.linkKey, linkKeyConfig.key, KEY_LEN);
}

static void test_button_is_only_required_after_one_has_been_seen() {
  // A board that has never seen a press (no button fitted) pairs without one.
  Phone phone;
  Bytes showing = startPairing(phone);
  TEST_ASSERT_EQUAL_UINT8(0, showing[2]);
  linkPairingLoop(false, true);
  TEST_ASSERT_FALSE(linkPairingBoardHasButton);
  TEST_ASSERT_EQUAL_INT(0, rememberButtonCalls);
  linkPairingReset();
  // The first real press (here as PTT while a phone is connected) is remembered once.
  linkPairingLoop(true, true);
  linkPairingLoop(true, true);
  linkPairingLoop(false, true);
  linkPairingLoop(true, true);
  TEST_ASSERT_TRUE(linkPairingBoardHasButton);
  TEST_ASSERT_EQUAL_INT(1, rememberButtonCalls);
  linkPairingLoop(false, true);
  // From then on pairing asks for a press.
  Phone second;
  showing = startPairing(second);
  TEST_ASSERT_EQUAL_UINT8(1, showing[2]);
  hostSend(bt, btParser, second.confirmFrame());
  TEST_ASSERT_EQUAL_UINT8(PAIR_STATUS_BUTTON_REQUIRED, pairReplies(bt)[0][1]);
}

static void test_storage_failure_reports_and_keeps_old_key() {
  Phone phone;
  startPairing(phone);
  linkKeyStoreFailNextSave = true;
  hostSend(bt, btParser, phone.confirmFrame());
  TEST_ASSERT_EQUAL_UINT8(PAIR_STATUS_STORAGE_ERROR, pairReplies(bt)[0][1]);
  TEST_ASSERT_FALSE(linkKeyConfig.keySet);
}

static void test_pairing_times_out_and_disconnect_cancels() {
  Phone phone;
  startPairing(phone);
  nativeMillis() += PAIR_STAGE_TIMEOUT_MS + 1;
  linkPairingLoop(false, true);
  std::vector<Bytes> r = pairReplies(bt);
  TEST_ASSERT_EQUAL_UINT8(PAIR_REPLY_RESULT, r[0][0]);
  TEST_ASSERT_EQUAL_UINT8(PAIR_STATUS_TIMEOUT, r[0][1]);
  TEST_ASSERT_FALSE(ledPairingActive);

  nativeMillis() = 1000;
  Phone again;
  startPairing(again);
  linkResetSession(protocolBtSession);  // phone went away
  TEST_ASSERT_FALSE(ledPairingActive);
  TEST_ASSERT_EQUAL_INT(PAIR_IDLE, pairing.stage);
}

static void test_second_session_is_busy_while_pairing() {
  Phone phone;
  startPairing(phone);
  Phone other;
  hostSend(usb, usbParser, other.commitFrame());
  std::vector<Bytes> r = pairReplies(usb);
  TEST_ASSERT_EQUAL_UINT8(PAIR_STATUS_BUSY, r[0][1]);
  TEST_ASSERT_TRUE(ledPairingActive);
}

static int runLinkPairingTests() {
  UNITY_BEGIN();
  RUN_TEST(test_pairing_vectors);
  RUN_TEST(test_pairing_led_blinks_count_each_colour);
  RUN_TEST(test_button_is_only_required_after_one_has_been_seen);
  RUN_TEST(test_invalid_peer_point_is_refused);
  RUN_TEST(test_pairing_sets_key_and_link_handshake_works);
  RUN_TEST(test_pairing_replaces_existing_key_and_keeps_require_flag);
  RUN_TEST(test_window_closed_after_two_minutes);
  RUN_TEST(test_button_hold_reopens_window_only_without_a_phone);
  RUN_TEST(test_wrong_commitment_is_refused);
  RUN_TEST(test_wrong_confirm_is_rejected_and_key_unchanged);
  RUN_TEST(test_board_with_button_needs_a_press);
  RUN_TEST(test_storage_failure_reports_and_keeps_old_key);
  RUN_TEST(test_pairing_times_out_and_disconnect_cancels);
  RUN_TEST(test_second_session_is_busy_while_pairing);
  return UNITY_END();
}

#ifdef PIO_NATIVE_TEST
int main(int, char **) {
  return runLinkPairingTests();
}
#else
void setup() {
  runLinkPairingTests();
}

void loop() {}
#endif
