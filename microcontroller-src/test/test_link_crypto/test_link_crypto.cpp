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

// Vectors come from tools/crypto_vectors.py and are shared with the Android tests.

#include <Arduino.h>
#include <unity.h>

#include "linkCrypto.h"

using namespace kv4pcrypto;

void setUp() {}
void tearDown() {}

static void fromHex(const char *hex, uint8_t *out, size_t len) {
  for (size_t i = 0; i < len; i++) {
    unsigned v = 0;
    sscanf(hex + 2 * i, "%2x", &v);
    out[i] = (uint8_t)v;
  }
}

static void sequence(uint8_t *out, size_t len, uint8_t start) {
  for (size_t i = 0; i < len; i++) out[i] = (uint8_t)(start + i);
}

static void deriveVectorKeys(SessionKeys &keys) {
  uint8_t linkKey[KEY_LEN], hostNonce[16], deviceNonce[16];
  sequence(linkKey, sizeof(linkKey), 0x00);
  sequence(hostNonce, sizeof(hostNonce), 0x40);
  sequence(deviceNonce, sizeof(deviceNonce), 0x80);
  deriveSessionKeys(linkKey, hostNonce, deviceNonce, keys);
}

static const uint8_t INNER[] = {0x00, 'T', 'E', 'S', 'T', '-', 'A', 'X', '2', '5'};

static void test_session_keys_match_reference_vectors() {
  SessionKeys keys;
  deriveVectorKeys(keys);
  uint8_t expected[32];
  fromHex("21edefd79f81338c7d052008a335ff343e0a5ac3e3aa9f597c7a0788954c0340", expected, 32);
  TEST_ASSERT_EQUAL_UINT8_ARRAY(expected, keys.hostToDevice, 32);
  fromHex("6c8af383c7b5b44a5b0f4d3bdee75b26016a5f561df649bcedee0b350ed2f078", expected, 32);
  TEST_ASSERT_EQUAL_UINT8_ARRAY(expected, keys.deviceToHost, 32);
  uint8_t confirm[CONFIRM_LEN];
  deviceConfirm(keys, confirm);
  fromHex("0ad9f8c62b08c384c71195e1fa918f23", expected, 16);
  TEST_ASSERT_EQUAL_UINT8_ARRAY(expected, confirm, 16);
}

static void test_seal_matches_reference_vector() {
  SessionKeys keys;
  deriveVectorKeys(keys);
  LinkCipher hostSide;
  hostSide.activate(keys.hostToDevice, keys.deviceToHost);
  uint8_t out[64];
  size_t n = hostSide.seal(INNER, sizeof(INNER), out, sizeof(out));
  uint8_t expected[34];
  fromHex("01000000000000006a89392c8822da5fa9797c3923ce734bd49c4e672624c71fec1e", expected, 34);
  TEST_ASSERT_EQUAL_UINT32(34, n);
  TEST_ASSERT_EQUAL_UINT8_ARRAY(expected, out, 34);
}

static void test_device_opens_reference_frame_and_rejects_replay() {
  SessionKeys keys;
  deriveVectorKeys(keys);
  LinkCipher device;
  device.activate(keys.deviceToHost, keys.hostToDevice);
  uint8_t frame[34];
  fromHex("01000000000000006a89392c8822da5fa9797c3923ce734bd49c4e672624c71fec1e", frame, 34);
  uint8_t out[64];
  TEST_ASSERT_EQUAL_INT(sizeof(INNER), device.open(frame, sizeof(frame), out, sizeof(out)));
  TEST_ASSERT_EQUAL_UINT8_ARRAY(INNER, out, sizeof(INNER));
  TEST_ASSERT_EQUAL_INT(-1, device.open(frame, sizeof(frame), out, sizeof(out)));
}

static void test_host_opens_device_reference_frame() {
  SessionKeys keys;
  deriveVectorKeys(keys);
  LinkCipher host;
  host.activate(keys.hostToDevice, keys.deviceToHost);
  uint8_t frame[34];
  fromHex("07000000000000001210c546cebf5c8bb73225708b986a747958263b279f407ec888", frame, 34);
  uint8_t out[64];
  TEST_ASSERT_EQUAL_INT(sizeof(INNER), host.open(frame, sizeof(frame), out, sizeof(out)));
  TEST_ASSERT_EQUAL_UINT8_ARRAY(INNER, out, sizeof(INNER));
}

static void test_tampered_frame_is_rejected() {
  SessionKeys keys;
  deriveVectorKeys(keys);
  LinkCipher host, device;
  host.activate(keys.hostToDevice, keys.deviceToHost);
  device.activate(keys.deviceToHost, keys.hostToDevice);
  uint8_t sealed[64], out[64];
  size_t n = host.seal(INNER, sizeof(INNER), sealed, sizeof(sealed));
  for (size_t i = 0; i < n; i++) {
    uint8_t copy[64];
    memcpy(copy, sealed, n);
    copy[i] ^= 0x01;
    TEST_ASSERT_EQUAL_INT(-1, device.open(copy, n, out, sizeof(out)));
  }
  TEST_ASSERT_EQUAL_INT(sizeof(INNER), device.open(sealed, n, out, sizeof(out)));
}

static void test_wrong_key_and_inactive_cipher_reject() {
  SessionKeys keys;
  deriveVectorKeys(keys);
  LinkCipher host, wrong, inactive;
  host.activate(keys.hostToDevice, keys.deviceToHost);
  wrong.activate(keys.confirm, keys.confirm);
  uint8_t sealed[64], out[64];
  size_t n = host.seal(INNER, sizeof(INNER), sealed, sizeof(sealed));
  TEST_ASSERT_EQUAL_INT(-1, wrong.open(sealed, n, out, sizeof(out)));
  TEST_ASSERT_EQUAL_INT(-1, inactive.open(sealed, n, out, sizeof(out)));
  TEST_ASSERT_EQUAL_UINT32(0, inactive.seal(INNER, sizeof(INNER), sealed, sizeof(sealed)));
}

static void test_replay_window_accepts_reordering_within_window() {
  ReplayWindow w;
  TEST_ASSERT_FALSE(w.check(0));
  uint64_t order[] = {1, 3, 2, 10, 5, 4};
  for (uint64_t s : order) {
    TEST_ASSERT_TRUE(w.check(s));
    w.accept(s);
    TEST_ASSERT_FALSE(w.check(s));
  }
  TEST_ASSERT_TRUE(w.check(9));
  w.accept(100);
  TEST_ASSERT_FALSE(w.check(36));   // fell out of the 64-frame window
  TEST_ASSERT_TRUE(w.check(37));
  w.accept(1000);                   // big jump clears the bitmap
  TEST_ASSERT_TRUE(w.check(999));
  TEST_ASSERT_FALSE(w.check(1000));
}

static void test_reset_forgets_keys_and_sequence() {
  SessionKeys keys;
  deriveVectorKeys(keys);
  LinkCipher c;
  c.activate(keys.hostToDevice, keys.deviceToHost);
  c.reset();
  TEST_ASSERT_FALSE(c.active());
  uint8_t out[64];
  TEST_ASSERT_EQUAL_UINT32(0, c.seal(INNER, sizeof(INNER), out, sizeof(out)));
}

static int runLinkCryptoTests() {
  UNITY_BEGIN();
  RUN_TEST(test_session_keys_match_reference_vectors);
  RUN_TEST(test_seal_matches_reference_vector);
  RUN_TEST(test_device_opens_reference_frame_and_rejects_replay);
  RUN_TEST(test_host_opens_device_reference_frame);
  RUN_TEST(test_tampered_frame_is_rejected);
  RUN_TEST(test_wrong_key_and_inactive_cipher_reject);
  RUN_TEST(test_replay_window_accepts_reordering_within_window);
  RUN_TEST(test_reset_forgets_keys_and_sequence);
  return UNITY_END();
}

#ifdef PIO_NATIVE_TEST
int main(int, char **) {
  return runLinkCryptoTests();
}
#else
void setup() {
  runLinkCryptoTests();
}

void loop() {}
#endif
