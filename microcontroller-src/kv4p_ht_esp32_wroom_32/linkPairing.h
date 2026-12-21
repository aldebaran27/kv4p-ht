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
#pragma once

#include "pairingLed.h"

// Bluetooth pairing: sets the link key without USB. Included by linkSession.h.
//
// The radio only pairs inside a window that needs someone physically present:
// the first 2 minutes after power-on, or 2 minutes after a button is held for
// 5 seconds while no phone is connected. P-256 ECDH keeps the key from anyone
// listening; a commitment stops a man-in-the-middle from choosing keys that
// make the check below pass; the radio shows a four-step code (colours on the
// RGB LED, and 1-6 blinks per step on the built-in LED, see pairingLed.h) that
// the phone also shows, and the user confirms they match. Once the radio has
// seen its button pressed, the user also presses it, so the radio itself only
// accepts a pairing a person approved. A successful pairing replaces any
// existing key and closes the window.
//
//   host   -> COMMAND_HOST_PAIR  COMMIT  commit[32] = SHA-256("kv4p pair commit v1" || hostPub)
//   device -> COMMAND_PAIR       KEY     status, devicePub[65]
//   host   -> COMMAND_HOST_PAIR  REVEAL  hostPub[65]
//   device -> COMMAND_PAIR       SHOWING status, needsButton     (LEDs show the code)
//   host   -> COMMAND_HOST_PAIR  CONFIRM mac[16]                (user said the code matches)
//   device -> COMMAND_PAIR       RESULT  status                 (OK: key saved)
//   host   -> COMMAND_HOST_PAIR  CANCEL
//
// The host then runs the normal link handshake with the new key.

static constexpr uint8_t PAIR_OP_COMMIT = 1;
static constexpr uint8_t PAIR_OP_REVEAL = 2;
static constexpr uint8_t PAIR_OP_CONFIRM = 3;
static constexpr uint8_t PAIR_OP_CANCEL = 4;

static constexpr uint8_t PAIR_REPLY_KEY = 1;
static constexpr uint8_t PAIR_REPLY_SHOWING = 2;
static constexpr uint8_t PAIR_REPLY_RESULT = 3;

static constexpr uint8_t PAIR_STATUS_OK = 0;
static constexpr uint8_t PAIR_STATUS_WINDOW_CLOSED = 1;
static constexpr uint8_t PAIR_STATUS_BUSY = 2;
static constexpr uint8_t PAIR_STATUS_BAD_REQUEST = 3;
static constexpr uint8_t PAIR_STATUS_REJECTED = 4;
static constexpr uint8_t PAIR_STATUS_BUTTON_REQUIRED = 5;
static constexpr uint8_t PAIR_STATUS_STORAGE_ERROR = 6;
static constexpr uint8_t PAIR_STATUS_TIMEOUT = 7;

static constexpr uint32_t PAIR_WINDOW_MS = 120000;
static constexpr uint32_t PAIR_BUTTON_HOLD_MS = 5000;
static constexpr uint32_t PAIR_STAGE_TIMEOUT_MS = 90000;
static constexpr uint32_t PAIR_WINDOW_FLASH_MS = 1500;


enum PairStage : uint8_t { PAIR_IDLE, PAIR_COMMITTED, PAIR_SHOWING };

struct PairingState {
  ProtocolSession *session;
  PairStage stage;
  uint32_t stageStartedMs;
  uint8_t commit[kv4pcrypto::PAIR_COMMIT_LEN];
  uint8_t devicePriv[kv4pcrypto::P256_PRIV_LEN];
  uint8_t devicePub[kv4pcrypto::P256_PUB_LEN];
  kv4pcrypto::PairKeys keys;
  bool needsButton;
  bool buttonPressed;
};

PairingState pairing = {nullptr, PAIR_IDLE, 0, {0}, {0}, {0}, {{0}, {0}, {0}}, false, false};

// The window is open while millis() is before this (wrap-safe comparison).
uint32_t pairWindowUntilMs = PAIR_WINDOW_MS;  // open at power-on
uint32_t pairButtonDownSinceMs = 0;
bool pairButtonWasDown = false;
// Every board config lists the optional button pins, so a configured pin doesn't
// mean a button is fitted. Instead the radio remembers once it has seen a real
// press; from then on pairing needs a press to confirm. Loaded in setup().
bool linkPairingBoardHasButton = false;
// Called once, the first time a press is seen, to remember it across restarts.
void (*linkPairingRememberButton)() = nullptr;

// Read by led.h: the colour sequence while pairing, and a white flash when the
// button opens the window.
bool ledPairingActive = false;
uint8_t ledPairingColours[kv4pcrypto::PAIR_COLOURS] = {0};
uint32_t ledPairingStartedMs = 0;
uint32_t ledPairingFlashUntilMs = 0;

inline bool linkPairingWindowOpen() {
  return (int32_t)(pairWindowUntilMs - (uint32_t)millis()) > 0;
}

inline void linkPairingReset() {
  kv4pcrypto::secureZero(&pairing, sizeof(pairing));
  pairing.session = nullptr;
  pairing.stage = PAIR_IDLE;
  ledPairingActive = false;
}

inline void linkPairingReply(ProtocolSession &session, uint8_t op, const uint8_t *data, size_t len) {
  if (session.stream == nullptr) return;
  uint8_t buf[1 + 1 + kv4pcrypto::P256_PUB_LEN];
  buf[0] = op;
  memcpy(buf + 1, data, len);
  sendKv4pVendorFrame(*session.stream, COMMAND_PAIR, buf, 1 + len);
}

inline void linkPairingStatus(ProtocolSession &session, uint8_t op, uint8_t status) {
  linkPairingReply(session, op, &status, 1);
}

inline void linkPairingCommit(ProtocolSession &session, const uint8_t *data, size_t len) {
  if (len != kv4pcrypto::PAIR_COMMIT_LEN) {
    linkPairingStatus(session, PAIR_REPLY_KEY, PAIR_STATUS_BAD_REQUEST);
    return;
  }
  if (!linkPairingWindowOpen()) {
    linkPairingStatus(session, PAIR_REPLY_KEY, PAIR_STATUS_WINDOW_CLOSED);
    return;
  }
  if (pairing.stage != PAIR_IDLE && pairing.session != &session) {
    linkPairingStatus(session, PAIR_REPLY_KEY, PAIR_STATUS_BUSY);
    return;
  }
  linkPairingReset();
  if (!kv4pcrypto::p256Generate(pairing.devicePriv, pairing.devicePub)) {
    linkPairingReset();
    linkPairingStatus(session, PAIR_REPLY_KEY, PAIR_STATUS_BAD_REQUEST);
    return;
  }
  memcpy(pairing.commit, data, kv4pcrypto::PAIR_COMMIT_LEN);
  pairing.session = &session;
  pairing.stage = PAIR_COMMITTED;
  pairing.stageStartedMs = millis();
  uint8_t reply[1 + kv4pcrypto::P256_PUB_LEN];
  reply[0] = PAIR_STATUS_OK;
  memcpy(reply + 1, pairing.devicePub, kv4pcrypto::P256_PUB_LEN);
  linkPairingReply(session, PAIR_REPLY_KEY, reply, sizeof(reply));
}

inline void linkPairingReveal(ProtocolSession &session, const uint8_t *hostPub, size_t len) {
  if (pairing.stage != PAIR_COMMITTED || pairing.session != &session
      || len != kv4pcrypto::P256_PUB_LEN) {
    linkPairingStatus(session, PAIR_REPLY_SHOWING, PAIR_STATUS_BAD_REQUEST);
    return;
  }
  uint8_t expected[kv4pcrypto::PAIR_COMMIT_LEN];
  kv4pcrypto::pairCommit(hostPub, expected);
  uint8_t shared[kv4pcrypto::P256_SHARED_LEN];
  bool ok = kv4pcrypto::constantTimeEqual(expected, pairing.commit, sizeof(expected))
    && kv4pcrypto::p256Shared(pairing.devicePriv, hostPub, shared);
  if (!ok) {
    linkPairingReset();
    linkPairingStatus(session, PAIR_REPLY_SHOWING, PAIR_STATUS_BAD_REQUEST);
    return;
  }
  kv4pcrypto::pairDeriveKeys(shared, hostPub, pairing.devicePub, pairing.keys);
  kv4pcrypto::secureZero(shared, sizeof(shared));
  kv4pcrypto::secureZero(pairing.devicePriv, sizeof(pairing.devicePriv));
  kv4pcrypto::pairColours(pairing.keys.sasKey, ledPairingColours);
  pairing.stage = PAIR_SHOWING;
  pairing.stageStartedMs = millis();
  pairing.needsButton = linkPairingBoardHasButton;
  pairing.buttonPressed = false;
  ledPairingStartedMs = millis();
  ledPairingActive = true;
  uint8_t reply[2] = {PAIR_STATUS_OK, (uint8_t)(pairing.needsButton ? 1 : 0)};
  linkPairingReply(session, PAIR_REPLY_SHOWING, reply, sizeof(reply));
}

inline void linkPairingConfirm(ProtocolSession &session, const uint8_t *mac, size_t len) {
  if (pairing.stage != PAIR_SHOWING || pairing.session != &session
      || len != kv4pcrypto::PAIR_CONFIRM_LEN) {
    linkPairingStatus(session, PAIR_REPLY_RESULT, PAIR_STATUS_BAD_REQUEST);
    return;
  }
  uint8_t expected[kv4pcrypto::PAIR_CONFIRM_LEN];
  kv4pcrypto::pairHostConfirm(pairing.keys.confirmKey, expected);
  if (!kv4pcrypto::constantTimeEqual(expected, mac, sizeof(expected))) {
    linkPairingReset();
    linkPairingStatus(session, PAIR_REPLY_RESULT, PAIR_STATUS_REJECTED);
    return;
  }
  if (pairing.needsButton && !pairing.buttonPressed) {
    // Stay in SHOWING: the user can press the button and confirm again.
    linkPairingStatus(session, PAIR_REPLY_RESULT, PAIR_STATUS_BUTTON_REQUIRED);
    return;
  }
  LinkKeyConfig next = linkKeyConfig;
  next.keySet = true;  // requireOnBluetooth carries over from the previous key
  memcpy(next.key, pairing.keys.linkKey, kv4pcrypto::KEY_LEN);
  uint8_t status = PAIR_STATUS_STORAGE_ERROR;
  if (linkKeyStoreSave(next)) {
    linkKeyConfig = next;
    status = PAIR_STATUS_OK;
    pairWindowUntilMs = millis();  // one pairing per window
  }
  kv4pcrypto::secureZero(&next, sizeof(next));
  linkPairingReset();
  linkPairingStatus(session, PAIR_REPLY_RESULT, status);
}

inline void linkHandlePair(ProtocolSession &session, const uint8_t *params, size_t len) {
  if (session.stream == nullptr || len < 1) return;
  const uint8_t *data = params + 1;
  size_t dataLen = len - 1;
  switch (params[0]) {
    case PAIR_OP_COMMIT: linkPairingCommit(session, data, dataLen); break;
    case PAIR_OP_REVEAL: linkPairingReveal(session, data, dataLen); break;
    case PAIR_OP_CONFIRM: linkPairingConfirm(session, data, dataLen); break;
    case PAIR_OP_CANCEL:
      if (pairing.session == &session) linkPairingReset();
      break;
    default: break;
  }
}

// The session's transport went away or restarted.
inline void linkPairingSessionClosed(ProtocolSession &session) {
  if (pairing.session == &session) linkPairingReset();
}

// Call every loop with the debounced button state and whether any phone is connected.
inline void linkPairingLoop(bool buttonDown, bool anyHostConnected) {
  uint32_t now = millis();
  if (buttonDown && !linkPairingBoardHasButton) {
    // A pin with nothing attached is pulled up and never reads as pressed.
    linkPairingBoardHasButton = true;
    if (linkPairingRememberButton != nullptr) linkPairingRememberButton();
  }
  if (pairing.stage == PAIR_SHOWING && buttonDown) {
    pairing.buttonPressed = true;
  }
  if (pairing.stage != PAIR_IDLE && now - pairing.stageStartedMs > PAIR_STAGE_TIMEOUT_MS) {
    ProtocolSession *session = pairing.session;
    linkPairingReset();
    if (session != nullptr) linkPairingStatus(*session, PAIR_REPLY_RESULT, PAIR_STATUS_TIMEOUT);
  }
  // Holding a button for 5 s with no phone connected opens the window again.
  // (With a phone connected the button is PTT, so it must not do this.)
  if (buttonDown && !anyHostConnected) {
    if (!pairButtonWasDown) {
      pairButtonDownSinceMs = now;
    } else if (now - pairButtonDownSinceMs >= PAIR_BUTTON_HOLD_MS && !linkPairingWindowOpen()) {
      pairWindowUntilMs = now + PAIR_WINDOW_MS;
      ledPairingFlashUntilMs = now + PAIR_WINDOW_FLASH_MS;
    }
  }
  pairButtonWasDown = buttonDown && !anyHostConnected;
}
