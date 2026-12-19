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

// Link-encryption handshake and key management. Included at the end of
// protocol.h, which owns framing and calls linkHandleCommand() for every
// kv4p vendor command before normal dispatch.
//
// Handshake (always in plaintext, any session, any time):
//   host   -> COMMAND_HOST_LINK_HELLO  hostNonce[16]
//   device -> COMMAND_LINK_HELLO       status, deviceNonce[16], confirm[16]
// After the reply both sides switch this session to COMMAND_ENCRYPTED frames
// and the device re-sends HELLO, now encrypted and with the full device state.
//
// Pairing over Bluetooth, inside a window that needs physical presence: see linkPairing.h.
//
// Key management (USB, or a session that is already encrypted):
//   host   -> COMMAND_HOST_SET_LINK_KEY  op, flags[, key[32]]
//   device -> COMMAND_LINK_KEY_STATUS    status, keySet, flags

#include "linkPairing.h"
#include "otaUpdate.h"

static constexpr uint8_t LINK_STATUS_OK = 0;
static constexpr uint8_t LINK_STATUS_NO_KEY = 1;
static constexpr uint8_t LINK_STATUS_REFUSED = 2;
static constexpr uint8_t LINK_STATUS_STORAGE_ERROR = 3;

static constexpr uint8_t LINK_KEY_OP_CLEAR = 0;
static constexpr uint8_t LINK_KEY_OP_SET = 1;
static constexpr uint8_t LINK_KEY_OP_SET_FLAGS = 2;
static constexpr uint8_t LINK_KEY_FLAG_REQUIRE_BLUETOOTH = 1 << 0;

struct [[gnu::packed]] LinkHelloReply {
  uint8_t status;
  uint8_t deviceNonce[kv4pcrypto::HANDSHAKE_NONCE_LEN];
  uint8_t confirm[kv4pcrypto::CONFIRM_LEN];
};
REQUIRE_TRIVIALLY_COPYABLE(LinkHelloReply);

struct [[gnu::packed]] LinkKeyStatus {
  uint8_t status;
  uint8_t keySet;
  uint8_t flags;
};
REQUIRE_TRIVIALLY_COPYABLE(LinkKeyStatus);

inline uint8_t linkKeyFlags() {
  return linkKeyConfig.requireOnBluetooth ? LINK_KEY_FLAG_REQUIRE_BLUETOOTH : 0;
}

inline void linkResetSession(ProtocolSession &session) {
  linkPairingSessionClosed(session);
  otaSessionClosed(session);
  session.cipher.reset();
  session.pendingHello = false;
  session.lastFrameEncrypted = false;
}

inline void linkHandleHello(ProtocolSession &session, const uint8_t *params, size_t len) {
  if (session.stream == nullptr || len != kv4pcrypto::HANDSHAKE_NONCE_LEN) {
    return;
  }
  // The reply is sent in plaintext so a host that lost its keys can always
  // start over; a fresh handshake replaces any previous session keys.
  linkResetSession(session);
  LinkHelloReply reply;
  memset(&reply, 0, sizeof(reply));
  if (!linkKeyConfig.keySet) {
    reply.status = LINK_STATUS_NO_KEY;
    sendKv4pVendorFrame(*session.stream, COMMAND_LINK_HELLO, (const uint8_t *)&reply, sizeof(reply));
    return;
  }
  kv4pcrypto::randomBytes(reply.deviceNonce, sizeof(reply.deviceNonce));
  kv4pcrypto::SessionKeys keys;
  kv4pcrypto::deriveSessionKeys(linkKeyConfig.key, params, reply.deviceNonce, keys);
  kv4pcrypto::deviceConfirm(keys, reply.confirm);
  reply.status = LINK_STATUS_OK;
  sendKv4pVendorFrame(*session.stream, COMMAND_LINK_HELLO, (const uint8_t *)&reply, sizeof(reply));
  session.cipher.activate(keys.deviceToHost, keys.hostToDevice);
  // HELLO goes out after the window ack for this frame (see KissParser::loop),
  // so the host's flow-control accounting stays exact.
  session.pendingHello = true;
  kv4pcrypto::secureZero(&keys, sizeof(keys));
}

inline void linkHandleSetKey(ProtocolSession &session, const uint8_t *params, size_t len) {
  if (session.stream == nullptr) {
    return;
  }
  LinkKeyStatus status = {LINK_STATUS_REFUSED, 0, 0};
  // Physical USB access, or a host that already proved it holds the key.
  bool trusted = &session == &protocolUsbSession || session.lastFrameEncrypted;
  if (trusted && len >= 2) {
    uint8_t op = params[0];
    bool requireBt = (params[1] & LINK_KEY_FLAG_REQUIRE_BLUETOOTH) != 0;
    LinkKeyConfig next = linkKeyConfig;
    bool valid = true;
    if (op == LINK_KEY_OP_CLEAR && len == 2) {
      kv4pcrypto::secureZero(&next, sizeof(next));
      next.keySet = false;
      next.requireOnBluetooth = false;
    } else if (op == LINK_KEY_OP_SET && len == 2 + kv4pcrypto::KEY_LEN) {
      next.keySet = true;
      next.requireOnBluetooth = requireBt;
      memcpy(next.key, params + 2, kv4pcrypto::KEY_LEN);
    } else if (op == LINK_KEY_OP_SET_FLAGS && len == 2 && linkKeyConfig.keySet) {
      next.requireOnBluetooth = requireBt;
    } else {
      valid = false;
    }
    if (valid) {
      if (linkKeyStoreSave(next)) {
        linkKeyConfig = next;
        status.status = LINK_STATUS_OK;
      } else {
        status.status = LINK_STATUS_STORAGE_ERROR;
      }
    }
    kv4pcrypto::secureZero(&next, sizeof(next));
  }
  status.keySet = linkKeyConfig.keySet ? 1 : 0;
  status.flags = linkKeyFlags();
  sendKv4pVendorFrame(*session.stream, COMMAND_LINK_KEY_STATUS, (const uint8_t *)&status, sizeof(status));
}

bool linkHandleCommand(ProtocolSession &session, uint8_t command, const uint8_t *params, size_t len) {
  switch (command) {
    case COMMAND_HOST_LINK_HELLO:
      linkHandleHello(session, params, len);
      return true;
    case COMMAND_HOST_SET_LINK_KEY:
      linkHandleSetKey(session, params, len);
      return true;
    case COMMAND_HOST_PAIR:
      linkHandlePair(session, params, len);
      return true;
    case COMMAND_HOST_OTA:
      otaHandleCommand(session, params, len);
      return true;
    case COMMAND_HOST_ENCRYPTED:
      return true;  // Unwrapped by KissParser; never dispatched as a command.
    default:
      return false;
  }
}
