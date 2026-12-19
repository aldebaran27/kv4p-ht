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

// Persistent link-encryption key, stored in NVS namespace "link". The key only
// ever arrives over USB or over an already-encrypted session (see linkSession.h).

#include <stdint.h>
#include <string.h>
#include "linkCrypto.h"

struct LinkKeyConfig {
  bool keySet;
  bool requireOnBluetooth;
  uint8_t key[kv4pcrypto::KEY_LEN];
};

LinkKeyConfig linkKeyConfig = {false, false, {0}};

#if defined(PIO_NATIVE_TEST)

// Native tests keep the key in memory; linkKeyStoreFailNextSave simulates a
// flash write failure.
bool linkKeyStoreFailNextSave = false;

inline void linkKeyStoreLoad() {}

inline bool linkKeyStoreSave(const LinkKeyConfig &) {
  if (linkKeyStoreFailNextSave) {
    linkKeyStoreFailNextSave = false;
    return false;
  }
  return true;
}

#else
#include <Preferences.h>

inline void linkKeyStoreLoad() {
  Preferences store;
  linkKeyConfig.keySet = false;
  linkKeyConfig.requireOnBluetooth = false;
  if (!store.begin("link", true)) {
    return;  // Namespace does not exist yet: no key provisioned.
  }
  if (store.getBytesLength("key") == kv4pcrypto::KEY_LEN
      && store.getBytes("key", linkKeyConfig.key, kv4pcrypto::KEY_LEN) == kv4pcrypto::KEY_LEN) {
    linkKeyConfig.keySet = true;
    linkKeyConfig.requireOnBluetooth = store.getBool("req_bt", false);
  }
  store.end();
}

inline bool linkKeyStoreSave(const LinkKeyConfig &config) {
  Preferences store;
  if (!store.begin("link", false)) {
    return false;
  }
  bool ok;
  if (config.keySet) {
    ok = store.putBytes("key", config.key, kv4pcrypto::KEY_LEN) == kv4pcrypto::KEY_LEN
      && store.putBool("req_bt", config.requireOnBluetooth) > 0;
  } else {
    ok = store.clear();
  }
  store.end();
  return ok;
}

#endif
