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

// Encrypted phone <-> radio link (AES-256-GCM). See readme.md "Link encryption".
//
//   keys    = HKDF-SHA256(ikm=linkKey, salt=hostNonce||deviceNonce,
//                         info="kv4p link v1", L=96)
//             -> hostToDevice(32) | deviceToHost(32) | confirm(32)
//   confirm = HMAC-SHA256(confirmKey, "kv4p device confirm v1")[0:16]
//   frame   = seq(u64 LE) || AES-256-GCM(key, nonce = 0x00000000 || seq(u64 LE))
//
// Every session uses fresh random nonces from both ends, so keys and GCM nonces
// never repeat across sessions. tools/crypto_vectors.py is the reference.

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "linkCryptoPrimitives.h"

namespace kv4pcrypto {

static constexpr size_t HANDSHAKE_NONCE_LEN = 16;
static constexpr size_t CONFIRM_LEN = 16;
static constexpr size_t SEQ_LEN = 8;
static constexpr size_t LINK_OVERHEAD = SEQ_LEN + GCM_TAG_LEN;

inline bool constantTimeEqual(const uint8_t *a, const uint8_t *b, size_t len) {
  uint8_t diff = 0;
  for (size_t i = 0; i < len; i++) {
    diff |= (uint8_t)(a[i] ^ b[i]);
  }
  return diff == 0;
}

inline void secureZero(void *p, size_t len) {
  volatile uint8_t *v = (volatile uint8_t *)p;
  while (len--) {
    *v++ = 0;
  }
}

// RFC 5869 HKDF-SHA256. `info` must be at most 64 bytes, `outLen` at most 255*32.
inline void hkdfSha256(const uint8_t *salt, size_t saltLen, const uint8_t *ikm, size_t ikmLen,
                       const uint8_t *info, size_t infoLen, uint8_t *out, size_t outLen) {
  uint8_t zeroSalt[SHA256_LEN] = {0};
  uint8_t prk[SHA256_LEN];
  if (salt == nullptr || saltLen == 0) {
    salt = zeroSalt;
    saltLen = sizeof(zeroSalt);
  }
  hmacSha256(salt, saltLen, ikm, ikmLen, prk);

  uint8_t block[SHA256_LEN + 64 + 1];
  uint8_t t[SHA256_LEN];
  size_t tLen = 0;
  uint8_t counter = 1;
  size_t done = 0;
  while (done < outLen) {
    size_t n = 0;
    memcpy(block + n, t, tLen);
    n += tLen;
    memcpy(block + n, info, infoLen);
    n += infoLen;
    block[n++] = counter++;
    hmacSha256(prk, sizeof(prk), block, n, t);
    tLen = SHA256_LEN;
    size_t take = outLen - done < SHA256_LEN ? outLen - done : SHA256_LEN;
    memcpy(out + done, t, take);
    done += take;
  }
  secureZero(prk, sizeof(prk));
  secureZero(t, sizeof(t));
  secureZero(block, sizeof(block));
}

struct SessionKeys {
  uint8_t hostToDevice[KEY_LEN];
  uint8_t deviceToHost[KEY_LEN];
  uint8_t confirm[KEY_LEN];
};

inline void deriveSessionKeys(const uint8_t linkKey[KEY_LEN],
                              const uint8_t hostNonce[HANDSHAKE_NONCE_LEN],
                              const uint8_t deviceNonce[HANDSHAKE_NONCE_LEN],
                              SessionKeys &keys) {
  static const char INFO[] = "kv4p link v1";
  uint8_t salt[2 * HANDSHAKE_NONCE_LEN];
  memcpy(salt, hostNonce, HANDSHAKE_NONCE_LEN);
  memcpy(salt + HANDSHAKE_NONCE_LEN, deviceNonce, HANDSHAKE_NONCE_LEN);
  uint8_t okm[3 * KEY_LEN];
  hkdfSha256(salt, sizeof(salt), linkKey, KEY_LEN, (const uint8_t *)INFO, sizeof(INFO) - 1,
             okm, sizeof(okm));
  memcpy(keys.hostToDevice, okm, KEY_LEN);
  memcpy(keys.deviceToHost, okm + KEY_LEN, KEY_LEN);
  memcpy(keys.confirm, okm + 2 * KEY_LEN, KEY_LEN);
  secureZero(okm, sizeof(okm));
}

inline void deviceConfirm(const SessionKeys &keys, uint8_t out[CONFIRM_LEN]) {
  static const char LABEL[] = "kv4p device confirm v1";
  uint8_t mac[SHA256_LEN];
  hmacSha256(keys.confirm, KEY_LEN, (const uint8_t *)LABEL, sizeof(LABEL) - 1, mac);
  memcpy(out, mac, CONFIRM_LEN);
}

// Anti-replay window (RFC 4303 style). Sequence numbers start at 1. The host can
// write frames slightly out of order (voice frames wait on flow control while
// state updates go ahead), so a strictly increasing check is not enough.
class ReplayWindow {
public:
  static constexpr uint64_t WIDTH = 64;

  ReplayWindow() : _highest(0), _bitmap(0) {}

  void reset() {
    _highest = 0;
    _bitmap = 0;
  }

  bool check(uint64_t seq) const {
    if (seq == 0) return false;
    if (seq > _highest) return true;
    uint64_t offset = _highest - seq;
    if (offset >= WIDTH) return false;
    return ((_bitmap >> offset) & 1) == 0;
  }

  // Call only after the frame authenticated.
  void accept(uint64_t seq) {
    if (seq > _highest) {
      uint64_t shift = seq - _highest;
      _bitmap = shift >= WIDTH ? 0 : (_bitmap << shift);
      _bitmap |= 1;
      _highest = seq;
    } else {
      _bitmap |= (uint64_t)1 << (_highest - seq);
    }
  }

private:
  uint64_t _highest;
  uint64_t _bitmap;
};

inline void putU64Le(uint8_t *p, uint64_t v) {
  for (int i = 0; i < 8; i++) {
    p[i] = (uint8_t)(v >> (8 * i));
  }
}

inline uint64_t getU64Le(const uint8_t *p) {
  uint64_t v = 0;
  for (int i = 7; i >= 0; i--) {
    v = (v << 8) | p[i];
  }
  return v;
}

inline void gcmNonceForSeq(uint64_t seq, uint8_t nonce[GCM_NONCE_LEN]) {
  memset(nonce, 0, 4);
  putU64Le(nonce + 4, seq);
}

// One direction-pair of an encrypted link session.
class LinkCipher {
public:
  LinkCipher() : _active(false), _txSeq(0) {
    memset(_txKey, 0, sizeof(_txKey));
    memset(_rxKey, 0, sizeof(_rxKey));
  }

  bool active() const { return _active; }

  void activate(const uint8_t txKey[KEY_LEN], const uint8_t rxKey[KEY_LEN]) {
    memcpy(_txKey, txKey, KEY_LEN);
    memcpy(_rxKey, rxKey, KEY_LEN);
    _txSeq = 0;
    _rx.reset();
    _active = true;
  }

  void reset() {
    secureZero(_txKey, sizeof(_txKey));
    secureZero(_rxKey, sizeof(_rxKey));
    _txSeq = 0;
    _rx.reset();
    _active = false;
  }

  // Writes seq || ciphertext || tag to `out`. Returns its length, or 0 on failure.
  size_t seal(const uint8_t *plaintext, size_t len, uint8_t *out, size_t outCap) {
    if (!_active || outCap < len + LINK_OVERHEAD) return 0;
    uint64_t seq = ++_txSeq;
    uint8_t nonce[GCM_NONCE_LEN];
    gcmNonceForSeq(seq, nonce);
    putU64Le(out, seq);
    if (!aes256GcmSeal(_txKey, nonce, plaintext, len, out + SEQ_LEN, out + SEQ_LEN + len)) {
      return 0;
    }
    return len + LINK_OVERHEAD;
  }

  // Authenticates and decrypts seq || ciphertext || tag. Returns the plaintext
  // length, or -1 if the frame is malformed, replayed or forged.
  int open(const uint8_t *in, size_t len, uint8_t *out, size_t outCap) {
    if (!_active || len < LINK_OVERHEAD) return -1;
    size_t ctLen = len - LINK_OVERHEAD;
    if (ctLen > outCap) return -1;
    uint64_t seq = getU64Le(in);
    if (!_rx.check(seq)) return -1;
    uint8_t nonce[GCM_NONCE_LEN];
    gcmNonceForSeq(seq, nonce);
    if (!aes256GcmOpen(_rxKey, nonce, in + SEQ_LEN, ctLen, in + SEQ_LEN + ctLen, out)) {
      return -1;
    }
    _rx.accept(seq);
    return (int)ctLen;
  }

private:
  bool _active;
  uint8_t _txKey[KEY_LEN];
  uint8_t _rxKey[KEY_LEN];
  uint64_t _txSeq;
  ReplayWindow _rx;
};

// ---- Bluetooth pairing (see linkPairing.h; tools/crypto_vectors.py) ----

static constexpr size_t PAIR_COMMIT_LEN = SHA256_LEN;
static constexpr size_t PAIR_CONFIRM_LEN = 16;
static constexpr size_t PAIR_COLOURS = 4;

// commit = SHA-256("kv4p pair commit v1" || hostPub)
inline void pairCommit(const uint8_t hostPub[P256_PUB_LEN], uint8_t out[PAIR_COMMIT_LEN]) {
  static const char LABEL[] = "kv4p pair commit v1";
  uint8_t buf[sizeof(LABEL) - 1 + P256_PUB_LEN];
  memcpy(buf, LABEL, sizeof(LABEL) - 1);
  memcpy(buf + sizeof(LABEL) - 1, hostPub, P256_PUB_LEN);
  sha256(buf, sizeof(buf), out);
}

struct PairKeys {
  uint8_t linkKey[KEY_LEN];
  uint8_t sasKey[KEY_LEN];
  uint8_t confirmKey[KEY_LEN];
};

// keys = HKDF-SHA256(ikm=shared, salt=hostPub||devicePub, info="kv4p pair v1", L=96)
inline void pairDeriveKeys(const uint8_t shared[P256_SHARED_LEN], const uint8_t hostPub[P256_PUB_LEN],
                           const uint8_t devicePub[P256_PUB_LEN], PairKeys &keys) {
  static const char INFO[] = "kv4p pair v1";
  uint8_t salt[2 * P256_PUB_LEN];
  memcpy(salt, hostPub, P256_PUB_LEN);
  memcpy(salt + P256_PUB_LEN, devicePub, P256_PUB_LEN);
  uint8_t okm[3 * KEY_LEN];
  hkdfSha256(salt, sizeof(salt), shared, P256_SHARED_LEN, (const uint8_t *)INFO, sizeof(INFO) - 1,
             okm, sizeof(okm));
  memcpy(keys.linkKey, okm, KEY_LEN);
  memcpy(keys.sasKey, okm + KEY_LEN, KEY_LEN);
  memcpy(keys.confirmKey, okm + 2 * KEY_LEN, KEY_LEN);
  secureZero(okm, sizeof(okm));
}

// Four colours, each 0..5 (red, green, blue, yellow, purple, white): the first
// two bytes of HMAC(sasKey, "kv4p pair sas v1") as a big-endian number mod 1296,
// written as four base-6 digits, most significant first.
inline void pairColours(const uint8_t sasKey[KEY_LEN], uint8_t colours[PAIR_COLOURS]) {
  static const char LABEL[] = "kv4p pair sas v1";
  uint8_t mac[SHA256_LEN];
  hmacSha256(sasKey, KEY_LEN, (const uint8_t *)LABEL, sizeof(LABEL) - 1, mac);
  uint32_t n = (((uint32_t)mac[0] << 8) | mac[1]) % 1296;
  colours[0] = (uint8_t)((n / 216) % 6);
  colours[1] = (uint8_t)((n / 36) % 6);
  colours[2] = (uint8_t)((n / 6) % 6);
  colours[3] = (uint8_t)(n % 6);
}

// confirm = HMAC(confirmKey, "kv4p pair host confirm v1")[0:16]
inline void pairHostConfirm(const uint8_t confirmKey[KEY_LEN], uint8_t out[PAIR_CONFIRM_LEN]) {
  static const char LABEL[] = "kv4p pair host confirm v1";
  uint8_t mac[SHA256_LEN];
  hmacSha256(confirmKey, KEY_LEN, (const uint8_t *)LABEL, sizeof(LABEL) - 1, mac);
  memcpy(out, mac, PAIR_CONFIRM_LEN);
}

}  // namespace kv4pcrypto
