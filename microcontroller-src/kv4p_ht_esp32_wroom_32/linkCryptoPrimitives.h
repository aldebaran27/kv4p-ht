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

// Thin wrappers over the platform crypto library. On the ESP32 these use the
// mbedTLS build that ships with the Arduino core (hardware-accelerated AES) and
// the hardware RNG; native unit tests supply the same functions from OpenSSL
// (test/native_stubs/kv4pNativeCrypto.h).

#include <stddef.h>
#include <stdint.h>

namespace kv4pcrypto {

static constexpr size_t KEY_LEN = 32;
static constexpr size_t GCM_NONCE_LEN = 12;
static constexpr size_t GCM_TAG_LEN = 16;
static constexpr size_t SHA256_LEN = 32;

// HMAC-SHA256 over a single buffer.
void hmacSha256(const uint8_t *key, size_t keyLen, const uint8_t *data, size_t dataLen,
                uint8_t out[SHA256_LEN]);

// AES-256-GCM with a 96-bit nonce and empty AAD. `out` receives `len` bytes of
// ciphertext and may equal `in`.
bool aes256GcmSeal(const uint8_t key[KEY_LEN], const uint8_t nonce[GCM_NONCE_LEN],
                   const uint8_t *in, size_t len, uint8_t *out, uint8_t tag[GCM_TAG_LEN]);

// Returns false (and leaves `out` unspecified) when the tag does not verify.
bool aes256GcmOpen(const uint8_t key[KEY_LEN], const uint8_t nonce[GCM_NONCE_LEN],
                   const uint8_t *in, size_t len, const uint8_t tag[GCM_TAG_LEN], uint8_t *out);

void randomBytes(uint8_t *out, size_t len);

}  // namespace kv4pcrypto

#if defined(PIO_NATIVE_TEST)
#include "kv4pNativeCrypto.h"
#else
#include <esp_system.h>
#include <mbedtls/gcm.h>
#include <mbedtls/md.h>

namespace kv4pcrypto {

inline void hmacSha256(const uint8_t *key, size_t keyLen, const uint8_t *data, size_t dataLen,
                       uint8_t out[SHA256_LEN]) {
  mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), key, keyLen, data, dataLen, out);
}

inline bool aes256GcmSeal(const uint8_t key[KEY_LEN], const uint8_t nonce[GCM_NONCE_LEN],
                          const uint8_t *in, size_t len, uint8_t *out, uint8_t tag[GCM_TAG_LEN]) {
  mbedtls_gcm_context ctx;
  mbedtls_gcm_init(&ctx);
  bool ok = mbedtls_gcm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, key, KEY_LEN * 8) == 0
    && mbedtls_gcm_crypt_and_tag(&ctx, MBEDTLS_GCM_ENCRYPT, len, nonce, GCM_NONCE_LEN,
                                 nullptr, 0, in, out, GCM_TAG_LEN, tag) == 0;
  mbedtls_gcm_free(&ctx);
  return ok;
}

inline bool aes256GcmOpen(const uint8_t key[KEY_LEN], const uint8_t nonce[GCM_NONCE_LEN],
                          const uint8_t *in, size_t len, const uint8_t tag[GCM_TAG_LEN], uint8_t *out) {
  mbedtls_gcm_context ctx;
  mbedtls_gcm_init(&ctx);
  bool ok = mbedtls_gcm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, key, KEY_LEN * 8) == 0
    && mbedtls_gcm_auth_decrypt(&ctx, len, nonce, GCM_NONCE_LEN, nullptr, 0,
                                tag, GCM_TAG_LEN, in, out) == 0;
  mbedtls_gcm_free(&ctx);
  return ok;
}

// esp_random() draws from the hardware RNG, which is a true RNG while the
// radio (Bluetooth here) is enabled.
inline void randomBytes(uint8_t *out, size_t len) {
  while (len > 0) {
    uint32_t r = esp_random();
    size_t n = len < sizeof(r) ? len : sizeof(r);
    for (size_t i = 0; i < n; i++) {
      out[i] = (uint8_t)(r >> (8 * i));
    }
    out += n;
    len -= n;
  }
}

}  // namespace kv4pcrypto
#endif
