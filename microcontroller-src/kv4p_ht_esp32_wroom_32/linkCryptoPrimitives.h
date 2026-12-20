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

void sha256(const uint8_t *data, size_t len, uint8_t out[SHA256_LEN]);

// Incremental SHA-256 (firmware images arrive in chunks).
struct Sha256Stream;
Sha256Stream *sha256Begin();
void sha256Update(Sha256Stream *s, const uint8_t *data, size_t len);
void sha256Finish(Sha256Stream *s, uint8_t out[SHA256_LEN]);  // also frees s
void sha256Discard(Sha256Stream *s);

// P-256 (secp256r1) for Bluetooth pairing (linkPairing.h). Public keys are
// uncompressed points: 0x04 || X(32) || Y(32).
static constexpr size_t P256_PRIV_LEN = 32;
static constexpr size_t P256_PUB_LEN = 65;
static constexpr size_t P256_SHARED_LEN = 32;

// Computes the public key for a private scalar; false if the scalar is invalid.
bool p256PublicFromPrivate(const uint8_t priv[P256_PRIV_LEN], uint8_t pub[P256_PUB_LEN]);

// ECDH: the x-coordinate of priv * peerPub. False if peerPub isn't a valid point.
bool p256Shared(const uint8_t priv[P256_PRIV_LEN], const uint8_t peerPub[P256_PUB_LEN],
                uint8_t shared[P256_SHARED_LEN]);

}  // namespace kv4pcrypto

#if defined(PIO_NATIVE_TEST)
#include "kv4pNativeCrypto.h"
#else
#include <esp_system.h>
#include <mbedtls/ecdh.h>
#include <mbedtls/ecp.h>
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

inline void sha256(const uint8_t *data, size_t len, uint8_t out[SHA256_LEN]) {
  mbedtls_md(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), data, len, out);
}

struct Sha256Stream {
  mbedtls_md_context_t ctx;
};

inline Sha256Stream *sha256Begin() {
  Sha256Stream *s = new Sha256Stream;
  mbedtls_md_init(&s->ctx);
  if (mbedtls_md_setup(&s->ctx, mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), 0) != 0
      || mbedtls_md_starts(&s->ctx) != 0) {
    mbedtls_md_free(&s->ctx);
    delete s;
    return nullptr;
  }
  return s;
}

inline void sha256Update(Sha256Stream *s, const uint8_t *data, size_t len) {
  if (s) mbedtls_md_update(&s->ctx, data, len);
}

inline void sha256Finish(Sha256Stream *s, uint8_t out[SHA256_LEN]) {
  if (!s) { memset(out, 0, SHA256_LEN); return; }
  mbedtls_md_finish(&s->ctx, out);
  mbedtls_md_free(&s->ctx);
  delete s;
}

inline void sha256Discard(Sha256Stream *s) {
  if (!s) return;
  mbedtls_md_free(&s->ctx);
  delete s;
}

// mbedTLS wants an RNG for scalar blinding; the hardware RNG serves.
inline int mbedtlsRng(void *, unsigned char *out, size_t len) {
  randomBytes(out, len);
  return 0;
}

inline bool p256PublicFromPrivate(const uint8_t priv[P256_PRIV_LEN], uint8_t pub[P256_PUB_LEN]) {
  mbedtls_ecp_group grp;
  mbedtls_mpi d;
  mbedtls_ecp_point q;
  mbedtls_ecp_group_init(&grp);
  mbedtls_mpi_init(&d);
  mbedtls_ecp_point_init(&q);
  size_t olen = 0;
  bool ok = mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1) == 0
    && mbedtls_mpi_read_binary(&d, priv, P256_PRIV_LEN) == 0
    && mbedtls_ecp_check_privkey(&grp, &d) == 0
    && mbedtls_ecp_mul(&grp, &q, &d, &grp.G, mbedtlsRng, nullptr) == 0
    && mbedtls_ecp_point_write_binary(&grp, &q, MBEDTLS_ECP_PF_UNCOMPRESSED, &olen, pub,
                                      P256_PUB_LEN) == 0
    && olen == P256_PUB_LEN;
  mbedtls_ecp_point_free(&q);
  mbedtls_mpi_free(&d);
  mbedtls_ecp_group_free(&grp);
  return ok;
}

inline bool p256Shared(const uint8_t priv[P256_PRIV_LEN], const uint8_t peerPub[P256_PUB_LEN],
                       uint8_t shared[P256_SHARED_LEN]) {
  mbedtls_ecp_group grp;
  mbedtls_mpi d, z;
  mbedtls_ecp_point q;
  mbedtls_ecp_group_init(&grp);
  mbedtls_mpi_init(&d);
  mbedtls_mpi_init(&z);
  mbedtls_ecp_point_init(&q);
  bool ok = peerPub[0] == 0x04
    && mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1) == 0
    && mbedtls_mpi_read_binary(&d, priv, P256_PRIV_LEN) == 0
    && mbedtls_ecp_point_read_binary(&grp, &q, peerPub, P256_PUB_LEN) == 0
    && mbedtls_ecp_check_pubkey(&grp, &q) == 0
    && mbedtls_ecdh_compute_shared(&grp, &z, &q, &d, mbedtlsRng, nullptr) == 0
    && mbedtls_mpi_write_binary(&z, shared, P256_SHARED_LEN) == 0;
  mbedtls_ecp_point_free(&q);
  mbedtls_mpi_free(&z);
  mbedtls_mpi_free(&d);
  mbedtls_ecp_group_free(&grp);
  return ok;
}

}  // namespace kv4pcrypto
#endif

namespace kv4pcrypto {

// A fresh random key pair.
inline bool p256Generate(uint8_t priv[P256_PRIV_LEN], uint8_t pub[P256_PUB_LEN]) {
  for (int attempt = 0; attempt < 8; attempt++) {
    randomBytes(priv, P256_PRIV_LEN);
    if (p256PublicFromPrivate(priv, pub)) return true;
  }
  return false;
}

}  // namespace kv4pcrypto
