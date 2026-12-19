#pragma once

// Host implementation of linkCryptoPrimitives.h for native unit tests, backed
// by OpenSSL (libcrypto). The ESP32 build uses mbedTLS instead.

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/sha.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>

namespace kv4pcrypto {

inline void hmacSha256(const uint8_t *key, size_t keyLen, const uint8_t *data, size_t dataLen,
                       uint8_t out[SHA256_LEN]) {
  unsigned int outLen = 0;
  HMAC(EVP_sha256(), key, (int)keyLen, data, dataLen, out, &outLen);
}

inline bool aes256GcmSeal(const uint8_t key[KEY_LEN], const uint8_t nonce[GCM_NONCE_LEN],
                          const uint8_t *in, size_t len, uint8_t *out, uint8_t tag[GCM_TAG_LEN]) {
  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  int n = 0;
  bool ok = ctx != nullptr
    && EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, key, nonce) == 1
    && (len == 0 || EVP_EncryptUpdate(ctx, out, &n, in, (int)len) == 1)
    && EVP_EncryptFinal_ex(ctx, out + n, &n) == 1
    && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, (int)GCM_TAG_LEN, tag) == 1;
  EVP_CIPHER_CTX_free(ctx);
  return ok;
}

inline bool aes256GcmOpen(const uint8_t key[KEY_LEN], const uint8_t nonce[GCM_NONCE_LEN],
                          const uint8_t *in, size_t len, const uint8_t tag[GCM_TAG_LEN], uint8_t *out) {
  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  int n = 0;
  bool ok = ctx != nullptr
    && EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, key, nonce) == 1
    && (len == 0 || EVP_DecryptUpdate(ctx, out, &n, in, (int)len) == 1)
    && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, (int)GCM_TAG_LEN, (void *)tag) == 1
    && EVP_DecryptFinal_ex(ctx, out + n, &n) == 1;
  EVP_CIPHER_CTX_free(ctx);
  return ok;
}

inline void randomBytes(uint8_t *out, size_t len) {
  RAND_bytes(out, (int)len);
}

inline void sha256(const uint8_t *data, size_t len, uint8_t out[SHA256_LEN]) {
  SHA256(data, len, out);
}

struct Sha256Stream {
  EVP_MD_CTX *ctx;
};

inline Sha256Stream *sha256Begin() {
  Sha256Stream *s = new Sha256Stream{EVP_MD_CTX_new()};
  if (!s->ctx || EVP_DigestInit_ex(s->ctx, EVP_sha256(), nullptr) != 1) {
    EVP_MD_CTX_free(s->ctx);
    delete s;
    return nullptr;
  }
  return s;
}

inline void sha256Update(Sha256Stream *s, const uint8_t *data, size_t len) {
  if (s) EVP_DigestUpdate(s->ctx, data, len);
}

inline void sha256Finish(Sha256Stream *s, uint8_t out[SHA256_LEN]) {
  if (!s) { memset(out, 0, SHA256_LEN); return; }
  unsigned int n = 0;
  EVP_DigestFinal_ex(s->ctx, out, &n);
  EVP_MD_CTX_free(s->ctx);
  delete s;
}

inline void sha256Discard(Sha256Stream *s) {
  if (!s) return;
  EVP_MD_CTX_free(s->ctx);
  delete s;
}

// Low-level EC_GROUP/EC_POINT calls: deterministic scalars for the vector tests.
inline bool p256Multiply(const uint8_t priv[P256_PRIV_LEN], const uint8_t *peerPub,
                         uint8_t *pubOut, uint8_t *sharedOut) {
  EC_GROUP *grp = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
  BN_CTX *ctx = BN_CTX_new();
  BIGNUM *d = BN_bin2bn(priv, (int)P256_PRIV_LEN, nullptr);
  BIGNUM *x = BN_new();
  EC_POINT *in = peerPub ? EC_POINT_new(grp) : nullptr;
  EC_POINT *out = EC_POINT_new(grp);
  bool ok = grp && ctx && d && x && out && !BN_is_zero(d)
    && BN_cmp(d, EC_GROUP_get0_order(grp)) < 0;
  if (ok && peerPub) {
    ok = peerPub[0] == 0x04
      && EC_POINT_oct2point(grp, in, peerPub, P256_PUB_LEN, ctx) == 1
      && EC_POINT_is_on_curve(grp, in, ctx) == 1
      && EC_POINT_mul(grp, out, nullptr, in, d, ctx) == 1
      && EC_POINT_get_affine_coordinates(grp, out, x, nullptr, ctx) == 1
      && BN_bn2binpad(x, sharedOut, (int)P256_SHARED_LEN) == (int)P256_SHARED_LEN;
  } else if (ok) {
    ok = EC_POINT_mul(grp, out, d, nullptr, nullptr, ctx) == 1
      && EC_POINT_point2oct(grp, out, POINT_CONVERSION_UNCOMPRESSED, pubOut, P256_PUB_LEN, ctx)
           == P256_PUB_LEN;
  }
  EC_POINT_free(out);
  EC_POINT_free(in);
  BN_free(x);
  BN_clear_free(d);
  BN_CTX_free(ctx);
  EC_GROUP_free(grp);
  return ok;
}

inline bool p256PublicFromPrivate(const uint8_t priv[P256_PRIV_LEN], uint8_t pub[P256_PUB_LEN]) {
  return p256Multiply(priv, nullptr, pub, nullptr);
}

inline bool p256Shared(const uint8_t priv[P256_PRIV_LEN], const uint8_t peerPub[P256_PUB_LEN],
                       uint8_t shared[P256_SHARED_LEN]) {
  return p256Multiply(priv, peerPub, nullptr, shared);
}

}  // namespace kv4pcrypto
