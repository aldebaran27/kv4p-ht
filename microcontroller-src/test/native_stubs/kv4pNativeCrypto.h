#pragma once

// Host implementation of linkCryptoPrimitives.h for native unit tests, backed
// by OpenSSL (libcrypto). The ESP32 build uses mbedTLS instead.

#include <openssl/evp.h>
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

}  // namespace kv4pcrypto
