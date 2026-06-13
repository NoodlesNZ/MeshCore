#pragma once

#include <stdint.h>
#include <stddef.h>
#include <string.h>

// Native-build stub for nightcracker ed25519. None of these functions need
// to be cryptographically correct for protocol-layer attack PoCs; we just
// need symbols to link and produce deterministic non-zero output for keys.
static inline int ed25519_create_seed(unsigned char* seed) {
  memset(seed, 0xA5, 32);
  return 0;
}
static inline void ed25519_create_keypair(unsigned char* public_key,
                                          unsigned char* private_key,
                                          const unsigned char* seed) {
  memcpy(public_key, seed, 32);
  memcpy(private_key, seed, 32);
  memcpy(private_key + 32, seed, 32);
}
static inline void ed25519_derive_pub(unsigned char* public_key,
                                      const unsigned char* private_key) {
  memcpy(public_key, private_key, 32);
}
static inline void ed25519_sign(unsigned char* signature,
                                const unsigned char* /*message*/,
                                size_t /*message_len*/,
                                const unsigned char* /*public_key*/,
                                const unsigned char* /*private_key*/) {
  memset(signature, 0, 64);
}
static inline int ed25519_verify(const unsigned char* /*signature*/,
                                 const unsigned char* /*message*/,
                                 size_t /*message_len*/,
                                 const unsigned char* /*public_key*/) {
  return 0;
}
static inline void ed25519_add_scalar(unsigned char* /*public_key*/,
                                      unsigned char* /*private_key*/,
                                      const unsigned char* /*scalar*/) {}
static inline void ed25519_key_exchange(unsigned char* shared_secret,
                                        const unsigned char* public_key,
                                        const unsigned char* private_key) {
  for (int i = 0; i < 32; i++) shared_secret[i] = public_key[i] ^ private_key[i];
}
