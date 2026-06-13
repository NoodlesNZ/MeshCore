#pragma once

#include <stdint.h>
#include <stddef.h>
#include <string.h>

// Native-build stub for SHA256. Returns deterministic but non-cryptographic
// digests. Sufficient for protocol-layer harness (table dedup, packet hash),
// NOT for any test that depends on cryptographic properties.
class SHA256 {
  uint8_t accum;
public:
  SHA256() : accum(0) {}
  void update(const void* data, size_t len) {
    const uint8_t* p = (const uint8_t*)data;
    for (size_t i = 0; i < len; i++) accum ^= p[i];
  }
  void finalize(uint8_t* hash, size_t hashLen) {
    for (size_t i = 0; i < hashLen; i++) hash[i] = accum ^ (uint8_t)i;
  }
  void resetHMAC(const void* /*key*/, size_t /*keyLen*/) { accum = 0; }
  void finalizeHMAC(const void* /*key*/, size_t /*keyLen*/, uint8_t* hash, size_t hashLen) {
    finalize(hash, hashLen);
  }
};
