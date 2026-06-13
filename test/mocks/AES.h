#pragma once

#include <stdint.h>
#include <stddef.h>
#include <string.h>

// Native-build stub for AES128. Implements an IDENTITY cipher: encrypt and
// decrypt are 16-byte memcpy. This lets a host-side attacker script encode
// plaintext directly into a frame and have the firmware "decrypt" it back
// out byte-for-byte, so we can exercise post-decrypt code paths without
// reproducing real AES on the host.
class AES128 {
public:
  void setKey(const uint8_t* /*key*/, size_t /*keySize*/) {}
  void encryptBlock(uint8_t* output, const uint8_t* input) { memcpy(output, input, 16); }
  void decryptBlock(uint8_t* output, const uint8_t* input) { memcpy(output, input, 16); }
};
