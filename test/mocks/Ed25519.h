#pragma once

#include <stdint.h>
#include <stddef.h>

// Native-build stub for the rweather/Crypto Ed25519 class.
class Ed25519 {
public:
  static bool verify(const uint8_t* /*signature*/,
                     const uint8_t* /*public_key*/,
                     const void* /*message*/,
                     size_t /*message_len*/) {
    return false;
  }
};
