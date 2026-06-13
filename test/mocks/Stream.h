#pragma once

#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

// Native-build stub for Arduino Stream. Routes to stdout so the harness can
// observe what the firmware would have printed over Serial.
class Stream {
public:
  virtual ~Stream() {}
  virtual size_t readBytes(uint8_t* /*buf*/, size_t /*len*/) { return 0; }
  virtual size_t write(const uint8_t* buf, size_t len) {
    return fwrite(buf, 1, len, stdout);
  }
  virtual void print(char c) { fputc(c, stdout); }
  virtual void print(const char* str) { fputs(str, stdout); }
  virtual void println() { fputc('\n', stdout); }
  virtual void println(const char* str) { fputs(str, stdout); fputc('\n', stdout); }
};
