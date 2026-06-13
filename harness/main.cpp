// Native exploit harness for MeshCore. Reads hex-encoded raw radio frames
// from stdin (one per line, optional "#"-comments) and feeds them into a
// real Mesh/Dispatcher pipeline. Run under ASan/UBSan to surface memory bugs.
//
//   build:  pio run -e native_node
//   run:    ./.pio/build/native_node/program < harness/poc_f01_trace.txt

#include "FakeNode.h"
#include <helpers/SimpleMeshTables.h>
#include <helpers/StaticPoolPacketManager.h>
#include <ctype.h>
#include <stdio.h>
#include <string.h>

static int hex_val(int c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

// Parses a line of hex (whitespace and ':' tolerated) into bytes.
// Returns number of bytes parsed, or -1 on malformed input.
static int parse_hex_line(const char* line, uint8_t* out, int max_out) {
  int n = 0;
  int hi = -1;
  for (const char* p = line; *p && *p != '#' && *p != '\n'; p++) {
    if (isspace((unsigned char)*p) || *p == ':') continue;
    int v = hex_val(*p);
    if (v < 0) return -1;
    if (hi < 0) {
      hi = v;
    } else {
      if (n >= max_out) return -1;
      out[n++] = (uint8_t)((hi << 4) | v);
      hi = -1;
    }
  }
  if (hi >= 0) return -1;  // odd number of nibbles
  return n;
}

int main(int argc, char** argv) {
  FakeRadio radio;
  HostClock clock;
  DeterministicRNG rng;
  FakeRTCClock rtc;
  StaticPoolPacketManager mgr(16);
  SimpleMeshTables tables;
  HarnessMesh node(radio, clock, rng, rtc, mgr, tables);

  // Give the node a deterministic identity so isHashMatch is predictable.
  // pub_key prefix = 0xAA — a TRACE packet whose target byte at i+offset
  // is 0xAA will pass the hash check (and then need allow_forward = true
  // to trigger the OOB write path).
  memset(node.self_id.pub_key, 0xAA, PUB_KEY_SIZE);

  // CLI flags:
  //   --repeater       enable Mesh::allowPacketForward (for TRACE forward path)
  //   --peer <HHSS>    register a fake peer; HH = 1-byte peer hash (hex),
  //                    SS = repeated byte filling the 32-byte shared secret.
  //                    Default secret if --peer is given without SS is 0x00.
  for (int i = 1; i < argc; i++) {
    if (strcmp(argv[i], "--repeater") == 0) {
      node.allow_forward = true;
      fprintf(stderr, "[harness] forwarding enabled (repeater mode)\n");
    } else if (strcmp(argv[i], "--peer") == 0 && i + 1 < argc) {
      const char* arg = argv[++i];
      auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
      };
      int hh = (nibble(arg[0]) << 4) | nibble(arg[1]);
      node.fake_peer_hash = hh & 0xFF;
      if (arg[2] && arg[3]) {
        uint8_t ss = (uint8_t)((nibble(arg[2]) << 4) | nibble(arg[3]));
        memset(node.fake_peer_secret, ss, PUB_KEY_SIZE);
        fprintf(stderr, "[harness] fake peer: hash=0x%02x secret=0x%02x...\n", hh, ss);
      } else {
        // Fill with a 0xDEADBEEF cyclic marker so the F-02 leak scan can
        // unambiguously detect overlap between the OOB `extra` window and
        // the active ECDH shared-secret slot on the stack.
        static const uint8_t marker[4] = {0xDE, 0xAD, 0xBE, 0xEF};
        for (int b = 0; b < PUB_KEY_SIZE; b++) node.fake_peer_secret[b] = marker[b & 3];
        fprintf(stderr, "[harness] fake peer: hash=0x%02x secret=DEADBEEF... (marker)\n", hh);
      }
    }
  }

  node.begin();
  fprintf(stderr, "[harness] node started, self_id prefix = AA, awaiting hex frames on stdin\n");

  char line[4096];
  uint8_t frame[MAX_TRANS_UNIT];
  int packet_no = 0;
  while (fgets(line, sizeof(line), stdin)) {
    int n = parse_hex_line(line, frame, sizeof(frame));
    if (n < 0) {
      fprintf(stderr, "[harness] parse error on line: %s", line);
      continue;
    }
    if (n == 0) continue;  // blank / comment
    packet_no++;
    fprintf(stderr, "[harness] inject #%d (%d bytes)\n", packet_no, n);
    radio.injectFrame(frame, n);

    // Pump the dispatcher a few times so checkRecv() picks up the frame
    // and processRecvPacket() fires onRecvPacket().
    for (int i = 0; i < 4; i++) node.loop();
  }

  fprintf(stderr, "[harness] EOF, processed %d frames\n", packet_no);
  return 0;
}
