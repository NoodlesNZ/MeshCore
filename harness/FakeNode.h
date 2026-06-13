#pragma once

#include <Mesh.h>
#include <Utils.h>
#include <stdio.h>
#include <string.h>
#include <vector>
#include <deque>
#include <chrono>

// Test-harness adapters that let the real Mesh/Dispatcher/Packet code run
// on the host. The "code under attack" (src/Mesh.cpp etc.) is linked
// verbatim; only the transport, board, clock and RNG are substituted.

class FakeRadio : public mesh::Radio {
  std::deque<std::vector<uint8_t>> _inbox;
  float _last_snr = 4.0f;   // SNR=1.0 (stored *4)
  bool _send_complete = true;

public:
  // Inject a raw radio frame the harness wants the node to "receive".
  void injectFrame(const uint8_t* bytes, int len) {
    _inbox.emplace_back(bytes, bytes + len);
  }
  void setNextSNR(float snr) { _last_snr = snr * 4.0f; }

  int recvRaw(uint8_t* bytes, int sz) override {
    if (_inbox.empty()) return 0;
    auto& front = _inbox.front();
    int n = (int)front.size();
    if (n > sz) n = sz;
    memcpy(bytes, front.data(), n);
    _inbox.pop_front();
    return n;
  }
  uint32_t getEstAirtimeFor(int /*len_bytes*/) override { return 100; }
  float packetScore(float /*snr*/, int /*packet_len*/) override { return 1.0f; }
  bool startSendRaw(const uint8_t* bytes, int len) override {
    fprintf(stderr, "[harness] node TX %d bytes:", len);
    for (int i = 0; i < len; i++) fprintf(stderr, " %02x", bytes[i]);
    fprintf(stderr, "\n");
    _send_complete = true;
    return true;
  }
  bool isSendComplete() override { return _send_complete; }
  void onSendFinished() override {}
  bool isInRecvMode() const override { return true; }
  float getLastSNR() const override { return _last_snr / 4.0f; }
  float getLastRSSI() const override { return -70.0f; }
};

class HostClock : public mesh::MillisecondClock {
  std::chrono::steady_clock::time_point _start = std::chrono::steady_clock::now();
public:
  unsigned long getMillis() override {
    using namespace std::chrono;
    return (unsigned long)duration_cast<milliseconds>(steady_clock::now() - _start).count();
  }
};

class DeterministicRNG : public mesh::RNG {
  uint32_t _state = 0xdeadbeef;
public:
  void random(uint8_t* dest, size_t sz) override {
    for (size_t i = 0; i < sz; i++) {
      _state = _state * 1103515245u + 12345u;
      dest[i] = (uint8_t)(_state >> 16);
    }
  }
};

class FakeRTCClock : public mesh::RTCClock {
  uint32_t _t = 1700000000;
public:
  uint32_t getCurrentTime() override { return _t; }
  void setCurrentTime(uint32_t t) override { _t = t; }
};

// A minimal Mesh subclass that logs the high-level callbacks so we can
// see whether the crafted packet reached onTraceRecv, onAdvertRecv, etc.
//
// Optionally registers a single "fake peer" (attacker contact) so we can
// drive the encrypted PATH/REQ/RESPONSE/TXT_MSG branch end-to-end. The peer
// is matched by a 1-byte hash and its shared secret is harness-controlled.
class HarnessMesh : public mesh::Mesh {
public:
  bool allow_forward = false;  // toggle to simulate a repeater node

  // Fake peer: when src_hash in the frame equals fake_peer_hash, the harness
  // pretends a contact with that hash exists and returns fake_peer_secret as
  // the shared secret. Disabled when fake_peer_hash < 0.
  int fake_peer_hash = -1;
  uint8_t fake_peer_secret[PUB_KEY_SIZE] = {0};

  HarnessMesh(mesh::Radio& r, mesh::MillisecondClock& m, mesh::RNG& rng,
              mesh::RTCClock& rtc, mesh::PacketManager& mgr,
              mesh::MeshTables& tables)
    : mesh::Mesh(r, m, rng, rtc, mgr, tables) {}

protected:
  bool allowPacketForward(const mesh::Packet* /*p*/) override { return allow_forward; }

  int searchPeersByHash(const uint8_t* hash) override {
    if (fake_peer_hash >= 0 && hash[0] == (uint8_t)fake_peer_hash) return 1;
    return 0;
  }
  void getPeerSharedSecret(uint8_t* dest_secret, int /*peer_idx*/) override {
    memcpy(dest_secret, fake_peer_secret, PUB_KEY_SIZE);
  }

  void onTraceRecv(mesh::Packet* /*p*/, uint32_t tag, uint32_t auth_code,
                   uint8_t flags, const uint8_t* /*path_snrs*/,
                   const uint8_t* /*path_hashes*/, uint8_t path_len) override {
    fprintf(stderr, "[harness] onTraceRecv tag=0x%08x auth=0x%08x flags=0x%02x path_len=%u\n",
            tag, auth_code, flags, (unsigned)path_len);
  }
  void onAdvertRecv(mesh::Packet* /*p*/, const mesh::Identity& /*id*/,
                    uint32_t timestamp, const uint8_t* /*app_data*/,
                    size_t app_data_len) override {
    fprintf(stderr, "[harness] onAdvertRecv ts=%u app_data_len=%zu\n",
            timestamp, app_data_len);
  }
  void onAnonDataRecv(mesh::Packet* /*p*/, const uint8_t* /*secret*/,
                      const mesh::Identity& /*sender*/, uint8_t* /*data*/,
                      size_t len) override {
    fprintf(stderr, "[harness] onAnonDataRecv len=%zu\n", len);
  }
  void onAckRecv(mesh::Packet* /*p*/, uint32_t ack_crc) override {
    fprintf(stderr, "[harness] onAckRecv crc=0x%08x\n", ack_crc);
  }
  void onControlDataRecv(mesh::Packet* /*p*/) override {
    fprintf(stderr, "[harness] onControlDataRecv\n");
  }
  bool onPeerPathRecv(mesh::Packet* /*p*/, int sender_idx,
                      const uint8_t* secret, uint8_t* path,
                      uint8_t path_len, uint8_t extra_type,
                      uint8_t* extra, uint8_t extra_len) override {
    fprintf(stderr,
            "[harness] onPeerPathRecv sender_idx=%d path_len=0x%02x (hash_size=%u, hash_count=%u)"
            " extra_type=0x%02x extra_len=%u path=%p extra=%p secret=%p\n",
            sender_idx, path_len, (unsigned)((path_len >> 6) + 1),
            (unsigned)(path_len & 63), extra_type, extra_len,
            (const void*)path, (const void*)extra, (const void*)secret);

    // Hex-dump the bytes that the firmware would feed into onContactResponse
    // / processAck after the OOB read. This is the actual leak surface.
    int dump_n = extra_len;
    if (dump_n < 32) dump_n = 32;     // also peek at the 32 bytes past extra
    fprintf(stderr, "[harness] extra[] OOB dump (%d bytes):", dump_n);
    for (int i = 0; i < dump_n; i++) {
      if ((i & 0xF) == 0) fprintf(stderr, "\n  +%03d:", i);
      fprintf(stderr, " %02x", extra[i]);
    }
    fprintf(stderr, "\n");

    // Print the active ECDH `secret` and the marker we expect to find.
    fprintf(stderr, "[harness] active secret param @%p:\n  ", (const void*)secret);
    for (int i = 0; i < PUB_KEY_SIZE; i++) fprintf(stderr, "%02x", secret[i]);
    fprintf(stderr, "\n[harness] fake_peer_secret marker @%p:\n  ", (const void*)fake_peer_secret);
    for (int i = 0; i < PUB_KEY_SIZE; i++) fprintf(stderr, "%02x", fake_peer_secret[i]);
    fprintf(stderr, "\n");

    // Scan extra[] for any 8-byte substring that matches the secret marker.
    // 8 bytes of a 32-byte secret being exposed = secret recovery is
    // realistic over multiple attempts.
    bool overlap = false;
    int window = 8;
    if (window > dump_n) window = dump_n;
    for (int start = 0; start + window <= dump_n; start++) {
      for (int s = 0; s + window <= PUB_KEY_SIZE; s++) {
        if (memcmp(extra + start, fake_peer_secret + s, window) == 0) {
          fprintf(stderr,
                  "[harness] !! SECRET OVERLAP: extra[+%d..+%d] == fake_peer_secret[+%d..+%d] (%d bytes)\n",
                  start, start + window - 1, s, s + window - 1, window);
          overlap = true;
        }
      }
    }
    if (!overlap) {
      fprintf(stderr, "[harness] no secret-marker overlap in leaked extra[] window\n");
    }
    return false;
  }
  void onPeerDataRecv(mesh::Packet* /*p*/, uint8_t type, int sender_idx,
                      const uint8_t* /*secret*/, uint8_t* /*data*/, size_t len) override {
    fprintf(stderr, "[harness] onPeerDataRecv type=0x%02x sender_idx=%d len=%zu\n",
            type, sender_idx, len);
  }
};
