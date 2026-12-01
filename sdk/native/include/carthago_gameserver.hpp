// carthago_gameserver.hpp: a thin C++11 wrapper over carthago_gameserver.h. Header-only, no
// exceptions, no RTTI, no standard library beyond <utility>, so it can be included from an
// Unreal module or any other engine's server code. It adds ownership (the handles are
// released by destructors) and nothing else; every call maps to one C function, and the
// contract of each is the one documented in carthago_gameserver.h.
#ifndef CARTHAGO_GAMESERVER_HPP
#define CARTHAGO_GAMESERVER_HPP

#include <utility>

#include "carthago_gameserver.h"

namespace carthago {

// The outcome of an admission. `player` is filled when ok().
struct Admission {
  CarthagoGsResult result;
  CarthagoGsPlayer player;
  bool ok() const { return result == CARTHAGO_GS_OK; }
  // A stable lower-case name: "ok", "wrong_player", "gateway_unreachable", ...
  const char* reason() const { return carthago_gs_result_name(result); }
};

// One match's telemetry. Calls on one Match must not overlap.
class Match {
 public:
  Match() : m_(nullptr) {}
  ~Match() { end(); }
  Match(Match&& o) noexcept : m_(o.m_) { o.m_ = nullptr; }
  Match& operator=(Match&& o) noexcept {
    if (this != &o) {
      end();
      m_ = o.m_;
      o.m_ = nullptr;
    }
    return *this;
  }
  Match(const Match&) = delete;
  Match& operator=(const Match&) = delete;

  explicit operator bool() const { return m_ != nullptr; }

  CarthagoGsResult player(uint32_t slot, const char* session_id, const char* player_hash, int32_t mmr = 0) {
    return carthago_gs_match_player(m_, slot, session_id, player_hash, mmr);
  }
  CarthagoGsResult bot(uint32_t slot, bool is_bot = true) { return carthago_gs_match_bot(m_, slot, is_bot ? 1 : 0); }
  CarthagoGsResult tick(uint32_t tick) { return carthago_gs_match_tick(m_, tick); }
  CarthagoGsResult aim(uint32_t slot, uint32_t tick, float yaw, float pitch) {
    return carthago_gs_match_aim(m_, slot, tick, yaw, pitch);
  }
  CarthagoGsResult view_reset(uint32_t slot) { return carthago_gs_match_view_reset(m_, slot); }
  CarthagoGsResult commands(uint32_t slot, uint32_t count) { return carthago_gs_match_commands(m_, slot, count); }
  CarthagoGsResult shot(uint32_t slot, uint32_t tick, int32_t target_slot, bool hit, bool headshot, bool kill,
                        float distance_m, const char* weapon) {
    CarthagoGsShot s;
    s.struct_size = sizeof s;
    s.slot = slot;
    s.tick = tick;
    s.target_slot = target_slot;
    s.hit = hit ? 1 : 0;
    s.headshot = headshot ? 1 : 0;
    s.kill = kill ? 1 : 0;
    s.reserved = 0;
    s.distance_m = distance_m;
    s.weapon = weapon;
    return carthago_gs_match_shot(m_, &s);
  }
  CarthagoGsResult visibility(uint32_t observer_slot, uint32_t target_slot, uint32_t tick, bool visible) {
    return carthago_gs_match_visibility(m_, observer_slot, target_slot, tick, visible ? 1 : 0);
  }
  CarthagoGsResult crosshair(uint32_t slot, uint32_t target_slot, uint32_t tick) {
    return carthago_gs_match_crosshair(m_, slot, target_slot, tick);
  }
  CarthagoGsResult trigger(uint32_t slot, uint64_t client_time_us) {
    return carthago_gs_match_trigger(m_, slot, client_time_us);
  }
  CarthagoGsResult decoy_interaction(uint32_t slot, uint32_t decoy_id, uint32_t tick, uint32_t kind,
                                     float aim_error_deg, float distance_m) {
    return carthago_gs_match_decoy_interaction(m_, slot, decoy_id, tick, kind, aim_error_deg, distance_m);
  }
  // About once a second. CARTHAGO_GS_ERR_QUEUE_FULL means "kept, sent with the next flush".
  CarthagoGsResult flush() { return carthago_gs_match_flush(m_); }
  // Sends the last batch, marked as the end of the match. Also done by the destructor.
  CarthagoGsResult end() {
    if (!m_) return CARTHAGO_GS_OK;
    CarthagoGsMatch* m = m_;
    m_ = nullptr;
    return carthago_gs_match_end(m);
  }

 private:
  friend class GameServer;
  explicit Match(CarthagoGsMatch* m) : m_(m) {}
  CarthagoGsMatch* m_;
};

// The server's connection to Carthago. May be used from any thread.
class GameServer {
 public:
  GameServer() : gs_(nullptr) {}
  // Waits for the library's threads: destroy at shutdown, not in a frame.
  ~GameServer() { close(); }
  GameServer(GameServer&& o) noexcept : gs_(o.gs_) { o.gs_ = nullptr; }
  GameServer& operator=(GameServer&& o) noexcept {
    if (this != &o) {
      close();
      gs_ = o.gs_;
      o.gs_ = nullptr;
    }
    return *this;
  }
  GameServer(const GameServer&) = delete;
  GameServer& operator=(const GameServer&) = delete;

  // A configuration with struct_size set and everything else zero.
  static CarthagoGsConfig config() {
    CarthagoGsConfig c = CarthagoGsConfig();
    c.struct_size = sizeof c;
    return c;
  }

  // Opens the channels `cfg` names. Closes what this object held before.
  CarthagoGsResult open(const CarthagoGsConfig& cfg) {
    close();
    return carthago_gs_create(&cfg, &gs_);
  }
  void close() {
    if (gs_) carthago_gs_destroy(gs_);
    gs_ = nullptr;
  }
  explicit operator bool() const { return gs_ != nullptr; }

  // `player_hash` is the account this connection authenticated as by the game's own login.
  Admission admit(const char* token, const char* player_hash) const {
    Admission a;
    a.player = CarthagoGsPlayer();
    a.player.struct_size = sizeof a.player;
    a.result = carthago_gs_admit(gs_, token, player_hash, &a.player);
    return a;
  }
  CarthagoGsResult release(const char* session_id) const { return carthago_gs_release(gs_, session_id); }
  CarthagoGsResult issue_ticket(const char* player_hash, const char* device_id, uint32_t ttl_secs, char* out_buf,
                                size_t* out_len) const {
    return carthago_gs_issue_ticket(gs_, player_hash, device_id, ttl_secs, out_buf, out_len);
  }
  bool link_up() const { return carthago_gs_link_up(gs_) == 1; }

  // The next event, if there is one. Call every server frame until it returns false.
  bool poll(CarthagoGsEvent& out) const {
    out.struct_size = sizeof out;
    return carthago_gs_poll_event(gs_, &out) == 1;
  }

  // An empty Match (operator bool is false) when the configuration named no ingest_url.
  Match begin_match(const char* match_id, uint32_t tick_rate, CarthagoGsResult* result = nullptr) const {
    CarthagoGsMatch* m = nullptr;
    CarthagoGsResult r = carthago_gs_match_begin(gs_, match_id, tick_rate, &m);
    if (result) *result = r;
    return Match(m);
  }

 private:
  CarthagoGs* gs_;
};

}  // namespace carthago

#endif
