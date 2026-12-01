// A dedicated game server in C++11: the whole server-side integration, through
// carthago_gameserver.hpp, with no engine.
//
//   carthago-example-gameserver --keys public-keys.json --token-file FILE [--player HASH]
//       [--tenant demo] [--gateway ws://127.0.0.1:8750/v1/gs]
//       [--ingest ws://127.0.0.1:8750/v1/ingest] [--server-key demo-server-key]
//       [--pin HEX[,HEX]] [--min-trust 0] [--fail-closed-after-ms 0] [--secs 20]
//
// One player "connects": the token the client example writes to FILE stands in for what a
// real client sends over the game's own connection. The server admits the player on it,
// admits again whenever FILE changes (the client's session was restored and it sent its new
// token), acts on what the gateway reports, and records a match's telemetry.
//
// Exit codes: 0 ran to the end, 1 setup failure.
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>
#include <thread>

#include "carthago_gameserver.hpp"

namespace {

const char* arg(int argc, char** argv, const char* name, const char* def) {
  for (int i = 1; i + 1 < argc; i++)
    if (std::strcmp(argv[i], name) == 0) return argv[i + 1];
  return def;
}

std::string read_file(const char* path) {
  std::ifstream f(path, std::ios::binary);
  std::stringstream s;
  s << f.rdbuf();
  std::string text = s.str();
  while (!text.empty() && std::isspace(static_cast<unsigned char>(text.back()))) text.pop_back();
  return text;
}

}  // namespace

int main(int argc, char** argv) {
  std::setvbuf(stdout, nullptr, _IOLBF, 0);
  const char* keys_path = arg(argc, argv, "--keys", nullptr);
  const char* token_file = arg(argc, argv, "--token-file", nullptr);
  const char* ticket_out = arg(argc, argv, "--ticket-out", nullptr);
  const std::string player = arg(argc, argv, "--player", "player-hash-example-0001");
  const double secs = std::atof(arg(argc, argv, "--secs", "20"));
  if (!keys_path || !token_file) {
    std::fprintf(stderr, "--keys (the gateway's public-keys.json) and --token-file are required\n");
    return 1;
  }
  const std::string keys = read_file(keys_path);

  CarthagoGsConfig cfg = carthago::GameServer::config();
  cfg.tenant = arg(argc, argv, "--tenant", "demo");
  cfg.public_keys_json = keys.c_str();
  cfg.gateway_url = arg(argc, argv, "--gateway", "ws://127.0.0.1:8750/v1/gs");
  cfg.ingest_url = arg(argc, argv, "--ingest", "ws://127.0.0.1:8750/v1/ingest");
  cfg.server_key = arg(argc, argv, "--server-key", "demo-server-key");
  cfg.tls_pins = arg(argc, argv, "--pin", nullptr);  // required with wss://
  cfg.min_trust = static_cast<uint32_t>(std::atoi(arg(argc, argv, "--min-trust", "0")));
  // 0 keeps admitting on the token while the gateway is away; a studio that would rather
  // refuse new players then sets a grace period here.
  cfg.fail_closed_after_ms = static_cast<uint32_t>(std::atoi(arg(argc, argv, "--fail-closed-after-ms", "0")));

  carthago::GameServer server;
  CarthagoGsResult r = server.open(cfg);
  if (r != CARTHAGO_GS_OK) {
    std::printf("cannot start: %s\n", carthago_gs_result_name(r));
    return 1;
  }
  if (ticket_out) {
    char ticket[1025];
    size_t tlen = sizeof ticket;
    r = server.issue_ticket(player.c_str(), nullptr, 0, ticket, &tlen);
    if (r != CARTHAGO_GS_OK) {
      std::printf("cannot issue ticket: %s\n", carthago_gs_result_name(r));
      return 1;
    }
    const std::string tmp = std::string(ticket_out) + ".tmp";
    {
      std::ofstream f(tmp.c_str(), std::ios::binary);
      f.write(ticket, static_cast<std::streamsize>(tlen));
    }
    std::remove(ticket_out);
    std::rename(tmp.c_str(), ticket_out);
  }
  carthago::Match match = server.begin_match("example-match", 64, &r);
  if (!match) std::printf("no telemetry: %s\n", carthago_gs_result_name(r));

  std::string seen_token, session;  // `session` is empty while the player is not in the match
  CarthagoGsResult last_reject = CARTHAGO_GS_OK;
  int batches = 0;
  const auto frame = std::chrono::microseconds(15625);  // 64 ticks a second
  auto next = std::chrono::steady_clock::now();
  const uint32_t ticks = static_cast<uint32_t>(secs * 64);
  for (uint32_t tick = 1; tick <= ticks; tick++) {
    // 1. What the gateway reported since the last tick.
    CarthagoGsEvent e;
    while (server.poll(e)) {
      switch (e.kind) {
        case CARTHAGO_GS_EVENT_KICK:
          std::printf("KICK session=%s player=%s reason=%s\n", e.session_id, e.player_hash, e.text);
          if (session == e.session_id) session.clear();  // a real server disconnects the player here
          break;
        case CARTHAGO_GS_EVENT_TRUST:
          std::printf("TRUST session=%s trust=%u flags=0x%llx\n", e.session_id, e.trust_level,
                      static_cast<unsigned long long>(e.attest_flags));
          break;
        case CARTHAGO_GS_EVENT_LINK_UP: std::printf("LINK UP\n"); break;
        case CARTHAGO_GS_EVENT_LINK_DOWN: std::printf("LINK DOWN %s\n", e.text); break;
        case CARTHAGO_GS_EVENT_SESSION_UNKNOWN:
          // The gateway no longer has this session. A real server asks the client for its
          // current token; here the client example writes it to the file by itself.
          std::printf("SESSION UNKNOWN session=%s\n", e.session_id);
          break;
        case CARTHAGO_GS_EVENT_BATCH_REFUSED:
        case CARTHAGO_GS_EVENT_BATCH_WARNING:
          std::printf("BATCH %llu of %s: %s\n", static_cast<unsigned long long>(e.batch_seq), e.session_id, e.text);
          break;
        default: break;  // a kind added later
      }
    }

    // 2. Admission: the token the player sent, bound to the account this connection
    //    authenticated as. A changed token is the player's new session.
    if (tick % 8 == 1) {
      const std::string token = read_file(token_file);
      if (!token.empty() && token != seen_token) {
        seen_token = token;
        const carthago::Admission a = server.admit(token.c_str(), player.c_str());
        const CarthagoGsResult before = last_reject;
        last_reject = a.result;
        if (a.ok()) {
          session = a.player.session_id;
          std::printf("ADMIT session=%s trust=%u flags=0x%llx\n", a.player.session_id, a.player.trust_level,
                      static_cast<unsigned long long>(a.player.attest_flags));
          if (match) match.player(0, session.c_str(), player.c_str(), 1500);
        } else {
          if (a.result != before) std::printf("REJECT %s\n", a.reason());
          if (a.result == CARTHAGO_GS_REJECT_GATEWAY_UNREACHABLE) seen_token.clear();  // try again later
        }
      }
    }

    // 3. Telemetry: what the server itself knows about this tick.
    if (match) {
      match.tick(tick);
      if (!session.empty()) {
        match.aim(0, tick, 90.0f + 20.0f * std::sin(tick * 0.01f), 2.0f * std::sin(tick * 0.03f));
        match.commands(0, 1);
        if (tick % 96 == 0) match.shot(0, tick, -1, false, false, false, 0.0f, "rifle");
      }
      if (tick % 64 == 0) {
        r = match.flush();
        if (r == CARTHAGO_GS_OK) batches++;
        else if (r != CARTHAGO_GS_ERR_QUEUE_FULL) std::printf("flush: %s\n", carthago_gs_result_name(r));
      }
    }

    next += frame;
    std::this_thread::sleep_until(next);
  }
  if (!session.empty()) server.release(session.c_str());
  if (match && match.end() == CARTHAGO_GS_OK) batches++;
  std::printf("MATCH ENDED batches=%d\n", batches);
  return 0;
}
