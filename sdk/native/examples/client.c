/* A game client in C99: the whole client-side integration of carthago_sentinel.h, with no
 * engine and no platform code beyond a sleep.
 *
 *   carthago-example-client --key HEX --token-out FILE [--player HASH] [--tenant demo]
 *       [--gateway ws://127.0.0.1:8750/v1/client] [--pin HEX[,HEX]] [--reconnect 8]
 *       [--secs 20]
 *
 * It opens a session, ticks the SDK once per frame, and writes the session token to FILE
 * whenever there is a new one: after the first handshake and after every restored session.
 * A real game sends the token to its game server over its own connection instead; the file
 * stands in for that so the game-server example can be run beside it.
 *
 * Exit codes: 0 ran to the end, 1 setup or session failure, 3 banned, 10 kicked. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "carthago_sentinel.h"

#ifdef _WIN32
#include <windows.h>
static void sleep_ms(unsigned ms) { Sleep(ms); }
#else
#include <time.h>
static void sleep_ms(unsigned ms) {
  struct timespec ts;
  ts.tv_sec = ms / 1000;
  ts.tv_nsec = (long)(ms % 1000) * 1000000L;
  nanosleep(&ts, NULL);
}
#endif

static const char* arg(int argc, char** argv, const char* name, const char* def) {
  int i;
  for (i = 1; i + 1 < argc; i++)
    if (strcmp(argv[i], name) == 0) return argv[i + 1];
  return def;
}

/* Callbacks run on the SDK's thread: keep them short. These only print. */
static void on_log(int32_t level, const char* msg, void* user) {
  (void)user;
  if (level >= CARTHAGO_LOG_WARN) printf("[sdk] %s\n", msg);
}

static void on_kick(const char* reason, void* user) {
  (void)user;
  printf("KICKED %s\n", reason);
}

static void on_session_event(const CarthagoSessionEvent* e, void* user) {
  (void)user;
  switch (e->kind) {
    case CARTHAGO_SESSION_RECONNECTING: printf("RECONNECTING attempt=%u\n", e->attempt); break;
    case CARTHAGO_SESSION_RESTORED: printf("RESTORED trust=%u flags=0x%llx\n", e->trust_level, (unsigned long long)e->attest_flags); break;
    case CARTHAGO_SESSION_LOST: printf("LOST\n"); break;
    case CARTHAGO_SESSION_TRUST_CHANGED: printf("TRUST CHANGED trust=%u flags=0x%llx\n", e->trust_level, (unsigned long long)e->attest_flags); break;
    default: break; /* a kind added later */
  }
}

/* Fetches the current token and replaces FILE with it in one step. */
static int write_token(const char* path) {
  char token[4096], tmp[1024];
  size_t len = sizeof token;
  FILE* f;
  if (carthago_get_session_token(token, &len) != CARTHAGO_OK) return 0;
  if (snprintf(tmp, sizeof tmp, "%s.tmp", path) >= (int)sizeof tmp) return 0;
  if (!(f = fopen(tmp, "wb"))) return 0;
  fwrite(token, 1, len, f);
  fclose(f);
  remove(path); /* rename does not replace an existing file on Windows */
  return rename(tmp, path) == 0;
}

int main(int argc, char** argv) {
  const char* key = arg(argc, argv, "--key", NULL);
  const char* token_out = arg(argc, argv, "--token-out", NULL);
  const char* ticket_file = arg(argc, argv, "--ticket-file", NULL);
  const char* player = arg(argc, argv, "--player", "player-hash-example-0001");
  const double secs = atof(arg(argc, argv, "--secs", "20"));
  CarthagoConfig cfg;
  CarthagoStatus st;
  CarthagoResult r;
  uint32_t epoch = 0, state = CARTHAGO_STATE_IDLE;
  int frames_left, exit_code = 0;

  setvbuf(stdout, NULL, _IOLBF, 0);
  if (!key || !token_out) {
    fprintf(stderr, "--key (the gateway's identity key, public-keys.json server_identity.public_key) and --token-out are required\n");
    return 1;
  }
  if (carthago_abi_version() != CARTHAGO_ABI_VERSION) {
    fprintf(stderr, "the SDK library implements ABI %u, this game was built for %u\n", carthago_abi_version(), CARTHAGO_ABI_VERSION);
    return 1;
  }

  memset(&cfg, 0, sizeof cfg);
  cfg.abi_version = CARTHAGO_ABI_VERSION;
  cfg.struct_size = sizeof cfg;
  cfg.tenant_id = arg(argc, argv, "--tenant", "demo");
  cfg.build_id = "example-client-1";
  cfg.gateway_url = arg(argc, argv, "--gateway", "ws://127.0.0.1:8750/v1/client");
  cfg.server_identity_key_hex = key;
  cfg.tls_pins_hex = arg(argc, argv, "--pin", NULL); /* required with wss:// */
  cfg.log = on_log;
  /* The SDK opens a new session by itself when the connection is lost. */
  cfg.reconnect_max_attempts = (uint32_t)atoi(arg(argc, argv, "--reconnect", "8"));
  if ((r = carthago_init(&cfg)) != CARTHAGO_OK) {
    printf("carthago_init failed: %d\n", r);
    return 1;
  }
  printf("SDK %s\n", carthago_sdk_version());
  carthago_set_kick_callback(on_kick, NULL);
  carthago_set_session_callback(on_session_event, NULL);
  carthago_set_activity(CARTHAGO_MENU);
  /* No on_ready callback: this game polls the status once per frame instead. */
  if (ticket_file) {
    char ticket[1025];
    size_t n = 0;
    int tries;
    for (tries = 0; tries < 200; tries++) {
      FILE* f = fopen(ticket_file, "rb");
      if (f) {
        n = fread(ticket, 1, sizeof ticket - 1, f);
        fclose(f);
        while (n > 0 && (ticket[n - 1] == '\n' || ticket[n - 1] == '\r' || ticket[n - 1] == ' ')) n--;
        ticket[n] = '\0';
        if (n > 0) break;
      }
      sleep_ms(50);
    }
    if (n == 0) {
      printf("no player ticket in %s\n", ticket_file);
      carthago_shutdown();
      return 1;
    }
    r = carthago_begin_session_with_ticket(player, ticket, NULL, NULL);
  } else {
    r = carthago_begin_session(player, NULL, NULL);
  }
  if (r != CARTHAGO_OK) {
    printf("carthago_begin_session failed: %d\n", r);
    carthago_shutdown();
    return 1;
  }

  /* The frame loop, at about 200 frames a second. */
  for (frames_left = (int)(secs * 200); frames_left > 0; frames_left--) {
    carthago_tick();
    memset(&st, 0, sizeof st);
    st.struct_size = sizeof st;
    if (carthago_get_status(&st) != CARTHAGO_OK) break;
    if (st.session_epoch != epoch) {
      /* A new session: the first one, or one that replaced a lost one. Its token is new,
       * and the game server must be given it. */
      epoch = st.session_epoch;
      if (!write_token(token_out)) {
        printf("cannot write %s\n", token_out);
        exit_code = 1;
        break;
      }
      printf("SESSION %u trust=%u flags=0x%llx\n", epoch, st.trust_level, (unsigned long long)st.attest_flags);
      carthago_set_activity(CARTHAGO_IN_MATCH);
    }
    if (st.state != state) {
      state = st.state;
      if (state == CARTHAGO_STATE_FAILED) { printf("SESSION FAILED\n"); exit_code = 1; break; }
      if (state == CARTHAGO_STATE_BANNED) {
        char ref[64];
        size_t len = sizeof ref;
        if (carthago_get_ban(ref, &len, NULL, NULL) == CARTHAGO_OK) printf("BANNED reference %s\n", ref);
        exit_code = 3;
        break;
      }
      if (state == CARTHAGO_STATE_KICKED) { exit_code = 10; break; }
      if (state == CARTHAGO_STATE_DISCONNECTED) { printf("DISCONNECTED\n"); exit_code = 1; break; }
    }
    sleep_ms(5);
  }
  memset(&st, 0, sizeof st);
  st.struct_size = sizeof st;
  if (carthago_get_status(&st) == CARTHAGO_OK)
    printf("STATUS frames=%llu heartbeats=%llu/%llu\n", (unsigned long long)st.frames, (unsigned long long)st.heartbeats_acked, (unsigned long long)st.heartbeats_sent);
  carthago_shutdown();
  printf("EXIT %d\n", exit_code);
  return exit_code;
}
