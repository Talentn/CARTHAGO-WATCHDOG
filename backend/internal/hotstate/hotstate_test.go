package hotstate_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"google.golang.org/protobuf/proto"

	pb "carthago/backend/gen/carthago/v1"
	"carthago/backend/internal/analyzer"
	"carthago/backend/internal/bans"
	"carthago/backend/internal/dashboard"
	"carthago/backend/internal/gateway"
	"carthago/backend/internal/hotstate"
	"carthago/backend/internal/metrics"
	"carthago/backend/internal/sim/simclient"
	"carthago/backend/internal/store"
	"carthago/backend/internal/store/pgtest"
)

func testValkeyURL() string {
	if u := strings.TrimSpace(os.Getenv("CARTHAGO_TEST_VALKEY_URL")); u != "" {
		return u
	}
	if u := strings.TrimSpace(os.Getenv(hotstate.EnvValkeyURL)); u != "" {
		return u
	}
	return hotstate.DefaultDevValkeyURL
}

func randomPrefix(t testing.TB) string {
	t.Helper()
	var rnd [6]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		t.Fatal(err)
	}
	return "cwtest:" + hex.EncodeToString(rnd[:]) + ":"
}

func openPair(t testing.TB, prefix string) (*hotstate.Client, *hotstate.Client, *metrics.Registry, *metrics.Registry) {
	t.Helper()
	ctx := context.Background()
	regA, regB := metrics.New(), metrics.New()
	cA, err := hotstate.Open(ctx, hotstate.Config{
		URL:       testValkeyURL(),
		KeyPrefix: prefix,
		NodeID:    "node-a",
		Metrics:   regA,
	})
	if err != nil {
		t.Fatalf("open valkey node A: %v", err)
	}
	t.Cleanup(cA.Close)

	cB, err := hotstate.Open(ctx, hotstate.Config{
		URL:       testValkeyURL(),
		KeyPrefix: prefix,
		NodeID:    "node-b",
		Metrics:   regB,
	})
	if err != nil {
		t.Fatalf("open valkey node B: %v", err)
	}
	t.Cleanup(cB.Close)
	return cA, cB, regA, regB
}

func startEphemeralValkey(t testing.TB, extraArgs ...string) string {
	t.Helper()
	bin, err := exec.LookPath("valkey-server")
	if err != nil {
		bin, err = exec.LookPath("redis-server")
		if err != nil {
			t.Skip("valkey-server/redis-server not installed")
		}
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	args := append([]string{
		"--bind", "127.0.0.1",
		"--port", fmt.Sprintf("%d", port),
		"--save", "",
		"--appendonly", "no",
		"--dir", t.TempDir(),
	}, extraArgs...)
	cmd := exec.Command(bin, args...) // #nosec G204 -- test starts local valkey-server binary
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start ephemeral valkey: %v", err)
	}
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	})

	addr := fmt.Sprintf("127.0.0.1:%d", port)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return "valkey://" + addr + "/0"
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("ephemeral valkey did not listen on %s: %s", addr, stderr.String())
	return ""
}

func TestResolveValkeyURLAndRedaction(t *testing.T) {
	t.Setenv(hotstate.EnvValkeyURL, "")
	t.Setenv(hotstate.EnvValkeyURLFile, "")

	// Empty returns single-node mode.
	u, fromCLI, err := hotstate.ResolveValkeyURL("", "")
	if err != nil || u != "" || fromCLI {
		t.Fatalf("empty resolve: %q %v %v", u, fromCLI, err)
	}

	// Both flag URL and flag file refused.
	if _, _, err := hotstate.ResolveValkeyURL("valkey://127.0.0.1:6379/0", "/tmp/x"); err == nil {
		t.Fatal("expected error when both -valkey-url and -valkey-url-file are set")
	}

	// Secret file permission enforcement (0644 refused on Unix, 0600 accepted).
	dir := t.TempDir()
	broad := filepath.Join(dir, "broad.url")
	if err := os.WriteFile(broad, []byte("valkey://:topsecret@127.0.0.1:6379/0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if _, _, err := hotstate.ResolveValkeyURL("", broad); err == nil {
			t.Fatal("expected 0644 valkey url file to be refused")
		}
	}

	strict := filepath.Join(dir, "strict.url")
	if err := os.WriteFile(strict, []byte("valkey://user:topsecret@127.0.0.1:6379/0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	u, fromCLI, err = hotstate.ResolveValkeyURL("", strict)
	if err != nil || fromCLI || u != "valkey://user:topsecret@127.0.0.1:6379/0" {
		t.Fatalf("strict file resolve: %q %v %v", u, fromCLI, err)
	}

	// Env file precedence over env URL.
	t.Setenv(hotstate.EnvValkeyURL, "valkey://127.0.0.1:6379/1")
	t.Setenv(hotstate.EnvValkeyURLFile, strict)
	u, fromCLI, err = hotstate.ResolveValkeyURL("", "")
	if err != nil || fromCLI || u != "valkey://user:topsecret@127.0.0.1:6379/0" {
		t.Fatalf("env file precedence: %q %v %v", u, fromCLI, err)
	}

	if !hotstate.URLHasPassword(u) {
		t.Fatal("expected URLHasPassword=true")
	}
	if hotstate.URLHasPassword("valkey://127.0.0.1:6379/0") {
		t.Fatal("expected URLHasPassword=false without password")
	}
	redacted := hotstate.RedactURL(u)
	if strings.Contains(redacted, "topsecret") || !strings.Contains(redacted, "REDACTED") {
		t.Fatalf("unexpected redacted url: %q", redacted)
	}
}

func TestNoEvictionPolicyEnforcement(t *testing.T) {
	ctx := context.Background()

	// 1. Default local Valkey running with noeviction succeeds.
	c, err := hotstate.Open(ctx, hotstate.Config{
		URL:       testValkeyURL(),
		KeyPrefix: randomPrefix(t),
	})
	if err != nil {
		t.Fatalf("open noeviction valkey: %v", err)
	}
	if c.Policy() != "noeviction" {
		t.Fatalf("policy = %q, want noeviction", c.Policy())
	}
	c.Close()

	// 2. Ephemeral Valkey with allkeys-lru is refused by default and allowed with AllowEviction=true.
	lruURL := startEphemeralValkey(t, "--maxmemory-policy", "allkeys-lru")
	if _, err := hotstate.Open(ctx, hotstate.Config{
		URL:       lruURL,
		KeyPrefix: randomPrefix(t),
	}); !errors.Is(err, hotstate.ErrEvictionPolicy) {
		t.Fatalf("expected ErrEvictionPolicy for allkeys-lru, got: %v", err)
	}

	var warnBuf bytes.Buffer
	warnLog := slog.New(slog.NewTextHandler(&warnBuf, nil))
	c2, err := hotstate.Open(ctx, hotstate.Config{
		URL:           lruURL,
		AllowEviction: true,
		KeyPrefix:     randomPrefix(t),
		Logger:        warnLog,
	})
	if err != nil {
		t.Fatalf("open with AllowEviction=true failed: %v", err)
	}
	defer c2.Close()
	if c2.Policy() != "allkeys-lru" {
		t.Fatalf("policy = %q, want allkeys-lru", c2.Policy())
	}
	if !strings.Contains(warnBuf.String(), "not noeviction") {
		t.Fatalf("expected warning log for AllowEviction, got: %s", warnBuf.String())
	}

	// 3. Managed Valkey with CONFIG disabled logs a clear warning and connects gracefully.
	managedURL := startEphemeralValkey(t, "--maxmemory-policy", "noeviction", "--rename-command", "CONFIG", "")
	var managedBuf bytes.Buffer
	managedLog := slog.New(slog.NewTextHandler(&managedBuf, nil))
	c3, err := hotstate.Open(ctx, hotstate.Config{
		URL:       managedURL,
		KeyPrefix: randomPrefix(t),
		Logger:    managedLog,
	})
	if err != nil {
		t.Fatalf("open managed valkey (CONFIG disabled) failed: %v", err)
	}
	defer c3.Close()
	if c3.Policy() != "unknown" {
		t.Fatalf("managed policy = %q, want unknown", c3.Policy())
	}
	if !strings.Contains(managedBuf.String(), "CONFIG GET maxmemory-policy is disabled") {
		t.Fatalf("expected managed-valkey warning, got: %s", managedBuf.String())
	}
}

func TestMultiNodeTicketReplayRejected(t *testing.T) {
	ctx := context.Background()
	prefix := randomPrefix(t)
	vkA, vkB, regA, regB := openPair(t, prefix)
	pg := pgtest.Open(t)

	keys, err := gateway.LoadOrCreateKeys(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	const serverKey = "multi-node-server-key-123456"
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	gwA := gateway.New(gateway.Config{
		Tenants: map[string]string{"demo": serverKey},
		Tickets: vkA,
		Metrics: regA,
	}, keys, pg, log)
	gwB := gateway.New(gateway.Config{
		Tenants: map[string]string{"demo": serverKey},
		Tickets: vkB,
		Metrics: regB,
	}, keys, pg, log)

	srvA := httptest.NewServer(gwA.Handler())
	defer srvA.Close()
	srvB := httptest.NewServer(gwB.Handler())
	defer srvB.Close()

	wsA := "ws" + strings.TrimPrefix(srvA.URL, "http") + "/v1/client"
	wsB := "ws" + strings.TrimPrefix(srvB.URL, "http") + "/v1/client"

	dk := simclient.NewDeviceKey()
	ticket := simclient.Ticket(serverKey, "demo", "player-alice", dk)
	idPub := keys.Identity.Public().(ed25519.PublicKey)

	// Redeem ticket on node A -> succeeds.
	pA, _, err := simclient.SignIn(ctx, wsA, "demo", "player-alice", idPub, dk, ticket)
	if err != nil {
		t.Fatalf("node A sign-in with fresh ticket failed: %v", err)
	}
	defer func() {
		pctx, cancel := context.WithCancel(ctx)
		cancel()
		pA.Play(pctx, time.Second)
	}()

	// Replay the exact same ticket on node B -> rejected with ticket_replayed!
	if _, _, err := simclient.SignIn(ctx, wsB, "demo", "player-alice", idPub, dk, ticket); err == nil || !strings.Contains(err.Error(), "ticket_replayed") {
		t.Fatalf("expected ticket_replayed on node B, got: %v", err)
	}

	// Verify Valkey metrics recorded the denied ticket.
	var metricsText bytes.Buffer
	if err := regB.WriteText(&metricsText); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(metricsText.String(), `carthago_valkey_ops_total{op="ticket",result="denied"} 1`) {
		t.Fatalf("missing denied ticket metric:\n%s", metricsText.String())
	}
}

func TestMultiNodeSharedHourlyBanCap(t *testing.T) {
	ctx := context.Background()
	prefix := randomPrefix(t)
	vkA, vkB, _, _ := openPair(t, prefix)
	pg := pgtest.Open(t)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	now := time.Now().UTC().Truncate(time.Millisecond)
	svcA := bans.New(pg, log)
	svcB := bans.New(pg, log)
	svcA.Now = func() time.Time { return now }
	svcB.Now = func() time.Time { return now }
	svcA.SetHourlyCapCounter(vkA.HourlyCaps(pg))
	svcB.SetHourlyCapCounter(vkB.HourlyCaps(pg))

	pol := bans.Policy{
		Mode:       bans.ModeEnforce,
		MinTier:    analyzer.TierCorroborated,
		Duration:   24 * time.Hour,
		MaxPerHour: 2,
	}
	if err := svcA.SetPolicy(pol); err != nil {
		t.Fatal(err)
	}
	if err := svcB.SetPolicy(pol); err != nil {
		t.Fatal(err)
	}

	makeCorroboratedSession := func(player string) store.Session {
		sid := "sess-" + player
		devID := "dev-" + player
		if err := pg.UpsertDevice(ctx, &store.Device{
			DeviceID:  devID,
			TenantID:  "demo",
			KeyAlg:    int32(pb.DeviceKeyAlg_DEVICE_KEY_ALG_ED25519_SOFTWARE),
			PublicKey: bytes.Repeat([]byte{0x11}, 32),
			FirstSeen: now.Add(-time.Minute),
			LastSeen:  now,
		}); err != nil {
			t.Fatal(err)
		}
		sess := store.Session{
			SessionID:     sid,
			TenantID:      "demo",
			PlayerHash:    player,
			DeviceID:      devID,
			State:         store.SessionActive,
			CreatedAt:     now.Add(-time.Minute),
			ExpiresAt:     now.Add(time.Hour),
			LastHeartbeat: now,
			Bound:         true,
		}
		if err := pg.PutSession(ctx, &sess); err != nil {
			t.Fatal(err)
		}
		// Two independent strong mechanisms (mapped_image [memory] + external_writer [handles]).
		for _, rule := range []string{"mapped_image", "external_writer"} {
			info := analyzer.InfoOf(rule)
			if err := pg.AddEvidence(ctx, []store.Evidence{{
				TenantID:    "demo",
				SessionID:   sid,
				PlayerHash:  player,
				Source:      "client",
				Rule:        rule,
				Severity:    4,
				Score:       1.0,
				Tier:        int(info.Tier),
				Class:       string(info.Class),
				Mechanism:   info.Mechanism,
				Fingerprint: rule + "|" + player,
				Observer:    store.ObserverClient,
				Summary:     "synthetic strong finding for " + player,
				ObservedAt:  now.Add(-5 * time.Second),
				ExpiresAt:   now.Add(info.Class.Lifetime()),
			}}); err != nil {
				t.Fatal(err)
			}
		}
		return sess
	}

	// Player 1 via Node A -> ban #1.
	out1, err := svcA.Consider(ctx, makeCorroboratedSession("p1"))
	if err != nil || !out1.Created || out1.Ban == nil {
		t.Fatalf("node A ban #1 failed: out=%+v err=%v", out1, err)
	}
	// Player 2 via Node B -> ban #2.
	out2, err := svcB.Consider(ctx, makeCorroboratedSession("p2"))
	if err != nil || !out2.Created || out2.Ban == nil {
		t.Fatalf("node B ban #2 failed: out=%+v err=%v", out2, err)
	}
	// Player 3 via Node A -> hits shared cap (2/2), downgraded to proposal!
	out3, err := svcA.Consider(ctx, makeCorroboratedSession("p3"))
	if err != nil {
		t.Fatalf("node A consider #3 err: %v", err)
	}
	if out3.Ban != nil || out3.Proposal == nil {
		t.Fatalf("expected shared hourly cap to downgrade player 3 to a proposal, got ban=%v proposal=%v", out3.Ban, out3.Proposal)
	}

	// Cold-start hydration from PostgreSQL on a brand-new prefix sees the 2 existing automatic bans.
	vkCold, err := hotstate.Open(ctx, hotstate.Config{
		URL:       testValkeyURL(),
		KeyPrefix: randomPrefix(t),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer vkCold.Close()
	nCold, err := vkCold.HourlyCaps(pg).AutomaticBansSince(ctx, "demo", now.Add(-time.Hour))
	if err != nil || nCold != 2 {
		t.Fatalf("cold-start hydrated ban count = %d (err=%v), want 2", nCold, err)
	}

	// Fail-safe fallback to PostgreSQL when Valkey is closed.
	vkCold.Close()
	nFallback, err := vkCold.HourlyCaps(pg).AutomaticBansSince(ctx, "demo", now.Add(-time.Hour))
	if err != nil || nFallback != 2 {
		t.Fatalf("fallback ban count = %d (err=%v), want 2", nFallback, err)
	}
}

func TestMultiNodeCrossNodeKickPubSub(t *testing.T) {
	ctx := context.Background()
	prefix := randomPrefix(t)
	vkA, vkB, regA, regB := openPair(t, prefix)
	pg := pgtest.Open(t)

	keys, err := gateway.LoadOrCreateKeys(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	const serverKey = "kick-pubsub-server-key-123456"
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	gwA := gateway.New(gateway.Config{
		Tenants:        map[string]string{"demo": serverKey},
		Tickets:        vkA,
		KickDispatcher: vkA,
		Metrics:        regA,
	}, keys, pg, log)
	gwB := gateway.New(gateway.Config{
		Tenants:        map[string]string{"demo": serverKey},
		Tickets:        vkB,
		KickDispatcher: vkB,
		Metrics:        regB,
	}, keys, pg, log)

	subCtx, subCancel := context.WithCancel(ctx)
	var selfTriggered atomic.Int64
	readyA := make(chan struct{})
	readyB := make(chan struct{})
	var subWG sync.WaitGroup
	subWG.Add(2)
	go func() {
		defer subWG.Done()
		_ = vkA.SubscribeWithReady(subCtx, func() { close(readyA) }, func(ev gateway.KickEvent) {
			selfTriggered.Add(1)
			gwA.Sessions().ApplyRemoteKick(ev)
		})
	}()
	go func() {
		defer subWG.Done()
		_ = vkB.SubscribeWithReady(subCtx, func() { close(readyB) }, func(ev gateway.KickEvent) {
			gwB.Sessions().ApplyRemoteKick(ev)
		})
	}()
	select {
	case <-readyA:
	case <-time.After(5 * time.Second):
		t.Fatal("node A subscriber did not become ready")
	}
	select {
	case <-readyB:
	case <-time.After(5 * time.Second):
		t.Fatal("node B subscriber did not become ready")
	}

	srvB := httptest.NewServer(gwB.Handler())
	defer srvB.Close()
	wsClientB := "ws" + strings.TrimPrefix(srvB.URL, "http") + "/v1/client"
	wsGsB := "ws" + strings.TrimPrefix(srvB.URL, "http") + "/v1/gs"
	idPub := keys.Identity.Public().(ed25519.PublicKey)

	// Connect client 1 to Node B.
	dk1 := simclient.NewDeviceKey()
	p1, _, err := simclient.SignIn(ctx, wsClientB, "demo", "bob", idPub, dk1, simclient.Ticket(serverKey, "demo", "bob", dk1))
	if err != nil {
		t.Fatalf("client 1 sign-in on node B: %v", err)
	}
	playCtx, playCancel := context.WithCancel(ctx)
	defer playCancel()
	p1.Play(playCtx, 250*time.Millisecond)

	// Attach a game-server watcher on Node B for client 1's session.
	gsWS, _, err := websocket.Dial(ctx, wsGsB, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + serverKey}},
	})
	if err != nil {
		t.Fatalf("gs dial node B: %v", err)
	}
	defer gsWS.CloseNow()
	watchFrame, _ := proto.Marshal(&pb.GsClientMsg{Body: &pb.GsClientMsg_Watch{Watch: &pb.WatchSession{SessionId: p1.SessionID()}}})
	if err := gsWS.Write(ctx, websocket.MessageBinary, watchFrame); err != nil {
		t.Fatal(err)
	}
	// Read WatchAck.
	_, ackBytes, err := gsWS.Read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var ackMsg pb.GsServerMsg
	if err := proto.Unmarshal(ackBytes, &ackMsg); err != nil || !ackMsg.GetWatchAck().GetKnown() {
		t.Fatalf("unexpected watch ack: %+v %v", &ackMsg, err)
	}

	// Issue a single-session kick on Node A -> Node B terminates client 1 and tells its watcher!
	gwA.Sessions().Kick(p1.SessionID(), "integrity_violation:test_remote")

	// Game server watcher on Node B receives Kick.
	rctx, rcancel := context.WithTimeout(ctx, 5*time.Second)
	defer rcancel()
	_, kickBytes, err := gsWS.Read(rctx)
	if err != nil {
		t.Fatalf("expected Kick on node B game-server watcher: %v", err)
	}
	var kickMsg pb.GsServerMsg
	if err := proto.Unmarshal(kickBytes, &kickMsg); err != nil {
		t.Fatal(err)
	}
	if kickMsg.GetKick().GetSessionId() != p1.SessionID() || kickMsg.GetKick().GetReason() != "integrity_violation:test_remote" {
		t.Fatalf("unexpected remote kick on watcher: %+v", kickMsg.GetKick())
	}

	// Client 1 receives the kick as well.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && p1.Seen().Kicked == "" {
		time.Sleep(20 * time.Millisecond)
	}
	if got := p1.Seen().Kicked; got != "integrity_violation:test_remote" {
		t.Fatalf("client 1 kicked reason = %q, want integrity_violation:test_remote", got)
	}

	// Connect client 2 to Node B and test cross-node player kick (EndSessions) from Node A.
	dk2 := simclient.NewDeviceKey()
	p2, _, err := simclient.SignIn(ctx, wsClientB, "demo", "carol", idPub, dk2, simclient.Ticket(serverKey, "demo", "carol", dk2))
	if err != nil {
		t.Fatalf("client 2 sign-in on node B: %v", err)
	}
	p2.Play(playCtx, 250*time.Millisecond)

	gwA.Sessions().EndSessions("demo", "carol", "", bans.KickReason)
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && p2.Seen().Kicked == "" {
		time.Sleep(20 * time.Millisecond)
	}
	if got := p2.Seen().Kicked; got != bans.KickReason {
		t.Fatalf("client 2 kicked reason = %q, want %q", got, bans.KickReason)
	}

	// Loop prevention: Node A must have ignored its own published events.
	if selfTriggered.Load() != 0 {
		t.Fatalf("node A invoked remote kick callback %d times for its own events", selfTriggered.Load())
	}

	// Graceful shutdown: cancel subscriber context and ensure both goroutines exit promptly.
	subCancel()
	done := make(chan struct{})
	go func() {
		subWG.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Pub/Sub subscribers did not exit cleanly on shutdown")
	}

	// Verify Prometheus metrics on both nodes.
	var textA, textB bytes.Buffer
	_ = regA.WriteText(&textA)
	_ = regB.WriteText(&textB)
	if !strings.Contains(textA.String(), `carthago_valkey_remote_kicks_total{direction="published"} 2`) {
		t.Fatalf("missing published kick metric on node A:\n%s", textA.String())
	}
	if !strings.Contains(textA.String(), `carthago_valkey_remote_kicks_total{direction="ignored_self"} 2`) {
		t.Fatalf("missing ignored_self kick metric on node A:\n%s", textA.String())
	}
	if !strings.Contains(textB.String(), `carthago_valkey_remote_kicks_total{direction="received"} 2`) {
		t.Fatalf("missing received kick metric on node B:\n%s", textB.String())
	}
}

func TestMultiNodeStandingBanCacheAndFallback(t *testing.T) {
	ctx := context.Background()
	prefix := randomPrefix(t)
	vkA, vkB, regA, regB := openPair(t, prefix)
	pg := pgtest.Open(t)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	now := time.Now().UTC().Truncate(time.Millisecond)
	svcA := bans.New(pg, log)
	svcB := bans.New(pg, log)
	svcA.Now = func() time.Time { return now }
	svcB.Now = func() time.Time { return now }
	lookupA := vkA.StandingBans(pg)
	lookupB := vkB.StandingBans(pg)
	svcA.SetStandingBanLookup(lookupA)
	svcB.SetStandingBanLookup(lookupB)

	// 1. Clean player + device: first call misses and populates negative cache; second call hits.
	if b, err := svcB.Refused(ctx, "demo", "clean-p1", "shared-dev-1"); err != nil || b != nil {
		t.Fatalf("expected clean-p1 not banned: %+v %v", b, err)
	}
	if b, err := svcB.Refused(ctx, "demo", "clean-p1", "shared-dev-1"); err != nil || b != nil {
		t.Fatalf("expected cached clean-p1 not banned: %+v %v", b, err)
	}
	// Also cache a second clean account sharing the same device key.
	if b, err := svcB.Refused(ctx, "demo", "alt-p2", "shared-dev-1"); err != nil || b != nil {
		t.Fatalf("expected alt-p2 not banned: %+v %v", b, err)
	}

	var metText bytes.Buffer
	_ = regB.WriteText(&metText)
	if !strings.Contains(metText.String(), `carthago_valkey_ban_cache_total{result="hit"}`) {
		t.Fatalf("expected standing-ban cache hits:\n%s", metText.String())
	}

	// 2. Node A bans clean-p1 on shared-dev-1 -> invalidates both player and device keys in Valkey.
	banRec, created, err := svcA.Ban(ctx, bans.Request{
		Session:  store.Session{TenantID: "demo", PlayerHash: "clean-p1", DeviceID: "shared-dev-1", SessionID: "s1"},
		By:       "admin1",
		Admin:    true,
		Reason:   "confirmed cheat",
		Duration: 24 * time.Hour,
	})
	if err != nil || !created || banRec == nil {
		t.Fatalf("node A ban failed: %+v %v %v", banRec, created, err)
	}

	// Node B immediately sees clean-p1 banned.
	if got, err := svcB.Refused(ctx, "demo", "clean-p1", "shared-dev-1"); err != nil || got == nil || got.Ref != banRec.Ref {
		t.Fatalf("node B did not immediately observe ban for clean-p1: %+v %v", got, err)
	}
	// Node B ALSO immediately sees alt-p2 refused because shared-dev-1 was invalidated independently!
	if got, err := svcB.Refused(ctx, "demo", "alt-p2", "shared-dev-1"); err != nil || got == nil || got.Ref != banRec.Ref {
		t.Fatalf("node B did not immediately observe device ban for alt-p2: %+v %v", got, err)
	}

	// 3. Node A lifts the ban -> Node B immediately allows both accounts again!
	if _, _, err := svcA.Lift(ctx, "demo", banRec.ID, "admin2", "false positive"); err != nil {
		t.Fatalf("node A lift failed: %v", err)
	}
	if got, err := svcB.Refused(ctx, "demo", "clean-p1", "shared-dev-1"); err != nil || got != nil {
		t.Fatalf("node B still saw lifted ban for clean-p1: %+v %v", got, err)
	}
	if got, err := svcB.Refused(ctx, "demo", "alt-p2", "shared-dev-1"); err != nil || got != nil {
		t.Fatalf("node B still saw lifted ban for alt-p2: %+v %v", got, err)
	}

	// 4. Fail-safe fallback to PostgreSQL when Node B's Valkey connection is closed.
	ban2, _, err := svcA.Ban(ctx, bans.Request{
		Session:  store.Session{TenantID: "demo", PlayerHash: "fallback-player", DeviceID: "dev-fb", SessionID: "s2"},
		By:       "admin1",
		Admin:    true,
		Reason:   "fallback check",
		Duration: 24 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	vkB.Close()
	gotFB, err := svcB.Refused(ctx, "demo", "fallback-player", "dev-fb")
	if err != nil || gotFB == nil || gotFB.Ref != ban2.Ref {
		t.Fatalf("fallback to PostgreSQL failed: %+v %v", gotFB, err)
	}
	var fbText bytes.Buffer
	_ = regB.WriteText(&fbText)
	if !strings.Contains(fbText.String(), `carthago_valkey_ban_cache_total{result="fallback"}`) {
		t.Fatalf("expected fallback metric after Valkey close:\n%s", fbText.String())
	}
	_ = regA
}

func TestMultiNodeSharedHandshakeLimiter(t *testing.T) {
	prefix := randomPrefix(t)
	vkA, vkB, _, _ := openPair(t, prefix)

	cfg := hotstate.HandshakeConfig{
		Max:             3,
		MaxPerIP:        2,
		StudioBurst:     2,
		StudioPerSecond: 0.01,
	}
	limA := vkA.HandshakeLimiter(cfg)
	limB := vkB.HandshakeLimiter(cfg)

	// Shared per-IP concurrency limit (MaxPerIP=2 across A and B).
	if !limA.Acquire("203.0.113.10") {
		t.Fatal("node A acquire 1 failed")
	}
	if !limB.Acquire("203.0.113.10") {
		t.Fatal("node B acquire 2 failed")
	}
	if limA.Acquire("203.0.113.10") {
		t.Fatal("expected 3rd concurrent acquire for same IP across nodes to be refused")
	}
	if got := limA.InProgress(); got != 2 {
		t.Fatalf("InProgress = %d, want 2", got)
	}

	// Global concurrency limit (Max=3 across A and B).
	if !limA.Acquire("203.0.113.11") {
		t.Fatal("node A acquire on second IP failed")
	}
	if limB.Acquire("203.0.113.12") {
		t.Fatal("expected 4th global concurrent acquire across nodes to be refused")
	}

	// Releasing on Node B immediately frees slot for Node A.
	limB.Release("203.0.113.10")
	if !limA.Acquire("203.0.113.10") {
		t.Fatal("expected acquire to succeed after peer released slot")
	}
	limA.Release("203.0.113.10")
	limA.Release("203.0.113.10")
	limA.Release("203.0.113.11")
	if got := limB.InProgress(); got != 0 {
		t.Fatalf("InProgress after releases = %d, want 0", got)
	}

	// Shared per-studio start-rate limit (StudioBurst=2 across A and B).
	ctx := context.Background()
	if !limA.AllowStudio(ctx, "studio-x") {
		t.Fatal("studio token 1 on node A failed")
	}
	if !limB.AllowStudio(ctx, "studio-x") {
		t.Fatal("studio token 2 on node B failed")
	}
	if limA.AllowStudio(ctx, "studio-x") {
		t.Fatal("expected 3rd studio handshake across nodes to be rate-limited")
	}
}

func TestMultiNodeDashboardLoginLimits(t *testing.T) {
	ctx := context.Background()
	prefix := randomPrefix(t)
	vkA, vkB, _, _ := openPair(t, prefix)
	pg := pgtest.Open(t)

	// Verify direct store.LoginLimitStore contract on Valkey.
	now := time.Now().UTC().Truncate(time.Millisecond)
	if err := vkA.PutLoginLimit(ctx, store.LoginLimit{
		Kind: "acct", Key: "k1", N: 3, Locks: 1,
		First: now, Last: now, Until: now.Add(time.Minute), Expires: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	rows, err := vkB.LoginLimits(ctx, now)
	if err != nil || len(rows) != 1 || rows[0].Key != "k1" || rows[0].N != 3 {
		t.Fatalf("LoginLimits across nodes: %+v %v", rows, err)
	}
	if err := vkB.DeleteLoginLimit(ctx, "acct", "k1"); err != nil {
		t.Fatal(err)
	}
	if rows, err := vkA.LoginLimits(ctx, now); err != nil || len(rows) != 0 {
		t.Fatalf("LoginLimits after delete: %+v %v", rows, err)
	}

	// Create a real dashboard admin account and boot two dashboard servers sharing Valkey.
	const pw = "CorrectHorseBatteryStaple-2026!"
	if err := (dashboard.Bootstrap{Store: pg}).CreateAdmin(ctx, "demo", "alice", pw); err != nil {
		t.Fatal(err)
	}
	secret := bytes.Repeat([]byte{0x42}, 32)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	newDash := func(vk *hotstate.Client) *httptest.Server {
		d, err := dashboard.New(dashboard.Config{
			AllowedHosts: []string{"127.0.0.1", "localhost"},
		}, pg, log)
		if err != nil {
			t.Fatal(err)
		}
		if err := d.ConfigureAuth(dashboard.AuthConfig{
			Loopback:    true,
			SecretKey:   secret,
			LoginLimits: vk,
		}); err != nil {
			t.Fatal(err)
		}
		return httptest.NewServer(d.Handler())
	}
	dashA := newDash(vkA)
	defer dashA.Close()
	dashB := newDash(vkB)
	defer dashB.Close()

	attemptLogin := func(baseURL, password string) (int, string) {
		jar, _ := cookiejar.New(nil)
		client := &http.Client{
			Jar: jar,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		resp, err := client.Get(baseURL + "/login")
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()

		// Extract CSRF hidden input value from the login form.
		csrf := extractHiddenCSRF(t, string(body))
		form := url.Values{
			"csrf":     {csrf},
			"tenant":   {"demo"},
			"name":     {"alice"},
			"password": {password},
		}
		req, err := http.NewRequest(http.MethodPost, baseURL+"/login", strings.NewReader(form.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		postResp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		postBody, _ := io.ReadAll(postResp.Body)
		_ = postResp.Body.Close()
		return postResp.StatusCode, string(postBody)
	}

	// 5 failed sign-ins on Node A lock out the account in Valkey.
	for i := 0; i < 5; i++ {
		code, _ := attemptLogin(dashA.URL, "wrong-password-attempt")
		if code != http.StatusUnauthorized && code != http.StatusTooManyRequests {
			t.Fatalf("attempt %d on node A: status = %d", i+1, code)
		}
	}

	// Even with the CORRECT password, Node B immediately rejects the sign-in because the
	// account lockout is shared via Valkey!
	codeB, bodyB := attemptLogin(dashB.URL, pw)
	if codeB != http.StatusTooManyRequests {
		t.Fatalf("expected 429 lockout on node B after 5 failures on node A, got %d (%s)", codeB, bodyB)
	}
}

func extractHiddenCSRF(t *testing.T, html string) string {
	t.Helper()
	const marker = `name="csrf" value="`
	i := strings.Index(html, marker)
	if i < 0 {
		t.Fatalf("csrf token not found in login page")
	}
	rest := html[i+len(marker):]
	j := strings.IndexByte(rest, '"')
	if j < 0 {
		t.Fatalf("unterminated csrf value")
	}
	return rest[:j]
}
