package gateway

import (
	"context"
	"io"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	pb "carthago/backend/gen/carthago/v1"
	"carthago/backend/internal/bans"
	"carthago/backend/internal/bans/banstest"
	"carthago/backend/internal/pipeline"
	"carthago/backend/internal/protocol"
	"carthago/backend/internal/store"
	"carthago/backend/internal/store/pgtest"
)

func TestPlayerTicketValidationAndReplay(t *testing.T) {
	e := newEnv(t)
	now := time.Now()
	dk := softwareKey()
	otherDK := softwareKey()
	key := protocol.TicketKey(serverKey)

	issue := func(tok protocol.Ticket, k [32]byte) string {
		s, err := protocol.IssueTicket(k, tok)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}

	// 1. Missing ticket is refused by default and leaves no session or device in the store.
	if r := sendHello(t, e, &pb.Hello{
		ProtocolVersion: 1, SdkVersion: "test", TenantId: "demo", BuildId: "b1",
		ClientEphPub: make32(), DeviceKey: &pb.DeviceKey{Alg: dk.alg, PublicKey: dk.pub},
		PlayerIdHash: "victim",
	}); !strings.HasPrefix(r, "ticket_required") {
		t.Fatalf("missing ticket: got %q, want ticket_required", r)
	}
	if _, err := e.st.GetDevice(context.Background(), deviceIDOf(dk)); err != store.ErrNotFound {
		t.Fatalf("refused handshake wrote device row: %v", err)
	}

	// 2. Forged signature (wrong server key).
	forged := issue(protocol.NewTicket("demo", "victim", deviceIDOf(dk), now, protocol.DefaultTicketLifetime), protocol.TicketKey("wrong-server-key"))
	if _, err := handshakeAs(t, e, dk, "victim", false, func(h *pb.Hello) { h.PlayerTicket = forged }); err == nil || !strings.Contains(err.Error(), "bad_ticket") {
		t.Fatalf("forged ticket: %v", err)
	}

	// 3. Expired ticket.
	expired := issue(protocol.NewTicket("demo", "victim", deviceIDOf(dk), now.Add(-10*time.Minute), 5*time.Minute), key)
	if _, err := handshakeAs(t, e, dk, "victim", false, func(h *pb.Hello) { h.PlayerTicket = expired }); err == nil || !strings.Contains(err.Error(), "ticket_expired") {
		t.Fatalf("expired ticket: %v", err)
	}

	// 4. Wrong player id.
	wrongPlayer := issue(protocol.NewTicket("demo", "other-player", deviceIDOf(dk), now, protocol.DefaultTicketLifetime), key)
	if _, err := handshakeAs(t, e, dk, "victim", false, func(h *pb.Hello) { h.PlayerTicket = wrongPlayer }); err == nil || !strings.Contains(err.Error(), "ticket_wrong_player") {
		t.Fatalf("wrong-player ticket: %v", err)
	}

	// 5. Wrong device key.
	wrongDev := issue(protocol.NewTicket("demo", "victim", deviceIDOf(otherDK), now, protocol.DefaultTicketLifetime), key)
	if _, err := handshakeAs(t, e, dk, "victim", false, func(h *pb.Hello) { h.PlayerTicket = wrongDev }); err == nil || !strings.Contains(err.Error(), "ticket_wrong_device") {
		t.Fatalf("wrong-device ticket: %v", err)
	}

	// 6. Valid single-use ticket succeeds once and cannot be replayed.
	once := issue(protocol.NewTicket("demo", "alice", deviceIDOf(dk), now, protocol.DefaultTicketLifetime), key)
	c, err := handshakeAs(t, e, dk, "alice", false, func(h *pb.Hello) { h.PlayerTicket = once })
	if err != nil {
		t.Fatalf("valid ticket failed: %v", err)
	}
	if !c.session.PlayerBound {
		t.Fatal("expected Session.PlayerBound = true")
	}
	claims, err := protocol.VerifyToken(tokenKeys(e), c.session.SessionToken, time.Now(), protocol.DefaultLeeway)
	if err != nil || !claims.PlayerBound || claims.PlayerHash != "alice" {
		t.Fatalf("token claims: %+v %v", claims, err)
	}
	// Replay of the exact same ticket fails with ticket_replayed (sealed error after Prove).
	if _, err := handshakeAs(t, e, dk, "alice", false, func(h *pb.Hello) { h.PlayerTicket = once }); err == nil || !strings.Contains(err.Error(), "ticket_replayed") {
		t.Fatalf("replayed ticket: %v", err)
	}
}

func TestPlayerTicketReplaySurvivesRestartPostgres(t *testing.T) {
	ctx := context.Background()
	dsn := pgtest.Schema(t)
	st1, err := store.OpenPostgres(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := LoadOrCreateKeys(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	mkEnv := func(st store.Store) *env {
		gw := New(Config{
			Tenants: map[string]string{"demo": serverKey}, HeartbeatInterval: 50 * time.Millisecond, HeartbeatTimeout: 500 * time.Millisecond,
			TokenTTL: time.Minute, RenewBefore: time.Minute,
		}, keys, st, slog.New(slog.NewTextHandler(io.Discard, nil)))
		srv := httptest.NewServer(gw.Handler())
		t.Cleanup(srv.Close)
		return &env{gw: gw, srv: srv, keys: keys}
	}

	dk := softwareKey()
	ticket, err := protocol.IssueTicket(protocol.TicketKey(serverKey), protocol.NewTicket("demo", "alice", deviceIDOf(dk), time.Now(), protocol.DefaultTicketLifetime))
	if err != nil {
		t.Fatal(err)
	}
	e1 := mkEnv(st1)
	if _, err := handshakeAs(t, e1, dk, "alice", false, func(h *pb.Hello) { h.PlayerTicket = ticket }); err != nil {
		t.Fatalf("first sign-in: %v", err)
	}
	e1.srv.Close()
	_ = st1.Close()

	// Reopen PostgreSQL (simulating a gateway restart) and replay the ticket.
	st2, err := store.OpenPostgres(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st2.Close() })
	e2 := mkEnv(st2)
	if _, err := handshakeAs(t, e2, dk, "alice", false, func(h *pb.Hello) { h.PlayerTicket = ticket }); err == nil || !strings.Contains(err.Error(), "ticket_replayed") {
		t.Fatalf("replayed ticket after restart: %v", err)
	}
}

func TestPlayerTicketDeviceModeAndKeyOverlap(t *testing.T) {
	keys, err := LoadOrCreateKeys(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	st := store.NewMemory()
	newKey := "new-server-key-overlap-0123456789"
	gw := New(Config{
		Tenants:           map[string]string{"demo": serverKey},
		MoreServerKeys:    map[string][]string{"demo": {newKey}},
		PlayerTickets:     map[string]TicketMode{"demo": TicketsDevice},
		HeartbeatInterval: 50 * time.Millisecond, HeartbeatTimeout: 500 * time.Millisecond, TokenTTL: time.Minute,
	}, keys, st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	srv := httptest.NewServer(gw.Handler())
	t.Cleanup(srv.Close)
	e := &env{gw: gw, srv: srv, keys: keys, st: st}

	dk := softwareKey()
	// A ticket without device_id is refused in device mode.
	noDev, _ := protocol.IssueTicket(protocol.TicketKey(serverKey), protocol.NewTicket("demo", "alice", "", time.Now(), protocol.DefaultTicketLifetime))
	if _, err := handshakeAs(t, e, dk, "alice", false, func(h *pb.Hello) { h.PlayerTicket = noDev }); err == nil || !strings.Contains(err.Error(), "ticket_wrong_device") {
		t.Fatalf("device mode without device_id: %v", err)
	}
	// A ticket signed with the studio's overlapping secondary server key succeeds.
	overlap, _ := protocol.IssueTicket(protocol.TicketKey(newKey), protocol.NewTicket("demo", "alice", deviceIDOf(dk), time.Now(), protocol.DefaultTicketLifetime))
	if c, err := handshakeAs(t, e, dk, "alice", false, func(h *pb.Hello) { h.PlayerTicket = overlap }); err != nil || !c.session.PlayerBound {
		t.Fatalf("overlap key ticket: %v", err)
	}
}

func TestPlayerResumeToken(t *testing.T) {
	e := newEnv(t)
	dk := softwareKey()
	otherDK := softwareKey()

	c, err := handshakeAs(t, e, dk, "alice", false)
	if err != nil {
		t.Fatal(err)
	}
	tok := c.session.SessionToken

	// Same device and player can resume without a new ticket.
	c2, err := handshakeAs(t, e, dk, "alice", false, func(h *pb.Hello) {
		h.PlayerTicket = ""
		h.ResumeToken = tok
	})
	if err != nil || !c2.session.PlayerBound {
		t.Fatalf("resume failed: %v", err)
	}
	// Wrong device cannot resume with alice's token.
	if _, err := handshakeAs(t, e, otherDK, "alice", false, func(h *pb.Hello) {
		h.PlayerTicket = ""
		h.ResumeToken = tok
	}); err == nil || !strings.Contains(err.Error(), "resume_refused") {
		t.Fatalf("resume on wrong device: %v", err)
	}
	// Once kicked for cause, the old session's token can no longer resume.
	e.gw.Sessions().Kick(hexID(c.sid), "integrity_violation:code_changed")
	if _, err := handshakeAs(t, e, dk, "alice", false, func(h *pb.Hello) {
		h.PlayerTicket = ""
		h.ResumeToken = tok
	}); err == nil || !strings.Contains(err.Error(), "resume_refused") {
		t.Fatalf("resume after kick for cause: %v", err)
	}
}

func TestUnboundSessionNeverAttributesToClaimedAccount(t *testing.T) {
	keys, err := LoadOrCreateKeys(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	st := store.NewMemory()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	banSvc := bans.New(st, log)
	if err := banSvc.SetPolicy(banstest.EnforceOnStrong()); err != nil {
		t.Fatal(err)
	}
	var gw *Gateway
	pipe := pipeline.New(pipeline.Config{}, st, st, kickFunc(func(id, reason string) { gw.Sessions().Kick(id, reason) }), log)
	pipe.SetBanner(banSvc)
	t.Cleanup(pipe.Close)

	gw = New(Config{
		Tenants:           map[string]string{"demo": serverKey},
		PlayerTickets:     map[string]TicketMode{"demo": TicketsOptional},
		HeartbeatInterval: 20 * time.Millisecond, HeartbeatTimeout: 2 * time.Second, TokenTTL: time.Minute,
		Detections: pipe, Bans: banSvc, Pool: banSvc,
	}, keys, st, log)
	banSvc.SetEnder(gw.Sessions())
	srv := httptest.NewServer(gw.Handler())
	t.Cleanup(srv.Close)
	e := &env{gw: gw, srv: srv, keys: keys, st: st}

	dk := softwareKey()
	// Client claims to be "victim" with no ticket.
	c, err := handshakeAs(t, e, dk, "victim", false, func(h *pb.Hello) { h.PlayerTicket = "" })
	if err != nil {
		t.Fatalf("optional mode handshake failed: %v", err)
	}
	if c.session.PlayerBound {
		t.Fatal("unbound session reported PlayerBound = true")
	}
	claims, err := protocol.VerifyToken(tokenKeys(e), c.session.SessionToken, time.Now(), protocol.DefaultLeeway)
	if err != nil {
		t.Fatal(err)
	}
	wantName := protocol.UnboundPlayer(deviceIDOf(dk))
	if claims.PlayerBound || claims.PlayerHash != wantName {
		t.Fatalf("unbound token claims: %+v, want player %q unbound", claims, wantName)
	}
	// Send strong findings (enough to ban if bound under EnforceOnStrong).
	sendFindings(c, rendererFinding(), memoryToolFinding())
	if _, err := c.recv(); err != nil {
		t.Fatalf("heartbeat ack: %v", err)
	}
	time.Sleep(150 * time.Millisecond)

	// Zero evidence, zero proposals, zero bans against "victim" (or even against the unbound name).
	ctx := context.Background()
	if evs, _ := st.ListEvidence(ctx, "demo", store.EvidenceFilter{PlayerHash: "victim"}); len(evs) != 0 {
		t.Fatalf("unbound session created evidence against victim: %+v", evs)
	}
	if list, _ := st.ListBans(ctx, "demo", 0); len(list) != 0 {
		t.Fatalf("unbound session created a ban: %+v", list)
	}
	if props, _ := st.ListBanProposals(ctx, "demo", "", 0); len(props) != 0 {
		t.Fatalf("unbound session created a ban proposal: %+v", props)
	}
	if got, _ := banSvc.Refused(ctx, "demo", "victim", ""); got != nil {
		t.Fatalf("victim is refused: %+v", got)
	}
}

func make32() []byte {
	b := make([]byte, 32)
	b[0] = 7
	return b
}

func hexID(b []byte) string {
	const hx = "0123456789abcdef"
	out := make([]byte, len(b)*2)
	for i, v := range b {
		out[i*2], out[i*2+1] = hx[v>>4], hx[v&0xf]
	}
	return string(out)
}
