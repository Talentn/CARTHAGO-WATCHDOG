package gateway

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	pb "carthago/backend/gen/carthago/v1"
	"carthago/backend/internal/protocol"
	"carthago/backend/internal/store"
)

// nextProcess is the gateway a restart leaves: a new Gateway on the store and the keys
// of the one before, as a new process finds them on disk.
func nextProcess(t *testing.T, old *env, timeout time.Duration) *env {
	t.Helper()
	gw := New(Config{
		Tenants: map[string]string{"demo": serverKey}, HeartbeatInterval: 50 * time.Millisecond, HeartbeatTimeout: timeout,
		TokenTTL: time.Minute, RenewBefore: time.Minute,
	}, old.keys, old.st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	srv := httptest.NewServer(gw.Handler())
	t.Cleanup(srv.Close)
	return &env{gw: gw, srv: srv, keys: old.keys, st: old.st}
}

func sessionIDOf(t *testing.T, e *env, c *testClient) string {
	t.Helper()
	claims, err := protocol.VerifyToken(tokenKeys(e), c.session.SessionToken, time.Now(), protocol.DefaultLeeway)
	if err != nil {
		t.Fatal(err)
	}
	return claims.SessionID
}

func metric(t *testing.T, g *Gateway, series string) float64 {
	t.Helper()
	var b strings.Builder
	if err := g.Metrics().WriteText(&b); err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(b.String(), "\n") {
		if rest, ok := strings.CutPrefix(line, series+" "); ok {
			v, err := strconv.ParseFloat(rest, 64)
			if err != nil {
				t.Fatalf("%s: %v", line, err)
			}
			return v
		}
	}
	return 0
}

func shutdown(t *testing.T, e *env) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := e.gw.Shutdown(ctx); err != nil {
		t.Fatalf("shutdown: %v", err)
	}
}

// BE-02. A session that was live when the gateway stopped is known to the next process:
// a game server watching it again is told so, and when nobody heartbeats on it within
// the deadline it is kicked and the game server hears of it. The client that signed in
// again has a session of its own that is not touched.
func TestSessionsAreRecoveredAfterARestart(t *testing.T) {
	a := newEnv(t)
	dk := softwareKey()
	c, err := handshake(t, a, dk, false)
	if err != nil {
		t.Fatal(err)
	}
	old := sessionIDOf(t, a, c)
	c.heartbeat()
	shutdown(t, a)
	a.srv.Close()
	if s, err := a.st.GetSession(context.Background(), old); err != nil || s.State != store.SessionActive {
		t.Fatalf("a shutdown must leave the session active in the store for the next start, got %+v %v", s, err)
	}

	b := nextProcess(t, a, 600*time.Millisecond)
	// Without Recover the next process knows nothing of the session.
	if _, known := b.gw.Sessions().Get(old); known {
		t.Fatal("session known before Recover")
	}
	n, err := b.gw.Sessions().Recover(context.Background(), 600*time.Millisecond)
	if err != nil || n != 1 {
		t.Fatalf("Recover = %d, %v; want 1", n, err)
	}
	if again, _ := b.gw.Sessions().Recover(context.Background(), time.Hour); again != 0 {
		t.Fatalf("a second Recover took %d sessions again", again)
	}
	if got := metric(t, b.gw, "carthago_sessions_recovered_total"); got != 1 {
		t.Errorf("carthago_sessions_recovered_total = %v, want 1", got)
	}
	if got := metric(t, b.gw, "carthago_sessions_active"); got != 1 {
		t.Errorf("carthago_sessions_active = %v, want 1", got)
	}
	gs := watch(t, b, old) // fails unless the ack says the session is known

	// The client signs in again, as it does after any lost connection.
	c2, err := handshake(t, b, dk, false)
	if err != nil {
		t.Fatal(err)
	}
	fresh := sessionIDOf(t, b, c2)
	if fresh == old {
		t.Fatal("the new session reused the old id")
	}
	stop := make(chan struct{})
	var beats sync.WaitGroup
	beats.Add(1)
	go func() {
		defer beats.Done()
		for {
			select {
			case <-stop:
				return
			case <-time.After(100 * time.Millisecond):
				c2.heartbeat()
			}
		}
	}()
	kick := readGS(t, gs).GetKick()
	close(stop)
	beats.Wait()
	if kick == nil || kick.SessionId != old || kick.Reason != "heartbeat_timeout" || kick.PlayerHash != "player-1" {
		t.Fatalf("the game server should hear that the recovered session ran out, got %v", kick)
	}
	if s, _ := b.st.GetSession(context.Background(), old); s.State != store.SessionKicked || s.KickReason != "heartbeat_timeout" {
		t.Errorf("recovered session in the store: %+v", s)
	}
	if s, ok := b.gw.Sessions().Get(fresh); !ok || s.State != store.SessionActive {
		t.Errorf("the session of the client that signed in again: %+v", s)
	}
	if got := metric(t, b.gw, `carthago_sessions_kicked_total{reason="heartbeat_timeout"}`); got != 1 {
		t.Errorf("kicked for a heartbeat timeout = %v, want 1", got)
	}
}

// A ban reaches a recovered session like any other.
func TestARecoveredSessionIsEndedByABan(t *testing.T) {
	a := newEnv(t)
	c, err := handshake(t, a, softwareKey(), false)
	if err != nil {
		t.Fatal(err)
	}
	old := sessionIDOf(t, a, c)
	shutdown(t, a)
	a.srv.Close()
	b := nextProcess(t, a, time.Hour)
	if n, err := b.gw.Sessions().Recover(context.Background(), time.Hour); err != nil || n != 1 {
		t.Fatalf("Recover = %d, %v", n, err)
	}
	gs := watch(t, b, old)
	if n := b.gw.Sessions().EndSessions("demo", "player-1", "", "banned"); n != 1 {
		t.Fatalf("EndSessions ended %d sessions, want 1", n)
	}
	if kick := readGS(t, gs).GetKick(); kick == nil || kick.Reason != "banned" || kick.SessionId != old {
		t.Fatalf("kick: %v", kick)
	}
	// Another tenant's game server is not told that the session exists.
	if known, _ := b.gw.Sessions().Watch(&gsConn{tenant: "rival"}, old); known {
		t.Error("a recovered session is visible to another tenant")
	}
}

// BE-03. A shutdown closes clients and game servers with "going away", stops the
// deadlines so that nothing is kicked while the process goes down, refuses what arrives
// after it began, and returns when the handlers have.
func TestShutdownClosesConnectionsAndStopsDeadlines(t *testing.T) {
	e := newEnv(t)
	c, err := handshake(t, e, softwareKey(), false)
	if err != nil {
		t.Fatal(err)
	}
	id := sessionIDOf(t, e, c)
	gs := watch(t, e, id)
	if got := metric(t, e.gw, "carthago_client_connections"); got != 1 {
		t.Errorf("carthago_client_connections = %v, want 1", got)
	}
	if got := metric(t, e.gw, "carthago_gameserver_connections"); got != 1 {
		t.Errorf("carthago_gameserver_connections = %v, want 1", got)
	}
	// The peers answer the close as a real client does: by reading.
	closed := make(chan websocket.StatusCode, 2)
	for _, ws := range []*websocket.Conn{c.ws, gs} {
		go func() {
			_, _, err := ws.Read(context.Background())
			closed <- websocket.CloseStatus(err)
		}()
	}
	began := time.Now()
	shutdown(t, e)
	for range 2 {
		select {
		case code := <-closed:
			if code != websocket.StatusGoingAway {
				t.Errorf("close status %d, want %d (going away)", code, websocket.StatusGoingAway)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("a connection was not closed by the shutdown")
		}
	}
	t.Logf("shutdown with one client and one game server took %v", time.Since(began).Round(time.Millisecond))
	if got := metric(t, e.gw, "carthago_client_connections") + metric(t, e.gw, "carthago_gameserver_connections"); got != 0 {
		t.Errorf("%v connections still counted after the shutdown", got)
	}

	// Past the 300 ms heartbeat deadline: the session was not kicked by a timer that
	// outlived the shutdown.
	time.Sleep(450 * time.Millisecond)
	if s, _ := e.st.GetSession(context.Background(), id); s.State != store.SessionActive {
		t.Errorf("session after the shutdown: %+v; a stopped gateway must not kick", s)
	}
	if got := metric(t, e.gw, `carthago_sessions_kicked_total{reason="heartbeat_timeout"}`); got != 0 {
		t.Errorf("%v sessions kicked during the shutdown", got)
	}

	for _, path := range []string{"/v1/client", "/v1/gs", "/v1/ingest"} {
		req, _ := http.NewRequest("GET", e.srv.URL+path, nil)
		req.Header.Set("Authorization", "Bearer "+serverKey)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		// /v1/ingest is only served with a detection pipeline; this gateway has none.
		if path == "/v1/ingest" && res.StatusCode == http.StatusNotFound {
			continue
		}
		if res.StatusCode != http.StatusServiceUnavailable || res.Header.Get("Retry-After") == "" {
			t.Errorf("%s during shutdown: status %d, Retry-After %q; want 503 and a Retry-After", path, res.StatusCode, res.Header.Get("Retry-After"))
		}
	}
	if err := e.gw.Sessions().Start(store.Session{SessionID: "late", TenantID: "demo"}, time.Second); !errors.Is(err, ErrShuttingDown) {
		t.Errorf("Start after the shutdown: %v, want ErrShuttingDown", err)
	}
	if got := metric(t, e.gw, "carthago_shutting_down"); got != 1 {
		t.Errorf("carthago_shutting_down = %v, want 1", got)
	}
}

// A shutdown that runs out of time says how many connections it left.
func TestShutdownReportsWhatItCouldNotClose(t *testing.T) {
	e := newEnv(t)
	leave, ok := e.gw.enter(connClient)
	if !ok {
		t.Fatal("enter refused on a running gateway")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	err := e.gw.Shutdown(ctx)
	if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "1 connections still open") {
		t.Fatalf("Shutdown = %v, want a deadline error naming one open connection", err)
	}
	leave()
	shutdown(t, e)
}

// The deadline of a session is its timer's alone: a timer that fired just before a
// heartbeat moved the deadline, or before the shutdown stopped it, kicks nobody.
func TestALateTimerDoesNotKick(t *testing.T) {
	m := NewManager(store.NewMemory(), slog.New(slog.NewTextHandler(io.Discard, nil)), time.Now)
	if err := m.Start(store.Session{SessionID: "s1", TenantID: "demo", PlayerHash: "p"}, time.Hour); err != nil {
		t.Fatal(err)
	}
	m.kick("s1", "heartbeat_timeout", true) // the deadline is an hour away
	if s, _ := m.Get("s1"); s.State != store.SessionActive {
		t.Fatalf("kicked before the deadline: %+v", s)
	}
	if err := m.Start(store.Session{SessionID: "s2", TenantID: "demo", PlayerHash: "p"}, time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if n := m.Stop(); n < 1 {
		t.Fatalf("Stop counted %d live sessions", n)
	}
	time.Sleep(20 * time.Millisecond)
	m.kick("s2", "heartbeat_timeout", true)
	if s, _ := m.Get("s2"); s.State != store.SessionActive {
		t.Fatalf("a stopped manager kicked on a deadline: %+v", s)
	}
	// A person's or a ban's kick still works while the store is open.
	m.Kick("s2", "banned")
	if s, _ := m.Get("s2"); s.State != store.SessionKicked {
		t.Fatalf("explicit kick after Stop: %+v", s)
	}
	if m.Active() != 1 {
		t.Fatalf("Active = %d, want 1", m.Active())
	}
}

// Recovered sessions do not all reach their deadline in the same instant: found by the
// load test, where 10,000 ends at once held up the players who were signing in again.
func TestRecoveredDeadlinesAreSpread(t *testing.T) {
	for _, tc := range []struct {
		n      int
		grace  time.Duration
		spread time.Duration // of the last session after the first
	}{
		{n: 200, grace: time.Hour, spread: 199 * time.Millisecond},
		{n: 500, grace: 100 * time.Millisecond, spread: 100 * time.Millisecond * 499 / 500},
	} {
		st := store.NewMemory()
		for i := 0; i < tc.n; i++ {
			s := store.Session{SessionID: fmt.Sprintf("s%04d", i), TenantID: "demo", PlayerHash: "p", State: store.SessionActive}
			if err := st.PutSession(context.Background(), &s); err != nil {
				t.Fatal(err)
			}
		}
		m := NewManager(st, slog.New(slog.NewTextHandler(io.Discard, nil)), time.Now)
		before := time.Now()
		if n, err := m.Recover(context.Background(), tc.grace); err != nil || n != tc.n {
			t.Fatalf("Recover = %d, %v; want %d", n, err, tc.n)
		}
		after := time.Now()
		first, last := after.Add(time.Hour*24), time.Time{}
		m.mu.Lock()
		for _, ls := range m.sessions {
			if ls.deadline.Before(first) {
				first = ls.deadline
			}
			if ls.deadline.After(last) {
				last = ls.deadline
			}
		}
		m.mu.Unlock()
		m.Stop()
		if first.Before(before.Add(tc.grace)) {
			t.Errorf("n=%d: a recovered session's deadline is %v, sooner than the grace period %v", tc.n, first.Sub(before), tc.grace)
		}
		if last.After(after.Add(2 * tc.grace)) {
			t.Errorf("n=%d: a recovered session's deadline is %v, later than twice the grace period %v", tc.n, last.Sub(after), tc.grace)
		}
		slack := after.Sub(before)
		if got := last.Sub(first); got < tc.spread-slack || got > tc.spread+slack {
			t.Errorf("n=%d: deadlines spread over %v, want %v", tc.n, got, tc.spread)
		}
	}
}

// BE-10. A notice is signed without the manager's lock: the signing function can ask the
// manager about the session (it would deadlock under the lock), and other sessions are
// not held up meanwhile. Two callers that race for one category issue one notice.
func TestNoticeIsBuiltOutsideTheLock(t *testing.T) {
	m := NewManager(store.NewMemory(), slog.New(slog.NewTextHandler(io.Discard, nil)), time.Now)
	for _, id := range []string{"s1", "s2"} {
		if err := m.Start(store.Session{SessionID: id, TenantID: "demo", PlayerHash: "p"}, time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	done := make(chan bool, 1)
	go func() {
		issued, _, err := m.Notify("s1", 7, func(rec store.Session) (*pb.EnforcementNotice, error) {
			// Each of these takes the manager's lock.
			if !m.Heartbeat("s2", time.Time{}) {
				t.Error("another session's heartbeat was refused while a notice was signed")
			}
			if _, ok := m.Get(rec.SessionID); !ok {
				t.Error("the session is not known while its notice is signed")
			}
			return &pb.EnforcementNotice{}, nil
		})
		done <- issued && err == nil
	}()
	select {
	case ok := <-done:
		if !ok {
			t.Fatal("the notice was not issued")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Notify holds the manager's lock while the notice is built")
	}

	var wg sync.WaitGroup
	issued := make(chan bool, 16)
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ok, _, _ := m.Notify("s2", 3, func(store.Session) (*pb.EnforcementNotice, error) {
				time.Sleep(5 * time.Millisecond)
				return &pb.EnforcementNotice{}, nil
			})
			issued <- ok
		}()
	}
	wg.Wait()
	close(issued)
	n := 0
	for ok := range issued {
		if ok {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d notices issued for one category, want 1", n)
	}
	// A session that ended while its notice was signed gets none.
	ok, _, _ := m.Notify("s1", 9, func(store.Session) (*pb.EnforcementNotice, error) {
		m.Kick("s1", "banned")
		return &pb.EnforcementNotice{}, nil
	})
	if ok {
		t.Fatal("a notice was issued to a session that ended meanwhile")
	}
}

// failingStore answers nothing once broken is set.
type failingStore struct {
	*store.Memory
	mu     sync.Mutex
	broken bool
}

func (f *failingStore) Ping(ctx context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.broken {
		return errors.New("database is locked: /var/lib/carthago/gateway.db")
	}
	return nil
}

// BE-04. /healthz says the process answers; /readyz says it can take traffic, and names
// the check that failed without the error behind it.
func TestHealthAndReadiness(t *testing.T) {
	keys, err := LoadOrCreateKeys(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	st := &failingStore{Memory: store.NewMemory()}
	queueFull := false
	gw := New(Config{Tenants: map[string]string{"demo": serverKey}, ReadyChecks: []ReadyCheck{{Name: "analysis", Check: func(context.Context) error {
		if queueFull {
			return errors.New("queue full")
		}
		return nil
	}}}}, keys, st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	srv := httptest.NewServer(gw.Handler())
	defer srv.Close()
	get := func(path string) (int, string) {
		res, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(b)
	}
	if code, body := get("/healthz"); code != 200 || body != "ok\n" {
		t.Errorf("/healthz: %d %q", code, body)
	}
	if code, body := get("/readyz"); code != 200 || body != "ready\n" {
		t.Errorf("/readyz: %d %q", code, body)
	}
	st.mu.Lock()
	st.broken = true
	st.mu.Unlock()
	code, body := get("/readyz")
	if code != http.StatusServiceUnavailable || body != "not ready: store\n" {
		t.Errorf("/readyz with a store that does not answer: %d %q", code, body)
	}
	if strings.Contains(body, "gateway.db") {
		t.Errorf("/readyz gave away the error behind the check: %q", body)
	}
	if code, _ := get("/healthz"); code != 200 {
		t.Errorf("/healthz with a broken store: %d; liveness must not depend on the store", code)
	}
	st.mu.Lock()
	st.broken = false
	st.mu.Unlock()
	queueFull = true
	if code, body := get("/readyz"); code != http.StatusServiceUnavailable || body != "not ready: analysis\n" {
		t.Errorf("/readyz with a failing extra check: %d %q", code, body)
	}
	queueFull = false
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := gw.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if code, body := get("/readyz"); code != http.StatusServiceUnavailable || body != "not ready: shutting_down\n" {
		t.Errorf("/readyz during a shutdown: %d %q", code, body)
	}
	if code, _ := get("/healthz"); code != 200 {
		t.Errorf("/healthz during a shutdown: %d", code)
	}
}

// The operations handler serves the metrics, and with a token nothing without it.
func TestOpsHandler(t *testing.T) {
	e := newEnv(t)
	c, err := handshake(t, e, softwareKey(), false)
	if err != nil {
		t.Fatal(err)
	}
	c.heartbeat()
	if _, err := handshake(t, e, softwareKey(), true); err == nil {
		t.Fatal("a handshake with a bad signature succeeded")
	}
	open := httptest.NewServer(e.gw.OpsHandler(""))
	defer open.Close()
	res, err := http.Get(open.URL + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(res.Body)
	res.Body.Close()
	body := string(raw)
	for _, want := range []string{
		`carthago_handshakes_total{result="ok"} 1`,
		`carthago_handshakes_total{result="rejected"} 1`,
		`carthago_heartbeats_total{result="accepted"} 1`,
		"carthago_sessions_started_total 1",
		"carthago_sessions_active 1",
		"carthago_handshake_duration_seconds_count 1",
		"carthago_handshakes_in_progress ",
		"carthago_shutting_down 0",
		"# TYPE carthago_handshake_duration_seconds histogram",
		"go_goroutines ",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("/metrics lacks %q", want)
		}
	}
	// Nothing a client sent is a label: the player and the session are not in the page.
	if strings.Contains(body, "player-1") || strings.Contains(body, sessionIDOf(t, e, c)) {
		t.Error("/metrics names a player or a session")
	}
	for _, path := range []string{"/healthz", "/readyz"} {
		res, err := http.Get(open.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != 200 {
			t.Errorf("%s on the operations listener: %d", path, res.StatusCode)
		}
	}

	const token = "an-ops-token-of-enough-length"
	closed := httptest.NewServer(e.gw.OpsHandler(token))
	defer closed.Close()
	for auth, want := range map[string]int{"": 401, "Bearer wrong": 401, "Bearer " + token + "x": 401, token: 401, "Bearer " + token: 200} {
		req, _ := http.NewRequest("GET", closed.URL+"/metrics", nil)
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != want {
			t.Errorf("Authorization %q: status %d, want %d", auth, res.StatusCode, want)
		}
	}
	// The public handler does not serve the metrics at all.
	res, err = http.Get(e.srv.URL + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusNotFound {
		t.Errorf("/metrics on the players' listener: %d, want 404", res.StatusCode)
	}
}

// The game-server channel has a stated read limit: a message larger than a watch
// request closes the connection.
func TestGameServerReadLimit(t *testing.T) {
	e := newEnv(t)
	gs, _, err := websocket.Dial(context.Background(), e.url("/v1/gs"), &websocket.DialOptions{HTTPHeader: http.Header{"Authorization": {"Bearer " + serverKey}}})
	if err != nil {
		t.Fatal(err)
	}
	defer gs.CloseNow()
	if err := gs.Write(context.Background(), websocket.MessageBinary, make([]byte, gsReadLimit+1)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, _, err := gs.Read(ctx); websocket.CloseStatus(err) != websocket.StatusMessageTooBig {
		t.Fatalf("after a message past the limit: %v, want close status %d", err, websocket.StatusMessageTooBig)
	}
}

func TestKickClassIsAClosedSet(t *testing.T) {
	for reason, want := range map[string]string{
		"heartbeat_timeout": "heartbeat_timeout", "banned": "banned", "protocol_violation": "protocol_violation",
		"integrity_violation: known_cheat": "integrity_violation", "integrity_violation: whatever a rule is called": "integrity_violation",
		"something new": "other", "": "other",
	} {
		if got := kickClass(reason); got != want {
			t.Errorf("kickClass(%q) = %q, want %q", reason, got, want)
		}
	}
}
