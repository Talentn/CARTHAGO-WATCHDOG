package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/coder/websocket"
	"google.golang.org/protobuf/proto"

	pb "carthago/backend/gen/carthago/v1"
	"carthago/backend/internal/gateway"
	"carthago/backend/internal/sim/simclient"
	"carthago/backend/internal/store"
	"carthago/backend/internal/store/pgtest"
)

func parseOps(t *testing.T, args ...string) *opsFlags {
	t.Helper()
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	f := opsFlagSet(fs)
	if err := fs.Parse(args); err != nil {
		t.Fatal(err)
	}
	return f
}

// The operations listener gives away how many players are online: off loopback it needs
// a token. The other operational flags refuse values that make no sense.
func TestOpsFlags(t *testing.T) {
	t.Setenv(envOpsToken, "")
	for _, c := range []struct {
		name    string
		args    []string
		env     string
		wantErr string
	}{
		{"defaults: no operations listener", nil, "", ""},
		{"loopback without a token", []string{"-ops-listen", "127.0.0.1:8752"}, "", ""},
		{"localhost without a token", []string{"-ops-listen", "localhost:8752"}, "", ""},
		{"exposed without a token", []string{"-ops-listen", "0.0.0.0:8752"}, "", "without a token"},
		{"exposed with a short token", []string{"-ops-listen", "10.0.0.5:8752", "-ops-token", "short"}, "", "without a token"},
		{"exposed with a token", []string{"-ops-listen", "10.0.0.5:8752", "-ops-token", "sixteen-characters-or-more"}, "", ""},
		{"exposed with a token in the environment", []string{"-ops-listen", ":8752"}, "sixteen-characters-or-more", ""},
		{"json logs", []string{"-log-format", "json"}, "", ""},
		{"unknown log format", []string{"-log-format", "xml"}, "", "-log-format"},
		{"no time to shut down", []string{"-shutdown-timeout", "0s"}, "", "-shutdown-timeout"},
		{"negative grace", []string{"-restart-grace", "-1s"}, "", "-restart-grace"},
		{"negative queue", []string{"-analysis-queue", "-5"}, "", "-analysis-queue"},
		{"negative report limit", []string{"-reports-per-hour", "-1"}, "", "-reports-per-hour"},
		{"a retention shorter than evidence lasts", []string{"-retention-days", "30"}, "", "-retention-days"},
		{"a retention of a year", []string{"-retention-days", "365"}, "", ""},
	} {
		t.Setenv(envOpsToken, c.env)
		err := parseOps(t, c.args...).check()
		switch {
		case c.wantErr == "" && err != nil:
			t.Errorf("%s: refused: %v", c.name, err)
		case c.wantErr != "" && (err == nil || !strings.Contains(err.Error(), c.wantErr)):
			t.Errorf("%s: want an error mentioning %q, got %v", c.name, c.wantErr, err)
		}
	}
	t.Setenv(envOpsToken, "from-the-environment")
	if got := parseOps(t, "-ops-token", "from-the-flag").opsToken(); got != "from-the-flag" {
		t.Errorf("the flag should win over the environment, got %q", got)
	}
	if got := parseOps(t).opsToken(); got != "from-the-environment" {
		t.Errorf("token from the environment: %q", got)
	}
}

// BE-13. The self-signed development certificate is for loopback.
func TestDevCertIsRefusedOffLoopback(t *testing.T) {
	for listen, refused := range map[string]bool{
		"127.0.0.1:8750": false, "localhost:8750": false, "[::1]:8750": false,
		"0.0.0.0:8750": true, ":8750": true, "10.0.0.5:8750": true, "gateway.example.com:443": true,
	} {
		if err := checkDevCert(true, listen); (err != nil) != refused {
			t.Errorf("-tls-dev-cert on %s: %v, want refused=%v", listen, err, refused)
		}
		if err := checkDevCert(false, listen); err != nil {
			t.Errorf("without -tls-dev-cert on %s: %v", listen, err)
		}
	}
}

// BE-05. The listener players reach has the limits the dashboard's has, and they hold.
func TestGatewayServerLimits(t *testing.T) {
	srv := newGatewayServer("127.0.0.1:0", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) }), nil)
	if srv.ReadHeaderTimeout <= 0 || srv.ReadTimeout <= 0 || srv.WriteTimeout <= 0 || srv.IdleTimeout <= 0 || srv.MaxHeaderBytes <= 0 {
		t.Fatalf("a limit is not set: %+v", srv)
	}
	if srv.MaxHeaderBytes > 64<<10 || srv.ReadTimeout > 30*time.Second || srv.ReadHeaderTimeout > 10*time.Second {
		t.Errorf("limits looser than the dashboard's: headers %d, read %v, header read %v", srv.MaxHeaderBytes, srv.ReadTimeout, srv.ReadHeaderTimeout)
	}
	// The same server with the timeouts cut down, so the test does not take a minute.
	srv.ReadHeaderTimeout, srv.ReadTimeout, srv.IdleTimeout = 300*time.Millisecond, 300*time.Millisecond, 300*time.Millisecond
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(ln)
	defer srv.Close()
	addr := ln.Addr().String()

	req, _ := http.NewRequest("GET", "http://"+addr+"/healthz", nil)
	req.Header.Set("X-Padding", strings.Repeat("a", 80<<10))
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusRequestHeaderFieldsTooLarge {
		t.Errorf("80 KiB of headers: status %d, want 431", res.StatusCode)
	}

	// A client that starts a request and never finishes it is cut off.
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("GET /healthz HTTP/1.1\r\nHost: x\r\nX-Slow: ")); err != nil {
		t.Fatal(err)
	}
	began := time.Now()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.Copy(io.Discard, conn)
	if took := time.Since(began); took > 3*time.Second {
		t.Errorf("a stalled request held its connection for %v", took)
	}
}

func TestLogFormats(t *testing.T) {
	var b bytes.Buffer
	newLogger("json", slog.LevelInfo, &b).Info("session issued", "session", "abc", "trust_level", 2)
	var line map[string]any
	if err := json.Unmarshal(b.Bytes(), &line); err != nil {
		t.Fatalf("-log-format json wrote %q: %v", b.String(), err)
	}
	if line["msg"] != "session issued" || line["session"] != "abc" || line["trust_level"] != float64(2) || line["level"] != "INFO" || line["time"] == nil {
		t.Errorf("json line: %v", line)
	}
	b.Reset()
	newLogger("text", slog.LevelInfo, &b).Debug("hidden")
	newLogger("text", slog.LevelInfo, &b).Info("shown", "k", "v")
	if got := b.String(); strings.Contains(got, "hidden") || !strings.Contains(got, `msg=shown k=v`) {
		t.Errorf("text log: %q", got)
	}
}

// The order of a shutdown: connections and requests first, then the background loops,
// the timers, the analysis queue, and the store last.
func TestProcessStopsInOrder(t *testing.T) {
	var mu sync.Mutex
	var order []string
	step := func(name string) func() {
		return func() {
			mu.Lock()
			order = append(order, name)
			mu.Unlock()
		}
	}
	gw, _ := testGateway(t)
	inFlight, release := make(chan struct{}), make(chan struct{})
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(inFlight)
		<-release
		step("request finished")()
		_, _ = w.Write([]byte("done"))
	}))
	srv.Start()
	defer srv.Close()
	got := make(chan string, 1)
	go func() {
		res, err := http.Get(srv.URL)
		if err != nil {
			got <- err.Error()
			return
		}
		b, _ := io.ReadAll(res.Body)
		res.Body.Close()
		got <- string(b)
	}()
	<-inFlight
	p := &process{log: slog.New(slog.NewTextHandler(io.Discard, nil)), timeout: 10 * time.Second, gw: gw, servers: []*http.Server{srv.Config, nil},
		timers: step("timers"), drain: step("analysis"), closers: []func(){step("oracle"), step("store")}}
	ctx, cancel := context.WithCancel(context.Background())
	p.background.Add(1)
	go func() {
		defer p.background.Done()
		<-ctx.Done()
		time.Sleep(50 * time.Millisecond)
		step("background")()
	}()
	go func() {
		time.Sleep(100 * time.Millisecond)
		close(release)
	}()
	cancel()
	p.stop()
	if body := <-got; body != "done" {
		t.Errorf("the request in flight was cut: %q", body)
	}
	mu.Lock()
	defer mu.Unlock()
	want := []string{"timers", "analysis", "oracle", "store"}
	if len(order) != 6 || strings.Join(order[2:], ",") != strings.Join(want, ",") {
		t.Fatalf("order of the shutdown: %v; want the request and the background loop, then %v", order, want)
	}
	if !gw.Draining() {
		t.Error("the gateway was not shut down")
	}
}

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

// gatewayProcess is a carthago-gateway built from this package and run as a process.
type gatewayProcess struct {
	t         *testing.T
	cmd       *exec.Cmd
	log       *lockedBuffer
	addr, ops string
	exited    chan error
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func startGatewayProcess(t *testing.T, bin, data string, extra ...string) *gatewayProcess {
	t.Helper()
	g := &gatewayProcess{t: t, log: &lockedBuffer{}, addr: freeAddr(t), ops: freeAddr(t), exited: make(chan error, 1)}
	args := append([]string{"-data", data, "-listen", g.addr, "-dashboard-listen", "", "-ops-listen", g.ops, "-log-format", "json",
		"-hb-interval", "200ms", "-hb-timeout", "2s"}, extra...)
	g.cmd = exec.Command(bin, args...)
	g.cmd.Stderr = g.log
	if err := g.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { g.exited <- g.cmd.Wait() }()
	t.Cleanup(func() {
		if g.cmd.ProcessState == nil {
			_ = g.cmd.Process.Kill()
		}
	})
	deadline := time.Now().Add(20 * time.Second)
	for {
		if res, err := http.Get("http://" + g.ops + "/readyz"); err == nil {
			res.Body.Close()
			if res.StatusCode == 200 {
				return g
			}
		}
		select {
		case err := <-g.exited:
			t.Fatalf("the gateway exited while starting: %v\n%s", err, g.log.String())
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("the gateway was not ready in time:\n%s", g.log.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func (g *gatewayProcess) metric(series string) string {
	g.t.Helper()
	res, err := http.Get("http://" + g.ops + "/metrics")
	if err != nil {
		g.t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, series+" "); ok {
			return v
		}
	}
	return ""
}

// terminate sends SIGTERM and waits for a clean exit.
func (g *gatewayProcess) terminate() time.Duration {
	g.t.Helper()
	began := time.Now()
	if err := g.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		g.t.Fatal(err)
	}
	select {
	case err := <-g.exited:
		if err != nil {
			g.t.Fatalf("the gateway did not exit cleanly on SIGTERM: %v\n%s", err, g.log.String())
		}
	case <-time.After(30 * time.Second):
		g.t.Fatalf("the gateway did not exit on SIGTERM:\n%s", g.log.String())
	}
	return time.Since(began)
}

// logLines returns the log as decoded JSON lines and fails on a line that is not JSON.
func (g *gatewayProcess) logLines() []map[string]any {
	g.t.Helper()
	var out []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(g.log.String()), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			g.t.Fatalf("log line is not JSON: %q", l)
		}
		out = append(out, m)
	}
	return out
}

func identityOf(t *testing.T, data string) ed25519.PublicKey {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(data, "public-keys.json"))
	if err != nil {
		t.Fatal(err)
	}
	var keys struct {
		ServerIdentity struct {
			PublicKey string `json:"public_key"`
		} `json:"server_identity"`
	}
	if err := json.Unmarshal(raw, &keys); err != nil {
		t.Fatal(err)
	}
	pub, err := hex.DecodeString(keys.ServerIdentity.PublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		t.Fatalf("server identity key in public-keys.json: %q", keys.ServerIdentity.PublicKey)
	}
	return pub
}

type gsWatcher struct {
	t  *testing.T
	ws *websocket.Conn
}

func dialGS(t *testing.T, addr string) *gsWatcher {
	t.Helper()
	ws, _, err := websocket.Dial(context.Background(), "ws://"+addr+"/v1/gs", &websocket.DialOptions{HTTPHeader: http.Header{"Authorization": {"Bearer " + demoServerKey}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ws.CloseNow() })
	return &gsWatcher{t, ws}
}

func (g *gsWatcher) read(timeout time.Duration) (*pb.GsServerMsg, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	_, data, err := g.ws.Read(ctx)
	if err != nil {
		return nil, err
	}
	var m pb.GsServerMsg
	if err := proto.Unmarshal(data, &m); err != nil {
		return nil, err
	}
	return &m, nil
}

func (g *gsWatcher) watch(id string) bool {
	g.t.Helper()
	b, _ := proto.Marshal(&pb.GsClientMsg{Body: &pb.GsClientMsg_Watch{Watch: &pb.WatchSession{SessionId: id}}})
	if err := g.ws.Write(context.Background(), websocket.MessageBinary, b); err != nil {
		g.t.Fatal(err)
	}
	m, err := g.read(5 * time.Second)
	if err != nil || m.GetWatchAck() == nil || m.GetWatchAck().SessionId != id {
		g.t.Fatalf("watch ack for %s: %v %v", id, m, err)
	}
	return m.GetWatchAck().Known
}

// BE-02 and BE-03 on the real binary: a gateway with live sessions is stopped with
// SIGTERM and started again on the same data directory.
//
// The first process exits cleanly and tells its peers it is going away; nothing is
// written after the store closed. The second knows the sessions of the first: a game
// server that watches them again is told they are known, the players that sign in again
// keep playing on new sessions, and every session of the first process is kicked for a
// heartbeat timeout when its deadline passes, which the game server hears.
func TestGatewayRestartsUnderLiveSessions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the test stops the gateway with SIGTERM")
	}
	if testing.Short() {
		t.Skip("builds and runs the gateway binary")
	}
	bin := filepath.Join(t.TempDir(), "carthago-gateway")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	data := t.TempDir()
	t.Setenv(store.EnvDatabaseURL, pgtest.Schema(t))
	ctx := context.Background()

	first := startGatewayProcess(t, bin, data)
	identity := identityOf(t, data)
	const players = 3
	keys := make([]simclient.DeviceKey, players)
	var old []*simclient.Player
	for i := range players {
		keys[i] = simclient.NewDeviceKey()
		name := fmt.Sprintf("player-%d", i)
		p, every, err := simclient.SignIn(ctx, "ws://"+first.addr+"/v1/client", "demo", name, identity, keys[i], simclient.Ticket(demoServerKey, "demo", name, keys[i]))
		if err != nil {
			t.Fatal(err)
		}
		p.Play(ctx, every)
		old = append(old, p)
	}
	gs := dialGS(t, first.addr)
	for _, p := range old {
		if !gs.watch(p.SessionID()) {
			t.Fatalf("session %s is not known to the gateway that issued it", p.SessionID())
		}
	}
	time.Sleep(500 * time.Millisecond) // a few heartbeats
	if got := first.metric("carthago_sessions_active"); got != "3" {
		t.Fatalf("carthago_sessions_active = %q, want 3", got)
	}

	// The game server reads its channel, as the SDK's listener does.
	gsClosed := make(chan error, 1)
	go func() {
		_, err := gs.read(30 * time.Second)
		gsClosed <- err
	}()
	took := first.terminate()
	t.Logf("first process: SIGTERM to exit in %v with %d sessions and one game server", took.Round(time.Millisecond), players)
	// The game server was told the gateway is going away, not just cut off.
	if err := <-gsClosed; websocket.CloseStatus(err) != websocket.StatusGoingAway {
		t.Errorf("game server channel after the shutdown: %v, want close status 1001", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for _, p := range old {
		for p.Online() && time.Now().Before(deadline) {
			time.Sleep(20 * time.Millisecond)
		}
		if s := p.Seen(); !s.Closed || s.Kicked != "" {
			t.Errorf("%s after the shutdown: %+v; want its connection closed and no kick", p.Name, s)
		}
	}
	stopped := false
	for _, l := range first.logLines() {
		msg, _ := l["msg"].(string)
		if l["level"] == "ERROR" || l["level"] == "WARN" {
			t.Errorf("the shutdown logged a problem: %v", l)
		}
		if msg == "session kicked" {
			t.Errorf("a session was kicked by the shutdown: %v", l)
		}
		stopped = stopped || msg == "gateway stopped"
	}
	if !stopped {
		t.Errorf("the first process did not log that it stopped:\n%s", first.log.String())
	}

	second := startGatewayProcess(t, bin, data, "-restart-grace", "3s")
	if got := second.metric("carthago_sessions_recovered_total"); got != "3" {
		t.Fatalf("carthago_sessions_recovered_total = %q, want 3\n%s", got, second.log.String())
	}
	gs = dialGS(t, second.addr)
	for _, p := range old {
		if !gs.watch(p.SessionID()) {
			t.Errorf("session %s of the first process is not known to the second", p.SessionID())
		}
	}
	// Two of the three players sign in again, as the SDK asks of a game after a lost
	// connection; the third does not come back.
	var fresh []*simclient.Player
	for i := range players - 1 {
		name := fmt.Sprintf("player-%d", i)
		p, every, err := simclient.SignIn(ctx, "ws://"+second.addr+"/v1/client", "demo", name, identity, keys[i], simclient.Ticket(demoServerKey, "demo", name, keys[i]))
		if err != nil {
			t.Fatal(err)
		}
		p.Play(ctx, every)
		if !gs.watch(p.SessionID()) {
			t.Errorf("the new session %s is not known", p.SessionID())
		}
		fresh = append(fresh, p)
	}
	kicked := map[string]string{}
	for len(kicked) < players {
		m, err := gs.read(10 * time.Second)
		if err != nil {
			t.Fatalf("waiting for the kicks of the recovered sessions (%d so far): %v\n%s", len(kicked), err, second.log.String())
		}
		if k := m.GetKick(); k != nil {
			kicked[k.SessionId] = k.Reason
		}
	}
	for _, p := range old {
		if kicked[p.SessionID()] != "heartbeat_timeout" {
			t.Errorf("recovered session %s: kick %q, want heartbeat_timeout", p.SessionID(), kicked[p.SessionID()])
		}
	}
	for _, p := range fresh {
		if _, wrongly := kicked[p.SessionID()]; wrongly || !p.Online() {
			t.Errorf("%s signed in again and was kicked or lost: %+v", p.Name, p.Seen())
		}
	}
	if got := second.metric("carthago_sessions_active"); got != "2" {
		t.Errorf("carthago_sessions_active = %q, want 2", got)
	}
	if got := second.metric(`carthago_sessions_kicked_total{reason="heartbeat_timeout"}`); got != "3" {
		t.Errorf("kicked for a heartbeat timeout = %q, want 3", got)
	}
	second.terminate()
	for _, l := range second.logLines() {
		if l["level"] == "ERROR" {
			t.Errorf("the second process logged an error: %v", l)
		}
	}
}

// A gateway that is killed, with no chance to shut down, leaves its sessions active in the
// store all the same: the next process recovers them and ends them at the deadline.
func TestGatewayRecoversAfterAKill(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the test stops the gateway with a signal")
	}
	if testing.Short() {
		t.Skip("builds and runs the gateway binary")
	}
	bin := filepath.Join(t.TempDir(), "carthago-gateway")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	data := t.TempDir()
	t.Setenv(store.EnvDatabaseURL, pgtest.Schema(t))
	ctx := context.Background()
	first := startGatewayProcess(t, bin, data)
	identity := identityOf(t, data)
	var ids []string
	for i := range 2 {
		name, dk := fmt.Sprintf("player-%d", i), simclient.NewDeviceKey()
		p, every, err := simclient.SignIn(ctx, "ws://"+first.addr+"/v1/client", "demo", name, identity, dk, simclient.Ticket(demoServerKey, "demo", name, dk))
		if err != nil {
			t.Fatal(err)
		}
		p.Play(ctx, every)
		ids = append(ids, p.SessionID())
	}
	time.Sleep(300 * time.Millisecond)
	if err := first.cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	<-first.exited

	second := startGatewayProcess(t, bin, data, "-restart-grace", "1s")
	if got := second.metric("carthago_sessions_recovered_total"); got != "2" {
		t.Fatalf("carthago_sessions_recovered_total = %q after a kill, want 2\n%s", got, second.log.String())
	}
	gs := dialGS(t, second.addr)
	for _, id := range ids {
		if !gs.watch(id) {
			t.Errorf("session %s of the killed process is not known to the next", id)
		}
	}
	kicked := map[string]string{}
	for len(kicked) < len(ids) {
		m, err := gs.read(10 * time.Second)
		if err != nil {
			t.Fatalf("waiting for the kicks of the recovered sessions (%d so far): %v\n%s", len(kicked), err, second.log.String())
		}
		if k := m.GetKick(); k != nil {
			kicked[k.SessionId] = k.Reason
		}
	}
	for _, id := range ids {
		if kicked[id] != "heartbeat_timeout" {
			t.Errorf("recovered session %s: kick %q, want heartbeat_timeout", id, kicked[id])
		}
	}
	second.terminate()
}

// testGateway is a gateway on a memory store, for the tests of this package that need one.
func testGateway(t *testing.T) (*gateway.Gateway, *store.Memory) {
	t.Helper()
	keys, err := gateway.LoadOrCreateKeys(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	st := store.NewMemory()
	return gateway.New(gateway.Config{Tenants: map[string]string{"demo": demoServerKey}}, keys, st, slog.New(slog.NewTextHandler(io.Discard, nil))), st
}
