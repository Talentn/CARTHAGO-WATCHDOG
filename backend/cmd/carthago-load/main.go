// Command carthago-load is the gateway's load test: it signs in many simulated clients
// over the real protocol (the same handshake, sealed channel and heartbeats as
// carthago-sim), keeps them alive for a while and reports what it measured: how long
// handshakes and heartbeat acknowledgements took, how many sessions were lost, and what
// the gateway's own metrics and process say. With -gateway-pid it also stops the gateway
// under that load, waits for the next process and signs everybody in again.
//
// It measures one machine and one configuration. The numbers it prints are what happened
// in that run and nothing more; tools/carthago-load.sh runs it against a gateway it
// builds and starts, and docs/load-testing.md says how to read the result.
//
// Everything it sends is synthetic: honest heartbeats without findings.
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	pb "carthago/backend/gen/carthago/v1"
	"carthago/backend/internal/sim/simclient"
)

type dist struct {
	N                       int
	P50, P90, P95, P99, Max float64 // milliseconds
	Mean                    float64
}

// samples collects durations from many goroutines.
type samples struct {
	mu sync.Mutex
	v  []time.Duration
}

func (s *samples) add(d time.Duration) {
	s.mu.Lock()
	s.v = append(s.v, d)
	s.mu.Unlock()
}

func (s *samples) reset() {
	s.mu.Lock()
	s.v = nil
	s.mu.Unlock()
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

// summary is the distribution of the samples by nearest rank.
func (s *samples) summary() dist {
	s.mu.Lock()
	v := append([]time.Duration(nil), s.v...)
	s.mu.Unlock()
	if len(v) == 0 {
		return dist{}
	}
	sort.Slice(v, func(i, j int) bool { return v[i] < v[j] })
	at := func(q float64) float64 {
		i := int(q*float64(len(v))+0.999999) - 1
		return ms(v[min(max(i, 0), len(v)-1)])
	}
	var sum time.Duration
	for _, d := range v {
		sum += d
	}
	return dist{N: len(v), P50: at(0.50), P90: at(0.90), P95: at(0.95), P99: at(0.99), Max: ms(v[len(v)-1]), Mean: ms(sum) / float64(len(v))}
}

func (d dist) String() string {
	if d.N == 0 {
		return "no samples"
	}
	return fmt.Sprintf("n=%d p50=%.1fms p90=%.1fms p95=%.1fms p99=%.1fms max=%.1fms mean=%.1fms", d.N, d.P50, d.P90, d.P95, d.P99, d.Max, d.Mean)
}

// phase is one round of signing in and holding.
type phase struct {
	Name           string
	Sessions       int
	SignedIn       int
	SignInFailures int
	FirstFailure   string `json:",omitempty"`
	SignInSeconds  float64
	SignInsPerSec  float64
	Handshake      dist
	HoldSeconds    float64
	HeartbeatAcks  int
	HeartbeatRTT   dist
	OnlineAtEnd    int
	Kicked         map[string]int `json:",omitempty"`
	ClosedByPeer   int
}

type procStat struct {
	RSSMiB     float64
	CPUSeconds float64
	Threads    int
	OpenFiles  int
}

type report struct {
	When     string
	Machine  map[string]any
	Config   map[string]any
	Phases   []phase
	Restart  *restart          `json:",omitempty"`
	Gateway  map[string]string `json:",omitempty"`
	Process  *procStat         `json:",omitempty"`
	Verdict  string
	Problems []string `json:",omitempty"`
}

type restart struct {
	SessionsAtSignal      int
	ClientsSawCloseWithin float64 // seconds from SIGTERM until every client connection was closed
	GatewayExitedWithin   float64 `json:",omitempty"`
	ReadyAgainAfter       float64 // seconds from SIGTERM until /readyz of the next process answered 200
	Recovered             string  // carthago_sessions_recovered_total of the next process
}

type runner struct {
	url, tenant string
	serverKey   string
	identity    ed25519.PublicKey
	players     []*simclient.Player
	keys        []simclient.DeviceKey
}

// round signs in n clients at rate per second, keeps them for hold and reports.
func (r *runner) round(ctx context.Context, name string, n int, rate float64, hold time.Duration, prefix string) phase {
	ph := phase{Name: name, Sessions: n, Kicked: map[string]int{}}
	var hs, rtt samples
	r.players = make([]*simclient.Player, n)
	if len(r.keys) != n {
		r.keys = make([]simclient.DeviceKey, n)
		for i := range r.keys {
			r.keys[i] = simclient.NewDeviceKey()
		}
	}
	var failures atomic.Int64
	var firstFailure atomic.Value
	var wg sync.WaitGroup
	began := time.Now()
	gap := time.Duration(float64(time.Second) / rate)
	for i := range n {
		// Paced by the clock, not by a sleep per client, so a slow sign-in does not
		// lower the rate at which the others start.
		if wait := time.Until(began.Add(time.Duration(i) * gap)); wait > 0 {
			time.Sleep(wait)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			sctx, cancel := context.WithTimeout(ctx, 60*time.Second)
			defer cancel()
			t0 := time.Now()
			name, ticket := fmt.Sprintf("%s-%06d", prefix, i), ""
			if r.serverKey != "" {
				ticket = simclient.Ticket(r.serverKey, r.tenant, name, r.keys[i])
			}
			p, every, err := simclient.SignIn(sctx, r.url, r.tenant, name, r.identity, r.keys[i], ticket)
			if err != nil {
				failures.Add(1)
				firstFailure.CompareAndSwap(nil, err.Error())
				return
			}
			hs.add(time.Since(t0))
			p.OnAck = rtt.add
			p.Beat = func(n int, _ time.Duration) *pb.Heartbeat {
				return &pb.Heartbeat{Activity: 1, Sched: &pb.SchedSummary{Frames: uint64(n) * 60, Slices: uint64(n) * 10, WorkerCpuNs: uint64(n) * 1_000_000}} // #nosec G115 -- n counts this client's heartbeats from zero
			}
			p.Play(ctx, every)
			r.players[i] = p
		}()
	}
	wg.Wait()
	ph.SignInSeconds = time.Since(began).Seconds()
	ph.SignInFailures = int(failures.Load())
	if s, ok := firstFailure.Load().(string); ok {
		ph.FirstFailure = s
	}
	ph.Handshake = hs.summary()
	ph.SignedIn = ph.Handshake.N
	if ph.SignInSeconds > 0 {
		ph.SignInsPerSec = float64(ph.SignedIn) / ph.SignInSeconds
	}
	// The acknowledgements counted are those of the hold, with every client signed in.
	rtt.reset()
	holdBegan := time.Now()
	select {
	case <-time.After(hold):
	case <-ctx.Done():
	}
	ph.HoldSeconds = time.Since(holdBegan).Seconds()
	ph.HeartbeatRTT = rtt.summary()
	ph.HeartbeatAcks = ph.HeartbeatRTT.N
	for _, p := range r.players {
		if p == nil {
			continue
		}
		switch s := p.Seen(); {
		case s.Kicked != "":
			ph.Kicked[s.Kicked]++
		case s.Closed:
			ph.ClosedByPeer++
		default:
			ph.OnlineAtEnd++
		}
	}
	return ph
}

func (r *runner) online() int {
	n := 0
	for _, p := range r.players {
		if p != nil && p.Online() {
			n++
		}
	}
	return n
}

func loadIdentity(path string) (ed25519.PublicKey, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- the operator names the gateway's public-keys.json on the command line
	if err != nil {
		return nil, err
	}
	var keys struct {
		ServerIdentity struct {
			PublicKey string `json:"public_key"`
		} `json:"server_identity"`
	}
	if err := json.Unmarshal(raw, &keys); err != nil {
		return nil, err
	}
	pub, err := hex.DecodeString(keys.ServerIdentity.PublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%s: bad server_identity key", path)
	}
	return pub, nil
}

// scrape reads the gateway's metrics page into series -> value.
func scrape(url string) (map[string]string, error) {
	c := http.Client{Timeout: 10 * time.Second}
	res, err := c.Get(url)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return nil, fmt.Errorf("%s: status %d", url, res.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		if line == "" || line[0] == '#' {
			continue
		}
		if i := strings.LastIndexByte(line, ' '); i > 0 && !strings.Contains(line, "_bucket{") {
			out[line[:i]] = line[i+1:]
		}
	}
	return out, nil
}

// procOf reads a Linux process's memory, CPU time, threads and open files from /proc.
func procOf(pid int) *procStat {
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return nil
	}
	p := &procStat{}
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		switch f[0] {
		case "VmRSS:":
			kb, _ := strconv.ParseFloat(f[1], 64)
			p.RSSMiB = kb / 1024
		case "Threads:":
			p.Threads, _ = strconv.Atoi(f[1])
		}
	}
	if stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid)); err == nil {
		// Fields 14 and 15 after the command name, which may hold spaces: count from
		// the closing parenthesis.
		if i := strings.LastIndexByte(string(stat), ')'); i > 0 {
			f := strings.Fields(string(stat)[i+1:])
			if len(f) > 13 {
				u, _ := strconv.ParseFloat(f[11], 64)
				s, _ := strconv.ParseFloat(f[12], 64)
				p.CPUSeconds = (u + s) / 100 // USER_HZ is 100 on Linux
			}
		}
	}
	if fds, err := os.ReadDir(fmt.Sprintf("/proc/%d/fd", pid)); err == nil {
		p.OpenFiles = len(fds)
	}
	return p
}

func machine() map[string]any {
	m := map[string]any{"os": runtime.GOOS, "arch": runtime.GOARCH, "cpus": runtime.NumCPU(), "go": runtime.Version()}
	if raw, err := os.ReadFile("/proc/cpuinfo"); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			if k, v, ok := strings.Cut(line, ":"); ok && strings.TrimSpace(k) == "model name" {
				m["cpu_model"] = strings.TrimSpace(v)
				break
			}
		}
	}
	if raw, err := os.ReadFile("/proc/meminfo"); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			if f := strings.Fields(line); len(f) >= 2 && f[0] == "MemTotal:" {
				kb, _ := strconv.ParseFloat(f[1], 64)
				m["memory_gib"] = float64(int(kb/1024/1024*10+0.5)) / 10
			}
		}
	}
	if raw, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		m["kernel"] = strings.TrimSpace(string(raw))
	}
	return m
}

func ready(url string) bool {
	c := http.Client{Timeout: 2 * time.Second}
	res, err := c.Get(url)
	if err != nil {
		return false
	}
	res.Body.Close() // #nosec G104 -- the response was read; an error of closing it changes nothing
	return res.StatusCode == 200
}

func main() {
	gw := flag.String("gateway", "ws://127.0.0.1:8750", "gateway address (ws:// or wss://)")
	keysPath := flag.String("keys", "gateway-data/public-keys.json", "the gateway's public-keys.json (pins its identity key)")
	tenant := flag.String("tenant", "demo", "tenant the simulated clients sign in to")
	serverKey := flag.String("server-key", "demo-server-key", "the tenant's server key: every client signs in with a player ticket issued under it; empty for sessions without a ticket")
	n := flag.Int("sessions", 1000, "simulated clients")
	rate := flag.Float64("ramp", 200, "sign-ins started per second")
	hold := flag.Duration("hold", 60*time.Second, "how long the sessions are kept after the last sign-in")
	opsURL := flag.String("ops", "", "the gateway's operations listener, e.g. http://127.0.0.1:8752; its metrics go into the report")
	pid := flag.Int("gateway-pid", 0, "the gateway's process id: its memory and CPU time go into the report (Linux)")
	doRestart := flag.Bool("restart", false, "after the hold, stop the gateway with SIGTERM (-gateway-pid), wait for the next process to be ready (-ops; whoever started this tool starts it) and sign every client in again")
	maxLost := flag.Float64("max-lost", 0, "fraction of sessions that may fail to sign in or be lost during a hold before the run counts as failed")
	jsonOut := flag.String("json", "", "write the report as JSON to this file")
	flag.Parse()
	if *n <= 0 || *rate <= 0 || *hold < 0 {
		fmt.Fprintln(os.Stderr, "carthago-load: -sessions and -ramp must be positive")
		os.Exit(2)
	}
	if *doRestart && (*pid == 0 || *opsURL == "") {
		fmt.Fprintln(os.Stderr, "carthago-load: -restart needs -gateway-pid and -ops")
		os.Exit(2)
	}
	identity, err := loadIdentity(*keysPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "carthago-load:", err)
		os.Exit(1)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rep := report{When: time.Now().UTC().Format(time.RFC3339), Machine: machine(),
		Config: map[string]any{"sessions": *n, "ramp_per_second": *rate, "hold": hold.String(), "gateway": *gw, "restart": *doRestart}}
	r := &runner{url: strings.TrimRight(*gw, "/") + "/v1/client", tenant: *tenant, serverKey: *serverKey, identity: identity}
	problem := func(format string, a ...any) { rep.Problems = append(rep.Problems, fmt.Sprintf(format, a...)) }
	check := func(ph phase) {
		lost := ph.Sessions - ph.OnlineAtEnd
		if float64(lost) > *maxLost*float64(ph.Sessions) {
			problem("%s: %d of %d sessions were not online at the end (%d sign-ins failed, %d closed by the gateway, kicked %v)", ph.Name, lost, ph.Sessions, ph.SignInFailures, ph.ClosedByPeer, ph.Kicked)
		}
	}

	fmt.Printf("carthago-load: %d sessions at %.0f sign-ins per second, held for %v, against %s\n", *n, *rate, *hold, *gw)
	ph := r.round(ctx, "steady", *n, *rate, *hold, "load")
	rep.Phases = append(rep.Phases, ph)
	check(ph)
	printPhase(ph)
	if *opsURL != "" {
		if m, err := scrape(strings.TrimRight(*opsURL, "/") + "/metrics"); err != nil {
			problem("metrics: %v", err)
		} else {
			rep.Gateway = m
		}
	}
	if *pid != 0 {
		rep.Process = procOf(*pid)
	}

	if *doRestart {
		rs := &restart{SessionsAtSignal: r.online()}
		rep.Restart = rs
		fmt.Printf("restart: SIGTERM to the gateway (pid %d) with %d sessions online\n", *pid, rs.SessionsAtSignal)
		t0 := time.Now()
		if err := syscall.Kill(*pid, syscall.SIGTERM); err != nil {
			problem("SIGTERM: %v", err)
		}
		for r.online() > 0 && time.Since(t0) < 2*time.Minute {
			time.Sleep(10 * time.Millisecond)
		}
		rs.ClientsSawCloseWithin = time.Since(t0).Seconds()
		if left := r.online(); left > 0 {
			problem("restart: %d clients were not told the gateway went away", left)
		}
		for errors.Is(syscall.Kill(*pid, 0), nil) && time.Since(t0) < 2*time.Minute {
			time.Sleep(10 * time.Millisecond)
		}
		rs.GatewayExitedWithin = time.Since(t0).Seconds()
		readyURL := strings.TrimRight(*opsURL, "/") + "/readyz"
		for !ready(readyURL) && time.Since(t0) < 2*time.Minute {
			time.Sleep(20 * time.Millisecond)
		}
		rs.ReadyAgainAfter = time.Since(t0).Seconds()
		if !ready(readyURL) {
			problem("restart: the next gateway process was not ready within two minutes")
		} else if m, err := scrape(strings.TrimRight(*opsURL, "/") + "/metrics"); err == nil {
			rs.Recovered = m["carthago_sessions_recovered_total"]
		}
		fmt.Printf("restart: every client saw the close after %.2fs, the process exited after %.2fs, the next was ready after %.2fs and recovered %s sessions\n",
			rs.ClientsSawCloseWithin, rs.GatewayExitedWithin, rs.ReadyAgainAfter, rs.Recovered)
		// The same accounts on the same PCs sign in again.
		ph := r.round(ctx, "after restart", *n, *rate, *hold, "load")
		rep.Phases = append(rep.Phases, ph)
		check(ph)
		printPhase(ph)
		if m, err := scrape(strings.TrimRight(*opsURL, "/") + "/metrics"); err == nil {
			rep.Gateway = m
		}
	}

	if rep.Gateway != nil {
		fmt.Println("gateway metrics at the end:")
		keys := make([]string, 0, len(rep.Gateway))
		for k := range rep.Gateway {
			if strings.HasPrefix(k, "carthago_") || strings.HasPrefix(k, "go_") {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Printf("  %s %s\n", k, rep.Gateway[k])
		}
	}
	if p := rep.Process; p != nil {
		fmt.Printf("gateway process after the first hold: %.0f MiB resident, %.1f s of CPU, %d threads, %d open files\n", p.RSSMiB, p.CPUSeconds, p.Threads, p.OpenFiles)
	}
	rep.Verdict = "PASS"
	if len(rep.Problems) > 0 {
		rep.Verdict = "FAIL"
		for _, p := range rep.Problems {
			fmt.Println("PROBLEM:", p)
		}
	}
	if *jsonOut != "" {
		b, _ := json.MarshalIndent(rep, "", "  ")
		if err := os.WriteFile(*jsonOut, append(b, '\n'), 0o600); err != nil {
			fmt.Fprintln(os.Stderr, "carthago-load:", err)
			os.Exit(1)
		}
	}
	fmt.Println("RESULT:", rep.Verdict)
	if rep.Verdict != "PASS" {
		os.Exit(1)
	}
}

func printPhase(ph phase) {
	fmt.Printf("%s: %d of %d signed in within %.1fs (%.0f per second), %d failed\n", ph.Name, ph.SignedIn, ph.Sessions, ph.SignInSeconds, ph.SignInsPerSec, ph.SignInFailures)
	if ph.FirstFailure != "" {
		fmt.Printf("  first failure: %s\n", ph.FirstFailure)
	}
	fmt.Printf("  handshake:     %s\n", ph.Handshake)
	fmt.Printf("  heartbeat ack: %s over %.0fs\n", ph.HeartbeatRTT, ph.HoldSeconds)
	fmt.Printf("  at the end:    %d online, %d closed by the gateway, kicked %v\n", ph.OnlineAtEnd, ph.ClosedByPeer, ph.Kicked)
}
