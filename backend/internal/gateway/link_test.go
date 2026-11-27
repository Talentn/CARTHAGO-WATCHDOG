package gateway

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http/httptest"
	"testing"
	"time"

	pb "carthago/backend/gen/carthago/v1"
	"carthago/backend/internal/analyzer"
	"carthago/backend/internal/pipeline"
	"carthago/backend/internal/protocol"
	"carthago/backend/internal/sdkref"
	"carthago/backend/internal/store"
)

func newLinkEnv(t *testing.T, interval, every time.Duration) *env {
	keys, err := LoadOrCreateKeys(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	st := store.NewMemory()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	var gw *Gateway
	pl := pipeline.New(pipeline.Config{AutoKick: true}, st, st, kickFunc(func(id, reason string) { gw.Sessions().Kick(id, reason) }), log)
	t.Cleanup(pl.Close)
	gw = New(Config{
		Tenants: map[string]string{"demo": serverKey}, HeartbeatInterval: interval, HeartbeatTimeout: 20 * interval,
		TokenTTL: time.Minute, RenewBefore: time.Second, Detections: pl, ScanChallengeEvery: every, SDKBuilds: st,
	}, keys, st, log)
	srv := httptest.NewServer(gw.Handler())
	t.Cleanup(srv.Close)
	return &env{gw: gw, srv: srv, keys: keys, st: st}
}

// beat is a heartbeat of a client of the current SDK whose scanner runs.
func beat(seq uint64, echo uint64, jobs ...*pb.JobCoverage) *pb.Heartbeat {
	return &pb.Heartbeat{Seq: seq, EchoServerTsMs: echo, Coverage: jobs,
		Scanner: &pb.ScannerStatus{State: uint32(pb.ScannerState_SCANNER_STATE_RUNNING), WorkerTicks: seq * 300, Jobs: uint32(len(jobs)), AnswersChallenges: true}}
}

func runs(job string, n uint64) *pb.JobCoverage { return &pb.JobCoverage{Job: job, RunsCompleted: n} }

// linkAt drives a linkState by hand, with a clock the test owns.
type linkAt struct {
	t   *testing.T
	l   *linkState
	sc  *sealedConn
	now time.Time
	seq uint64
}

func newLinkAt(t *testing.T, e *env) *linkAt {
	now := time.UnixMilli(1_800_000_000_000)
	ms := uint64(now.UnixMilli())
	return &linkAt{t: t, l: e.gw.newLink("demo", now), sc: &sealedConn{firstSentMS: ms, lastSentMS: ms}, now: now}
}

// step lets d pass and delivers one heartbeat built by make from the next number and the
// timestamp of the latest server message; it returns what the gateway made of it and the
// challenge in the acknowledgement, if any.
func (a *linkAt) step(d time.Duration, make func(seq, echo uint64) *pb.Heartbeat) (analyzer.Link, *pb.ScanChallenge) {
	a.now = a.now.Add(d)
	a.seq++
	hb := make(a.seq, a.sc.lastSentMS)
	ack := &pb.HeartbeatAck{}
	link := a.l.observe(context.Background(), a.sc, hb, a.l.received(hb), ack, a.now)
	a.sc.lastSentMS = uint64(a.now.UnixMilli()) // the acknowledgement
	return link, ack.Challenge
}

func outcome(t *testing.T, link analyzer.Link) analyzer.ChallengeOutcome {
	t.Helper()
	if len(link.Challenges) != 1 {
		t.Fatalf("judged %d challenges: %+v", len(link.Challenges), link.Challenges)
	}
	return link.Challenges[0]
}

func TestHeartbeatNumbering(t *testing.T) {
	e := newLinkEnv(t, 15*time.Second, time.Minute)
	l := e.gw.newLink("demo", time.Now())
	for _, c := range []struct {
		seq      uint64
		repeated bool
		missing  uint64
	}{{1, false, 0}, {2, false, 0}, {5, false, 2}, {5, true, 2}, {3, true, 2}, {6, false, 2}, {0, true, 2}, {10, false, 5}} {
		if got := l.received(&pb.Heartbeat{Seq: c.seq}); got != c.repeated || l.missing != c.missing {
			t.Fatalf("heartbeat %d: repeated %v, missing %d; want %v, %d", c.seq, got, l.missing, c.repeated, c.missing)
		}
	}
	// A client from before the numbers is not held to them.
	old := e.gw.newLink("demo", time.Now())
	for range 3 {
		if old.received(&pb.Heartbeat{}) || old.missing != 0 {
			t.Fatal("an unnumbered client was flagged")
		}
	}
	// A session that begins at a number above 1 has heartbeats missing.
	late := e.gw.newLink("demo", time.Now())
	if late.received(&pb.Heartbeat{Seq: 4}); late.missing != 3 {
		t.Fatalf("a session that begins at 4: missing %d", late.missing)
	}
}

func TestHeartbeatFreshness(t *testing.T) {
	e := newLinkEnv(t, 15*time.Second, -1)
	a := newLinkAt(t, e)
	normal := func(seq, echo uint64) *pb.Heartbeat { return beat(seq, echo, runs("modules", seq)) }
	if link, _ := a.step(15*time.Second, normal); link.Echo != analyzer.EchoFresh || link.EchoAge != 15*time.Second || link.Missing != 0 || link.Repeated {
		t.Fatalf("an ordinary heartbeat: %+v", link)
	}
	// Made from a state of the session that is minutes old.
	if link, _ := a.step(6*time.Minute, normal); link.Echo != analyzer.EchoStale || link.EchoAge != 6*time.Minute {
		t.Fatalf("a heartbeat held back for six minutes: %+v", link)
	}
	// As long as the session's own heartbeat timeout (five minutes here) allows a client
	// to be silent, its next heartbeat is not stale for that silence.
	if link, _ := a.step(5*time.Minute, normal); link.Echo != analyzer.EchoFresh {
		t.Fatalf("a heartbeat after a silence the timeout allows: %+v", link)
	}
	// Just inside the limit.
	if link, _ := a.step(3*15*time.Second+staleSlack, normal); link.Echo != analyzer.EchoFresh {
		t.Fatalf("at the limit: %+v", link)
	}
	first := a.sc.firstSentMS
	for name, echo := range map[string]uint64{"before the session": first - 1, "from the future": uint64(a.now.Add(time.Hour).UnixMilli()), "none from a numbered client": 0} {
		if link, _ := a.step(15*time.Second, func(seq, _ uint64) *pb.Heartbeat { return beat(seq, echo, runs("modules", seq)) }); link.Echo != analyzer.EchoUnknown {
			t.Fatalf("%s: %+v", name, link)
		}
	}
	// A client from before the echo.
	old := newLinkAt(t, e)
	if link, _ := old.step(15*time.Second, func(_, _ uint64) *pb.Heartbeat { return &pb.Heartbeat{} }); link.Echo != analyzer.EchoNone {
		t.Fatalf("a client without the echo: %+v", link)
	}
}

func TestRunJobChallenge(t *testing.T) {
	e := newLinkEnv(t, 15*time.Second, time.Minute)
	type reply func(c *pb.ScanChallenge, hb *pb.Heartbeat)
	ok := func(c *pb.ScanChallenge, hb *pb.Heartbeat) {
		done := hb.Coverage[0].RunsCompleted
		hb.Answers = []*pb.ScanAnswer{{Id: c.Id, Status: uint32(pb.ScanAnswerStatus_SCAN_ANSWER_STATUS_OK), RunsCompleted: done, Digest: sdkref.RunJobAnswer(c.Nonce, c.Id, c.Job, done)}}
	}
	for name, tc := range map[string]struct {
		wait   time.Duration
		reply  reply
		want   analyzer.ChallengeResult
		detail string
	}{
		"answered":                 {15 * time.Second, ok, analyzer.ChallengeOK, ""},
		"answered at the deadline": {2*time.Minute + 15*time.Second, ok, analyzer.ChallengeOK, ""},
		"answered late":            {2*time.Minute + 16*time.Second, ok, analyzer.ChallengeLate, ""},
		"another nonce": {15 * time.Second, func(c *pb.ScanChallenge, hb *pb.Heartbeat) {
			ok(c, hb)
			hb.Answers[0].Digest = sdkref.RunJobAnswer(bytes.Repeat([]byte{7}, 32), c.Id, c.Job, hb.Answers[0].RunsCompleted)
		}, analyzer.ChallengeMismatch, "nonce"},
		"no digest": {15 * time.Second, func(c *pb.ScanChallenge, hb *pb.Heartbeat) {
			ok(c, hb)
			hb.Answers[0].Digest = nil
		}, analyzer.ChallengeMismatch, "nonce"},
		"no new pass": {15 * time.Second, func(c *pb.ScanChallenge, hb *pb.Heartbeat) {
			hb.Coverage[0].RunsCompleted--
			ok(c, hb)
		}, analyzer.ChallengeMismatch, "no new pass"},
		"more passes than the heartbeat reports": {15 * time.Second, func(c *pb.ScanChallenge, hb *pb.Heartbeat) {
			ok(c, hb)
			n := hb.Answers[0].RunsCompleted + 5
			hb.Answers[0].RunsCompleted, hb.Answers[0].Digest = n, sdkref.RunJobAnswer(c.Nonce, c.Id, c.Job, n)
		}, analyzer.ChallengeMismatch, "does not agree"},
		"declined": {15 * time.Second, func(c *pb.ScanChallenge, hb *pb.Heartbeat) {
			hb.Answers = []*pb.ScanAnswer{{Id: c.Id, Status: uint32(pb.ScanAnswerStatus_SCAN_ANSWER_STATUS_UNAVAILABLE)}}
		}, analyzer.ChallengeDeclined, "does not run now"},
		"no status": {15 * time.Second, func(c *pb.ScanChallenge, hb *pb.Heartbeat) {
			ok(c, hb)
			hb.Answers[0].Status = 0
		}, analyzer.ChallengeDeclined, "no status"},
	} {
		t.Run(name, func(t *testing.T) {
			a := newLinkAt(t, e)
			normal := func(seq, echo uint64) *pb.Heartbeat { return beat(seq, echo, runs("modules", seq)) }
			_, c := a.step(15*time.Second, normal)
			if c == nil || pb.ScanChallengeKind(c.Kind) != pb.ScanChallengeKind_SCAN_CHALLENGE_KIND_RUN_JOB || c.Job != "modules" || len(c.Nonce) != 32 || c.DeadlineMs != 120000 || c.Id == 0 {
				t.Fatalf("challenge: %+v", c)
			}
			// The client keeps sending heartbeats while the pass runs; the answer travels
			// in the one after it was made.
			last := tc.wait
			for ; last > 15*time.Second; last -= 15 * time.Second {
				if link, _ := a.step(15*time.Second, normal); len(link.Challenges) != 0 {
					t.Fatalf("judged before any answer: %+v", link.Challenges)
				}
			}
			link, _ := a.step(last, func(seq, echo uint64) *pb.Heartbeat {
				hb := normal(seq, echo)
				tc.reply(c, hb)
				return hb
			})
			o := outcome(t, link)
			if o.Result != tc.want || !bytes.Contains([]byte(o.Detail), []byte(tc.detail)) || o.Job != "modules" {
				t.Fatalf("outcome %+v, want %v with %q", o, tc.want, tc.detail)
			}
			// The same answer a second time answers nothing.
			if tc.want == analyzer.ChallengeOK && tc.wait < time.Minute {
				// (only where no second challenge is open yet)
				link, _ := a.step(time.Second, func(seq, echo uint64) *pb.Heartbeat {
					hb := normal(seq, echo)
					hb.Answers = []*pb.ScanAnswer{{Id: c.Id, Status: uint32(pb.ScanAnswerStatus_SCAN_ANSWER_STATUS_OK), RunsCompleted: seq - 1, Digest: sdkref.RunJobAnswer(c.Nonce, c.Id, c.Job, seq-1)}}
					return hb
				})
				if o := outcome(t, link); o.Result != analyzer.ChallengeMismatch || o.Detail != "an answer to no open challenge" {
					t.Fatalf("an answer given twice: %+v", o)
				}
			}
		})
	}
}

func TestChallengeNobodyAnswersIsMissed(t *testing.T) {
	e := newLinkEnv(t, 15*time.Second, time.Minute)
	a := newLinkAt(t, e)
	normal := func(seq, echo uint64) *pb.Heartbeat { return beat(seq, echo, runs("modules", seq)) }
	_, first := a.step(15*time.Second, normal)
	if first == nil {
		t.Fatal("no challenge")
	}
	asked, missed := 1, 0
	for range 40 {
		link, c := a.step(15*time.Second, normal)
		if c != nil {
			asked++
		}
		for _, o := range link.Challenges {
			if o.Result != analyzer.ChallengeMissed {
				t.Fatalf("outcome %+v", o)
			}
			missed++
		}
		if len(a.l.pending) > maxPendingChallenges {
			t.Fatalf("%d challenges open", len(a.l.pending))
		}
	}
	// One a minute; each is given up on 2 min + 3 heartbeats after it was asked.
	if asked < 8 || missed < asked-maxPendingChallenges-1 || missed > asked {
		t.Fatalf("asked %d, missed %d", asked, missed)
	}
}

func TestWhoIsAsked(t *testing.T) {
	e := newLinkEnv(t, 15*time.Second, time.Minute)
	jobs := []*pb.JobCoverage{runs("modules", 3)}
	for name, make := range map[string]func(seq, echo uint64) *pb.Heartbeat{
		"a client from before challenges": func(_, _ uint64) *pb.Heartbeat { return &pb.Heartbeat{Coverage: jobs} },
		"a client that does not answer them": func(seq, echo uint64) *pb.Heartbeat {
			hb := beat(seq, echo, jobs...)
			hb.Scanner.AnswersChallenges = false
			return hb
		},
		"a scanner that could not start": func(seq, echo uint64) *pb.Heartbeat {
			hb := beat(seq, echo)
			hb.Scanner.State = uint32(pb.ScannerState_SCANNER_STATE_UNAVAILABLE)
			return hb
		},
		"no job to ask for": func(seq, echo uint64) *pb.Heartbeat {
			return beat(seq, echo, &pb.JobCoverage{Job: "modules", Quarantined: true}, &pb.JobCoverage{Job: "handles", Unavailable: true})
		},
		"a stale heartbeat": func(seq, _ uint64) *pb.Heartbeat { return beat(seq, 1, jobs...) },
	} {
		a := newLinkAt(t, e)
		for range 10 {
			if _, c := a.step(15*time.Second, make); c != nil {
				t.Fatalf("%s was sent a challenge: %+v", name, c)
			}
		}
	}
	// Switched off by the operator.
	off := newLinkAt(t, newLinkEnv(t, 15*time.Second, -1))
	for range 10 {
		if _, c := off.step(15*time.Second, func(seq, echo uint64) *pb.Heartbeat { return beat(seq, echo, jobs...) }); c != nil {
			t.Fatal("challenges are off and one was sent")
		}
	}
}

// With the client's build registered, the gateway asks about the SDK's own code and
// compares the answer with the file. An SDK whose code was changed answers wrongly; an
// answer cannot be kept and given again, because the range and the nonce are new.
func TestSelfCodeChallenge(t *testing.T) {
	e := newLinkEnv(t, 15*time.Second, 30*time.Second)
	code := make([]byte, 0x6000)
	for i := range code {
		code[i] = byte(i*13 + i>>8)
	}
	ref, err := sdkref.Parse(sdkref.TestImage(code, nil))
	if err != nil {
		t.Fatal(err)
	}
	patched := bytes.Clone(code)
	for i := 0x100; i < len(patched); i += 0x100 {
		patched[i] ^= 0xcc // a hook every 256 bytes: every range of 256 bytes or more sees one
	}
	changed, _ := sdkref.Parse(sdkref.TestImage(patched, nil))
	id := hex.EncodeToString(ref.CodeID[:])
	if err := e.st.PutSDKBuild(context.Background(), &store.SDKBuild{TenantID: "demo", CodeID: id, Name: "1.0", AddedBy: "test", AddedAt: time.Now(), Code: ref.Encode()}); err != nil {
		t.Fatal(err)
	}
	named := func(seq, echo uint64) *pb.Heartbeat {
		hb := beat(seq, echo, runs("modules", seq))
		hb.Scanner.SdkCodeId = ref.CodeID[:]
		return hb
	}
	seen := map[string]bool{}
	run := func(answerFrom *sdkref.Ref, want analyzer.ChallengeResult) {
		a := newLinkAt(t, e)
		self := 0
		var open *pb.ScanChallenge
		for range 200 {
			link, c := a.step(40*time.Second, func(seq, echo uint64) *pb.Heartbeat {
				hb := named(seq, echo)
				if open != nil && pb.ScanChallengeKind(open.Kind) == pb.ScanChallengeKind_SCAN_CHALLENGE_KIND_SELF_CODE {
					d, ok := answerFrom.Answer(open.Nonce, open.Rva, open.Length)
					if !ok {
						t.Fatalf("the gateway asked for a range the SDK refuses: %#x+%#x", open.Rva, open.Length)
					}
					hb.Answers = []*pb.ScanAnswer{{Id: open.Id, Status: uint32(pb.ScanAnswerStatus_SCAN_ANSWER_STATUS_OK), Digest: d}}
				} else if open != nil {
					hb.Answers = []*pb.ScanAnswer{{Id: open.Id, Status: uint32(pb.ScanAnswerStatus_SCAN_ANSWER_STATUS_OK), RunsCompleted: seq, Digest: sdkref.RunJobAnswer(open.Nonce, open.Id, open.Job, seq)}}
				}
				return hb
			})
			if link.SDKBuild != analyzer.SDKBuildKnown {
				t.Fatalf("the registered build is %v", link.SDKBuild)
			}
			for _, o := range link.Challenges {
				if o.Kind == pb.ScanChallengeKind_SCAN_CHALLENGE_KIND_SELF_CODE {
					self++
					if o.Result != want {
						t.Fatalf("self-code outcome %+v, want %v", o, want)
					}
				} else if o.Result != analyzer.ChallengeOK {
					t.Fatalf("run-job outcome %+v", o)
				}
			}
			open = c
			if c != nil && pb.ScanChallengeKind(c.Kind) == pb.ScanChallengeKind_SCAN_CHALLENGE_KIND_SELF_CODE {
				key := hex.EncodeToString(c.Nonce)
				if seen[key] || len(c.Nonce) != 32 || c.Length == 0 || c.Length > sdkref.MaxRange || c.DeadlineMs != 30000 {
					t.Fatalf("challenge %+v (nonce seen before: %v)", c, seen[key])
				}
				seen[key] = true
			}
		}
		if self < 80 {
			t.Fatalf("only %d of 200 challenges were about the SDK's code", self)
		}
	}
	run(ref, analyzer.ChallengeOK)
	run(changed, analyzer.ChallengeMismatch)

	// A build the studio did not register is named as such; with no build registered at
	// all there is nothing to compare with and nothing is said.
	a := newLinkAt(t, e)
	if link, _ := a.step(15*time.Second, func(seq, echo uint64) *pb.Heartbeat {
		hb := named(seq, echo)
		hb.Scanner.SdkCodeId = changed.CodeID[:]
		return hb
	}); link.SDKBuild != analyzer.SDKBuildUnknown {
		t.Fatalf("an unregistered build: %v", link.SDKBuild)
	}
	other := newLinkAt(t, newLinkEnv(t, 15*time.Second, time.Minute))
	if link, _ := other.step(15*time.Second, named); link.SDKBuild != analyzer.SDKBuildUnchecked {
		t.Fatalf("no build registered: %v", link.SDKBuild)
	}
}

// Over a real connection: an honest client is asked, answers, and its session shows full
// coverage; nothing about it is evidence.
func TestChallengesOverTheWire(t *testing.T) {
	e := newLinkEnv(t, 200*time.Millisecond, 20*time.Millisecond)
	c, err := handshake(t, e, softwareKey(), false)
	if err != nil {
		t.Fatal(err)
	}
	claims, _ := protocol.VerifyToken(tokenKeys(e), c.session.SessionToken, time.Now(), protocol.DefaultLeeway)
	var open *pb.ScanChallenge
	asked := 0
	for seq := uint64(1); seq <= 12; seq++ {
		hb := beat(seq, c.serverTS, runs("modules", seq), runs("memory", seq))
		if open != nil {
			hb.Answers = []*pb.ScanAnswer{{Id: open.Id, Status: uint32(pb.ScanAnswerStatus_SCAN_ANSWER_STATUS_OK), RunsCompleted: seq, Digest: sdkref.RunJobAnswer(open.Nonce, open.Id, open.Job, seq)}}
		}
		c.send(&pb.ClientMsg{Body: &pb.ClientMsg_Heartbeat{Heartbeat: hb}})
		m, err := c.recv()
		if err != nil || m.GetHeartbeatAck() == nil {
			t.Fatalf("ack %d: %v %v", seq, m, err)
		}
		if open = m.GetHeartbeatAck().Challenge; open != nil {
			asked++
		}
		time.Sleep(110 * time.Millisecond)
	}
	if asked < 3 {
		t.Fatalf("asked %d challenges in 12 heartbeats", asked)
	}
	var link struct{ Seq, Missing, Stale, Asked, OK, Late, Missed, Mismatch, Declined int }
	var tel *store.Telemetry
	waitFor(t, "telemetry of the last heartbeat", func() bool {
		tel, err = e.st.GetTelemetry(context.Background(), "demo", claims.SessionID)
		return err == nil && json.Unmarshal([]byte(tel.Link), &link) == nil && link.Seq == 12
	})
	if tel.CoverageLevel != "full" || link.Missing != 0 || link.Asked != asked || link.OK < asked-1 || link.Late+link.Missed+link.Mismatch+link.Declined != 0 {
		t.Fatalf("coverage %q (%s), link %+v, asked %d", tel.CoverageLevel, tel.CoverageNote, link, asked)
	}
	if evs, _ := e.st.ListEvidence(context.Background(), "demo", store.EvidenceFilter{SessionID: claims.SessionID, Limit: 50}); len(evs) != 0 || link.Stale != 0 {
		t.Fatalf("an honest client got evidence: %+v (stale %d)", evs, link.Stale)
	}
	if s, _ := e.gw.Sessions().Get(claims.SessionID); s.State != store.SessionActive {
		t.Fatalf("session %s", s.State)
	}
}

// A heartbeat with more answers than a client can owe, or an answer too large to be a
// digest, is refused like any other oversized heartbeat.
func TestHeartbeatAnswerLimits(t *testing.T) {
	many := &pb.Heartbeat{}
	for i := range maxHeartbeatAnswers + 1 {
		many.Answers = append(many.Answers, &pb.ScanAnswer{Id: uint64(i)})
	}
	for name, hb := range map[string]*pb.Heartbeat{
		"too many answers": many,
		"oversized digest": {Answers: []*pb.ScanAnswer{{Digest: make([]byte, maxAnswerDigest+1)}}},
		"odd build id":     {Scanner: &pb.ScannerStatus{SdkCodeId: make([]byte, 20)}},
	} {
		if err := validateHeartbeat(hb); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	okay := &pb.Heartbeat{Scanner: &pb.ScannerStatus{SdkCodeId: make([]byte, 32)}, Answers: []*pb.ScanAnswer{{Digest: make([]byte, 32)}}}
	if err := validateHeartbeat(okay); err != nil {
		t.Errorf("an ordinary heartbeat: %v", err)
	}
}
