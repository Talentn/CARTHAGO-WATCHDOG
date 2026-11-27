package pipeline

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"testing"
	"time"

	pb "carthago/backend/gen/carthago/v1"
	"carthago/backend/internal/analyzer"
	"carthago/backend/internal/bans"
	"carthago/backend/internal/store"
)

func scanner(state pb.ScannerState, ticks uint64, jobs ...*pb.JobCoverage) *pb.Heartbeat {
	return &pb.Heartbeat{Seq: ticks, Scanner: &pb.ScannerStatus{State: uint32(state), WorkerTicks: ticks, Jobs: uint32(len(jobs)), AnswersChallenges: true}, Coverage: jobs}
}

// The whole set of signals about the scanner and the telemetry, in any amount and in
// every session of a player, with the ban policy at its most eager setting, auto-kick on
// and notices on: nobody is banned, proposed for a ban, kicked or told anything, and the
// player's risk stays at zero. A scanner that cannot run is not proof of cheating, and
// neither is a challenge that was missed or answered wrongly.
func TestScannerHealthNeverReachesEnforcement(t *testing.T) {
	st := store.NewMemory()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	k := &kicks{}
	p := New(Config{AutoKick: true, Notices: true, NoticesOptIn: true}, st, st, k, log)
	t.Cleanup(p.Close)
	n := &notices{}
	p.SetNotifier(n)
	svc := bans.New(st, log)
	if err := svc.SetPolicy(bans.Policy{Mode: bans.ModeEnforce, MinTier: analyzer.TierStrong, Duration: bans.DefaultDuration}); err != nil {
		t.Fatal(err)
	}
	p.SetBanner(svc)

	self := func(kind pb.SelfCheckKind, at uint64) *pb.Finding {
		return finding(pb.FindingCode_FINDING_CODE_SELF_CHECK, at, uint64(kind), "")
	}
	failing := &pb.JobCoverage{Job: "memory", RunsFailed: 9, LastFail: uint32(pb.ScanFail_SCAN_FAIL_DENIED)}
	gone := &pb.JobCoverage{Job: "handles", RunsFailed: 2, Unavailable: true, LastFail: uint32(pb.ScanFail_SCAN_FAIL_UNAVAILABLE)}
	bad := func(r analyzer.ChallengeResult) analyzer.ChallengeOutcome {
		return analyzer.ChallengeOutcome{Kind: pb.ScanChallengeKind_SCAN_CHALLENGE_KIND_SELF_CODE, Result: r, Detail: "the digest differs"}
	}
	want := map[string]bool{}
	var sessions []store.Session
	for i := range 25 {
		sess := session(st, fmt.Sprintf("s%d", i), "t1", "ines")
		sess.TrustLevel = uint32(i % 4)
		sessions = append(sessions, sess)
		// A scanner that could not start.
		p.HeartbeatFrom(sess, scanner(pb.ScannerState_SCANNER_STATE_UNAVAILABLE, 1), analyzer.Link{})
		// One that runs, with jobs that cannot observe, a suspended worker, the SDK
		// reporting its own code and exports changed, heartbeats missing, and every
		// challenge missed, late, declined or answered wrongly.
		beat := scanner(pb.ScannerState_SCANNER_STATE_RUNNING, 2, failing, gone)
		beat.Scanner.WorkerSuspended = 3
		beat.Findings = []*pb.Finding{self(pb.SelfCheckKind_SELF_CHECK_KIND_CODE, 0x7ff600001000+uint64(i)), self(pb.SelfCheckKind_SELF_CHECK_KIND_EXPORTS, 0x7ff600002000)}
		p.HeartbeatFrom(sess, beat, analyzer.Link{Missing: 40, Ignored: 3, SDKBuild: analyzer.SDKBuildUnknown, Asked: 4,
			Challenges: []analyzer.ChallengeOutcome{bad(analyzer.ChallengeMissed), bad(analyzer.ChallengeMismatch), bad(analyzer.ChallengeLate), bad(analyzer.ChallengeDeclined)}})
		// The same heartbeat again, a stale one, and one whose counters went back.
		p.HeartbeatFrom(sess, beat, analyzer.Link{Repeated: true})
		p.HeartbeatFrom(sess, scanner(pb.ScannerState_SCANNER_STATE_RUNNING, 3, failing), analyzer.Link{Echo: analyzer.EchoStale, EchoAge: time.Hour})
		p.HeartbeatFrom(sess, scanner(pb.ScannerState_SCANNER_STATE_RUNNING, 1, &pb.JobCoverage{Job: "memory", RunsFailed: 1}), analyzer.Link{Echo: analyzer.EchoUnknown})
		p.HeartbeatFrom(sess, scanner(pb.ScannerState_SCANNER_STATE_RUNNING, 1, &pb.JobCoverage{Job: "memory", RunsFailed: 1}), analyzer.Link{})
		// A device key that answers the gateway's new request wrongly, and an attestation
		// that ran out.
		p.HeartbeatFrom(sess, scanner(pb.ScannerState_SCANNER_STATE_RUNNING, 4, &pb.JobCoverage{Job: "memory", RunsFailed: 1}),
			analyzer.Link{Attest: analyzer.AttestFailed, AttestExpired: true})
		// And a client that stops reporting its scanner at all.
		p.HeartbeatFrom(sess, &pb.Heartbeat{Seq: 9}, analyzer.Link{})
		flush(p)
	}

	ctx := t.Context()
	var rows []store.Evidence
	for _, sess := range sessions {
		got, err := st.ListEvidence(ctx, "t1", store.EvidenceFilter{SessionID: sess.SessionID, Limit: 100})
		if err != nil || len(got) < 15 {
			t.Fatalf("%s: %d rows, %v", sess.SessionID, len(got), err)
		}
		rows = append(rows, got...)
	}
	for _, e := range rows {
		want[e.Rule] = true
		if e.Class != string(analyzer.ClassHealth) || e.Tier != int(analyzer.TierAdvisory) || e.Integrity || e.CountsTowardRisk() {
			t.Errorf("%s: class %s, tier %d, integrity %v", e.Rule, e.Class, e.Tier, e.Integrity)
		}
	}
	for _, rule := range []string{"scanner_unavailable", "scanner_suspended", "scan_job_failing", "scan_job_unavailable", "sdk_self_check", "sdk_unknown_build",
		"telemetry_gap", "telemetry_dropped", "telemetry_replay", "telemetry_stale", "coverage_regressed",
		"scan_challenge_missed", "scan_challenge_mismatch", "scan_challenge_late", "scan_challenge_declined",
		"attestation_expired", "reattest_failed"} {
		if !want[rule] {
			t.Errorf("the test did not produce %s", rule)
		}
	}
	// Who saw it is recorded: the gateway saw the gaps and judged the challenges, the
	// client said the rest.
	for _, e := range rows {
		gateway := e.Rule == "telemetry_gap" || e.Rule == "scan_challenge_mismatch" || e.Rule == "sdk_unknown_build" ||
			e.Rule == "attestation_expired" || e.Rule == "reattest_failed"
		client := e.Rule == "scanner_unavailable" || e.Rule == "sdk_self_check" || e.Rule == "scan_job_failing"
		if gateway && e.Observer != store.ObserverGateway || client && e.Observer != store.ObserverClient {
			t.Errorf("%s observed by %q", e.Rule, e.Observer)
		}
	}

	if list, _ := st.ListBans(ctx, "t1", 0); len(list) != 0 {
		t.Fatalf("banned on scanner health: %+v", list)
	}
	if props, _ := st.ListBanProposals(ctx, "t1", "", 0); len(props) != 0 {
		t.Fatalf("proposed for a ban on scanner health: %+v", props)
	}
	for _, sess := range sessions {
		if svc.Would(sess) {
			t.Fatalf("the policy would act on %s", sess.SessionID)
		}
		out, err := svc.Consider(ctx, sess)
		if err != nil || out.Ban != nil || out.Proposal != nil || out.Decision.Action != bans.ActionNone {
			t.Fatalf("put before the policy by hand: %+v %v", out, err)
		}
		if r := k.reason(sess.SessionID); r != "" {
			t.Fatalf("%s kicked: %s", sess.SessionID, r)
		}
		if got := n.of(sess.SessionID); got != nil {
			t.Fatalf("%s was sent notices %v", sess.SessionID, got)
		}
	}
	if got, _ := svc.Refused(ctx, "t1", "ines", ""); got != nil {
		t.Fatalf("refused: %+v", got)
	}
	players, err := st.ListPlayers(ctx, "t1", store.PlayerFilter{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	for _, pl := range players {
		if pl.Risk != 0 {
			t.Fatalf("%s has risk %v from scanner health", pl.PlayerHash, pl.Risk)
		}
	}

	// The same harness does act on what the policy is there for: one strong finding
	// about the game process, and the session is banned and ended.
	cheat := session(st, "cheat", "t1", "omar")
	p.HeartbeatFrom(cheat, hb(unsignedRenderer()), analyzer.Link{})
	flush(p)
	if list, _ := st.ListBans(ctx, "t1", 0); len(list) != 1 || list[0].PlayerHash != "omar" {
		t.Fatalf("the control: bans %+v", list)
	}
}

// The session's coverage and what the gateway saw of the connection are kept with its
// telemetry, and a heartbeat that is stale or repeated does not overwrite the counters of
// the last good one.
func TestCoverageIsRecordedWithTheTelemetry(t *testing.T) {
	p, st, _ := newTest(t, Config{})
	sess := session(st, "s1", "t1", "max")
	good := scanner(pb.ScannerState_SCANNER_STATE_RUNNING, 50, &pb.JobCoverage{Job: "modules", RunsCompleted: 7})
	good.Sched = &pb.SchedSummary{WorkerCpuNs: 5e6, Frames: 900}
	good.Scanner.SdkCodeId = []byte("0123456789abcdef0123456789abcdef")
	p.HeartbeatFrom(sess, good, analyzer.Link{Echo: analyzer.EchoFresh, SDKBuild: analyzer.SDKBuildKnown, Asked: 1})
	flush(p)
	tel, err := st.GetTelemetry(t.Context(), "t1", "s1")
	if err != nil || tel.CoverageLevel != "full" || tel.CoverageNote != "" || tel.Frames != 900 {
		t.Fatalf("%+v %v", tel, err)
	}
	var link linkTotals
	if err := json.Unmarshal([]byte(tel.Link), &link); err != nil || link.Scanner != "running" || link.Seq != 50 || link.Asked != 1 || link.SDKBuild != "registered" || len(link.SDK) != 64 || !link.Answers {
		t.Fatalf("link %s: %+v %v", tel.Link, link, err)
	}

	old := scanner(pb.ScannerState_SCANNER_STATE_RUNNING, 3, &pb.JobCoverage{Job: "modules", RunsCompleted: 1})
	old.Sched = &pb.SchedSummary{WorkerCpuNs: 1e6, Frames: 20}
	p.HeartbeatFrom(sess, old, analyzer.Link{Repeated: true, Challenges: []analyzer.ChallengeOutcome{{Result: analyzer.ChallengeMissed}}})
	flush(p)
	tel, _ = st.GetTelemetry(t.Context(), "t1", "s1")
	_ = json.Unmarshal([]byte(tel.Link), &link)
	if tel.Frames != 900 || tel.CoverageLevel != "degraded" || link.Repeated != 1 || link.Missed != 1 || link.Ticks != 50 {
		t.Fatalf("after a repeated heartbeat: %+v, link %+v", tel, link)
	}

	// A client that says nothing about its scanner.
	legacy := session(st, "s2", "t1", "nia")
	p.Heartbeat(legacy, &pb.Heartbeat{Sched: &pb.SchedSummary{WorkerCpuNs: 1e6, Frames: 20}, Coverage: []*pb.JobCoverage{{Job: "modules", RunsCompleted: 3}}})
	flush(p)
	tel, _ = st.GetTelemetry(t.Context(), "t1", "s2")
	if tel.CoverageLevel != "unknown" {
		t.Fatalf("a client that does not report its scanner: coverage %q", tel.CoverageLevel)
	}
	if rows, _ := st.ListEvidence(t.Context(), "t1", store.EvidenceFilter{SessionID: "s2", Limit: 10}); len(rows) != 0 {
		t.Fatalf("an older client got evidence for being older: %+v", rows)
	}
}

// A stale or repeated heartbeat is not a sample of the present: the clock rules do not
// take it as one.
func TestStaleHeartbeatsDoNotFeedTheClockRules(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	p, st, _ := newTest(t, Config{Now: func() time.Time { return now }})
	sess := session(st, "s1", "t1", "max")
	sample := func(elapsed time.Duration, speed float64) *pb.Heartbeat {
		ns := uint64(float64(time.Hour+elapsed) * speed)
		real := uint64(time.Hour + elapsed)
		return &pb.Heartbeat{Time: &pb.TimeSample{QpcNs: ns, TickCountMs: ns / 1e6, InterruptTime_100Ns: real / 100}}
	}
	// A clock running at twice the speed, in heartbeats that are all stale: no clock rule.
	for i := range 12 {
		now = now.Add(15 * time.Second)
		p.HeartbeatFrom(sess, sample(time.Duration(i)*15*time.Second, 2), analyzer.Link{Echo: analyzer.EchoStale, EchoAge: time.Hour})
	}
	flush(p)
	rows, _ := st.ListEvidence(t.Context(), "t1", store.EvidenceFilter{SessionID: "s1", Limit: 50})
	for _, e := range rows {
		if e.Rule != "telemetry_stale" {
			t.Fatalf("a stale heartbeat fed %s", e.Rule)
		}
	}
	// The same samples in current heartbeats do.
	fresh := session(st, "s2", "t1", "nia")
	for i := range 12 {
		now = now.Add(15 * time.Second)
		p.HeartbeatFrom(fresh, sample(time.Duration(i)*15*time.Second, 2), analyzer.Link{Echo: analyzer.EchoFresh})
	}
	flush(p)
	rows, _ = st.ListEvidence(t.Context(), "t1", store.EvidenceFilter{SessionID: "s2", Limit: 50})
	found := false
	for _, e := range rows {
		found = found || e.Rule == "time_source_divergence"
	}
	if !found {
		t.Fatalf("the control did not fire: %+v", rows)
	}
}
