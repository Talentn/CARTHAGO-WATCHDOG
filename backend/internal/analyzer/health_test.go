package analyzer

import (
	"strings"
	"testing"
	"time"

	pb "carthago/backend/gen/carthago/v1"
)

func running(ticks uint64, jobs ...*pb.JobCoverage) *pb.Heartbeat {
	return &pb.Heartbeat{Seq: 1, Scanner: &pb.ScannerStatus{State: uint32(pb.ScannerState_SCANNER_STATE_RUNNING), WorkerTicks: ticks, Jobs: uint32(len(jobs))}, Coverage: jobs}
}

func job(name string, completed, failed uint64) *pb.JobCoverage {
	return &pb.JobCoverage{Job: name, RunsCompleted: completed, RunsFailed: failed}
}

func rulesOf(evs []Evidence) string {
	var r []string
	for _, e := range evs {
		r = append(r, e.Rule)
	}
	return strings.Join(r, ",")
}

// Every piece of evidence the health rules can give is advice about the scanner: it adds
// nothing to a player's risk and can never count toward a ban, whatever it says.
func assertHealthOnly(t *testing.T, evs []Evidence) {
	t.Helper()
	for _, e := range evs {
		info := InfoOf(e.Rule)
		if info.Class != ClassHealth || info.Tier != TierAdvisory || e.Tier() != TierAdvisory {
			t.Errorf("%s: class %s, tier %s, evidence tier %s; want health and advisory", e.Rule, info.Class, info.Tier, e.Tier())
		}
		if info.Class.Enforceable() || info.Class.Risk() || e.Integrity {
			t.Errorf("%s can reach enforcement or risk", e.Rule)
		}
		if e.Notice != pb.EnforcementCategory_ENFORCEMENT_CATEGORY_UNSPECIFIED {
			t.Errorf("%s tells the player", e.Rule)
		}
	}
}

func TestCoverageOfAnHonestClient(t *testing.T) {
	c := Defaults()
	var st ClientState
	t0 := time.Unix(1_800_000_000, 0)
	evs, cov := c.Health(&st, running(10, job("modules", 0, 0), job("memory", 0, 0)), Link{}, t0)
	if len(evs) != 0 || cov.Level != CoverageUnknown || cov.Note != "first passes pending" {
		t.Fatalf("before the first pass: %s, %+v", rulesOf(evs), cov)
	}
	evs, cov = c.Health(&st, running(400, job("modules", 1, 0), job("memory", 0, 0)), Link{}, t0.Add(15*time.Second))
	if len(evs) != 0 || cov.Level != CoverageDegraded {
		t.Fatalf("one job still pending: %s, %+v", rulesOf(evs), cov)
	}
	for i := 2; i < 40; i++ {
		evs, cov = c.Health(&st, running(uint64(400*i), job("modules", uint64(i), 0), job("memory", uint64(i), 0)),
			Link{Echo: EchoFresh, EchoAge: 15 * time.Second, SDKBuild: SDKBuildKnown, Challenges: []ChallengeOutcome{{Kind: pb.ScanChallengeKind_SCAN_CHALLENGE_KIND_SELF_CODE}}},
			t0.Add(time.Duration(i)*15*time.Second))
		if len(evs) != 0 || cov.Level != CoverageFull || cov.Note != "" {
			t.Fatalf("heartbeat %d: %s, %+v", i, rulesOf(evs), cov)
		}
	}
}

// A client from before the scanner reported its state is not called clean: what its
// scanner sees is unknown.
func TestAClientThatSaysNothingIsUnknownNotClean(t *testing.T) {
	c := Defaults()
	var st ClientState
	evs, cov := c.Health(&st, &pb.Heartbeat{Coverage: []*pb.JobCoverage{job("modules", 9, 0)}}, Link{}, time.Unix(1_800_000_000, 0))
	if len(evs) != 0 || cov.Level != CoverageUnknown {
		t.Fatalf("%s, %+v", rulesOf(evs), cov)
	}
	// One that did report and stops is something else.
	st = ClientState{}
	c.Health(&st, running(10, job("modules", 1, 0)), Link{}, time.Unix(1_800_000_000, 0))
	evs, cov = c.Health(&st, &pb.Heartbeat{Seq: 2}, Link{}, time.Unix(1_800_000_015, 0))
	if rulesOf(evs) != "coverage_regressed" || cov.Level != CoverageDegraded {
		t.Fatalf("status withdrawn: %s, %+v", rulesOf(evs), cov)
	}
	assertHealthOnly(t, evs)
}

func TestScannerProblemsAreCoverageNotGuilt(t *testing.T) {
	c := Defaults()
	t0 := time.Unix(1_800_000_000, 0)
	unavailable := &pb.JobCoverage{Job: "handles", RunsFailed: 3, Unavailable: true, LastFail: uint32(pb.ScanFail_SCAN_FAIL_UNAVAILABLE)}
	for name, tc := range map[string]struct {
		beats []*pb.Heartbeat
		links []Link
		rules string
		level CoverageLevel
		note  string
	}{
		"scanner could not start": {
			beats: []*pb.Heartbeat{{Seq: 1, Scanner: &pb.ScannerStatus{State: uint32(pb.ScannerState_SCANNER_STATE_UNAVAILABLE)}}},
			rules: "scanner_unavailable", level: CoverageNone, note: "could not be started"},
		"one job cannot work here": {
			beats: []*pb.Heartbeat{running(10, job("modules", 4, 0), unavailable)},
			rules: "scan_job_unavailable", level: CoverageDegraded, note: "no coverage from: handles"},
		"no job observes": {
			beats: []*pb.Heartbeat{running(10, &pb.JobCoverage{Job: "modules", RunsFailed: 5, LastFail: uint32(pb.ScanFail_SCAN_FAIL_DENIED)}, unavailable)},
			rules: "scan_job_failing,scan_job_unavailable", level: CoverageNone, note: "no job observes"},
		"a job that worked starts failing": {
			beats: []*pb.Heartbeat{running(10, job("modules", 4, 0), job("memory", 4, 0)), running(20, job("modules", 5, 0), job("memory", 4, 2))},
			rules: "scan_job_failing", level: CoverageDegraded, note: "no coverage from: memory"},
		"quarantined job": {
			beats: []*pb.Heartbeat{running(10, job("modules", 4, 0), &pb.JobCoverage{Job: "memory", RunsCompleted: 2, Quarantined: true})},
			level: CoverageDegraded, note: "no coverage from: memory"},
		"jobs the scheduler holds are not all reported": {
			beats: []*pb.Heartbeat{{Seq: 1, Scanner: &pb.ScannerStatus{State: uint32(pb.ScannerState_SCANNER_STATE_RUNNING), WorkerTicks: 5, Jobs: 6}, Coverage: []*pb.JobCoverage{job("modules", 4, 0)}}},
			level: CoverageDegraded, note: "5 job(s) not reported"},
		"worker suspended": {
			beats: []*pb.Heartbeat{{Seq: 1, Scanner: &pb.ScannerStatus{State: uint32(pb.ScannerState_SCANNER_STATE_RUNNING), WorkerTicks: 5, Jobs: 1, WorkerSuspended: 1}, Coverage: []*pb.JobCoverage{job("modules", 4, 0)}}},
			rules: "scanner_suspended", level: CoverageDegraded, note: "suspended"},
		"worker not turning": {
			beats: []*pb.Heartbeat{running(10, job("modules", 4, 0)), running(10, job("modules", 4, 0)), running(10, job("modules", 4, 0))},
			rules: "scanner_stalled", level: CoverageNone, note: "does not run"},
		"a counter went back": {
			beats: []*pb.Heartbeat{running(10, job("modules", 4, 0)), running(20, job("modules", 2, 0))},
			rules: "coverage_regressed", level: CoverageDegraded, note: "went back"},
		"heartbeats missing": {
			beats: []*pb.Heartbeat{running(10, job("modules", 4, 0))}, links: []Link{{Missing: 3}},
			rules: "telemetry_gap", level: CoverageDegraded, note: "heartbeats missing"},
		"heartbeat repeated": {
			beats: []*pb.Heartbeat{running(10, job("modules", 4, 0))}, links: []Link{{Repeated: true}},
			rules: "telemetry_replay", level: CoverageDegraded, note: "repeated"},
		"heartbeat stale": {
			beats: []*pb.Heartbeat{running(10, job("modules", 4, 0))}, links: []Link{{Echo: EchoStale, EchoAge: 5 * time.Minute}},
			rules: "telemetry_stale", level: CoverageDegraded, note: "stale"},
		"heartbeat answers nothing the gateway sent": {
			beats: []*pb.Heartbeat{running(10, job("modules", 4, 0))}, links: []Link{{Echo: EchoUnknown}},
			rules: "telemetry_stale", level: CoverageDegraded, note: "unknown server message"},
		"the gateway ignored heartbeats": {
			beats: []*pb.Heartbeat{running(10, job("modules", 4, 0))}, links: []Link{{Ignored: 7}},
			rules: "telemetry_dropped", level: CoverageFull},
		"challenge missed": {
			beats: []*pb.Heartbeat{running(10, job("modules", 4, 0))}, links: []Link{{Challenges: []ChallengeOutcome{{Kind: pb.ScanChallengeKind_SCAN_CHALLENGE_KIND_RUN_JOB, Job: "modules", Result: ChallengeMissed}}}},
			rules: "scan_challenge_missed", level: CoverageDegraded, note: "1 of 1 scan challenges"},
		"challenge answered wrongly": {
			beats: []*pb.Heartbeat{running(10, job("modules", 4, 0))}, links: []Link{{Challenges: []ChallengeOutcome{{Kind: pb.ScanChallengeKind_SCAN_CHALLENGE_KIND_SELF_CODE, Result: ChallengeMismatch, Detail: "digest"}, {}}}},
			rules: "scan_challenge_mismatch", level: CoverageDegraded, note: "1 of 2 scan challenges"},
		"challenge late and declined": {
			beats: []*pb.Heartbeat{running(10, job("modules", 4, 0))}, links: []Link{{Challenges: []ChallengeOutcome{{Result: ChallengeLate}, {Result: ChallengeDeclined, Detail: "x"}}}},
			rules: "scan_challenge_late,scan_challenge_declined", level: CoverageDegraded, note: "2 of 2"},
		"unregistered SDK build": {
			beats: []*pb.Heartbeat{running(10, job("modules", 4, 0))}, links: []Link{{SDKBuild: SDKBuildUnknown}},
			rules: "sdk_unknown_build", level: CoverageFull, note: "unregistered SDK build"},
	} {
		t.Run(name, func(t *testing.T) {
			var st ClientState
			var evs []Evidence
			var cov Coverage
			for i, hb := range tc.beats {
				var link Link
				if i < len(tc.links) {
					link = tc.links[i]
				}
				evs, cov = c.Health(&st, hb, link, t0.Add(time.Duration(i)*15*time.Second))
			}
			if rulesOf(evs) != tc.rules || cov.Level != tc.level || !strings.Contains(cov.Note, tc.note) {
				t.Fatalf("got %q, %s, %q; want %q, %s, note with %q", rulesOf(evs), cov.Level, cov.Note, tc.rules, tc.level, tc.note)
			}
			assertHealthOnly(t, evs)
		})
	}
}

// A failed challenge stays with the session: the next clean heartbeat does not put the
// coverage back to full.
func TestAFailedChallengeStaysWithTheSession(t *testing.T) {
	c := Defaults()
	var st ClientState
	t0 := time.Unix(1_800_000_000, 0)
	c.Health(&st, running(10, job("modules", 4, 0)), Link{Challenges: []ChallengeOutcome{{Result: ChallengeMissed}}}, t0)
	evs, cov := c.Health(&st, running(400, job("modules", 5, 0)), Link{Challenges: []ChallengeOutcome{{}}}, t0.Add(15*time.Second))
	if len(evs) != 0 || cov.Level != CoverageDegraded || !strings.Contains(cov.Note, "1 of 2 scan challenges") {
		t.Fatalf("%s, %+v", rulesOf(evs), cov)
	}
}

// A stale or repeated heartbeat does not move the counters the next good one is compared with.
func TestAStaleHeartbeatDoesNotMoveTheCounters(t *testing.T) {
	c := Defaults()
	var st ClientState
	t0 := time.Unix(1_800_000_000, 0)
	c.Health(&st, running(100, job("modules", 5, 0)), Link{}, t0)
	// A replay of an older heartbeat, with lower counters.
	evs, _ := c.Health(&st, running(10, job("modules", 1, 0)), Link{Repeated: true}, t0.Add(15*time.Second))
	if rulesOf(evs) != "telemetry_replay" {
		t.Fatalf("replay: %s", rulesOf(evs))
	}
	evs, cov := c.Health(&st, running(500, job("modules", 6, 0)), Link{}, t0.Add(30*time.Second))
	if len(evs) != 0 || cov.Level != CoverageFull {
		t.Fatalf("after the replay: %s, %+v", rulesOf(evs), cov)
	}
}

// The clock rules restart their comparison when a client clock goes back. That is no
// longer silent.
func TestAClockThatGoesBackIsRecorded(t *testing.T) {
	c := Defaults()
	var st ClientState
	t0 := time.Unix(1_800_000_000, 0)
	at := func(ns uint64) *pb.Heartbeat {
		hb := running(ns, job("modules", ns, 0))
		hb.Time = &pb.TimeSample{QpcNs: ns, TickCountMs: ns / 1e6, InterruptTime_100Ns: ns / 100}
		return hb
	}
	if evs, _ := c.Health(&st, at(50e9), Link{}, t0); len(evs) != 0 {
		t.Fatalf("first sample: %s", rulesOf(evs))
	}
	if evs, _ := c.Health(&st, at(65e9), Link{}, t0.Add(15*time.Second)); len(evs) != 0 {
		t.Fatalf("forward: %s", rulesOf(evs))
	}
	evs, _ := c.Health(&st, at(66e9-60e9), Link{}, t0.Add(30*time.Second))
	if !strings.Contains(rulesOf(evs), "clock_restarted") {
		t.Fatalf("back: %s", rulesOf(evs))
	}
	assertHealthOnly(t, evs)
	evs, cov := c.Health(&st, at(1e9), Link{}, t0.Add(45*time.Second))
	if !strings.Contains(rulesOf(evs), "clock_restarted") || !strings.Contains(cov.Note, "client clocks went back 2 times") {
		t.Fatalf("back again: %s, %+v", rulesOf(evs), cov)
	}
}

// What the SDK says about its own code is a note about the scanner.
func TestSelfCheckFindingIsAdvice(t *testing.T) {
	c := Defaults()
	for kind, word := range map[pb.SelfCheckKind]string{pb.SelfCheckKind_SELF_CHECK_KIND_CODE: "code", pb.SelfCheckKind_SELF_CHECK_KIND_EXPORTS: "export table"} {
		e, ok := c.ClassifyFinding(uint32(pb.FindingCode_FINDING_CODE_SELF_CHECK), 0x7ff612345678, uint64(kind), "")
		if !ok || e.Rule != "sdk_self_check" || !strings.Contains(e.Summary, word) || !strings.Contains(e.Summary, "never proof") {
			t.Fatalf("%v: %+v %v", kind, e, ok)
		}
		assertHealthOnly(t, []Evidence{e})
	}
}

// The table lists every health rule as advice, so none can be raised by a slip elsewhere.
func TestHealthRulesAreAdviceInTheTable(t *testing.T) {
	for _, rule := range []string{
		"scanner_stalled", "scan_quarantined", "scan_coverage", "evidence_flood", "scanner_unavailable", "scanner_suspended", "scan_job_unavailable",
		"scan_job_failing", "coverage_regressed", "telemetry_gap", "telemetry_dropped", "telemetry_replay", "telemetry_stale", "clock_restarted",
		"scan_challenge_late", "scan_challenge_missed", "scan_challenge_mismatch", "scan_challenge_declined", "sdk_self_check", "sdk_unknown_build",
		"attestation_expired", "reattest_failed",
	} {
		info, ok := ruleTable[rule]
		if !ok || info.Class != ClassHealth || info.Tier != TierAdvisory {
			t.Errorf("%s: %+v, listed %v", rule, info, ok)
		}
	}
	for rule, info := range ruleTable {
		if info.Mechanism == MechScanner || info.Mechanism == MechTelem || info.Mechanism == MechAttest {
			if info.Class != ClassHealth || info.Tier != TierAdvisory {
				t.Errorf("%s is about the scanner or the telemetry and is %s, %s", rule, info.Class, info.Tier)
			}
		}
	}
}
