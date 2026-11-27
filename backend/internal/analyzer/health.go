package analyzer

import (
	"fmt"
	"sort"
	"strings"
	"time"

	pb "carthago/backend/gen/carthago/v1"
)

// Everything in this file is about whether the scanner and its telemetry can be relied on.
// None of it says a player cheats: a scanner that cannot run, a late answer or a missing
// heartbeat is missing coverage. Every rule here is of class health in the rule table, so
// it adds nothing to risk and the ban policy never reads it.

// CoverageLevel is how much of what the client scanner is there to see a session's
// heartbeats account for.
type CoverageLevel string

const (
	// CoverageUnknown: the client does not say (an SDK from before it could), or its
	// first passes are still pending.
	CoverageUnknown CoverageLevel = "unknown"
	// CoverageFull: the scanner runs and every job it holds completes passes.
	CoverageFull CoverageLevel = "full"
	// CoverageDegraded: some of it is missing, or something about it is off.
	CoverageDegraded CoverageLevel = "degraded"
	// CoverageNone: the scanner does not run or no job completes a pass.
	CoverageNone CoverageLevel = "none"
)

// Coverage is the level with the reason for it in words.
type Coverage struct {
	Level CoverageLevel
	Note  string
}

// ChallengeResult is how one scan challenge ended, as the gateway judged it.
type ChallengeResult int

const (
	ChallengeOK ChallengeResult = iota
	// ChallengeLate: a correct answer after the deadline.
	ChallengeLate
	// ChallengeMissed: no answer at all.
	ChallengeMissed
	// ChallengeMismatch: an answer that is not what an untouched SDK gives, or that does
	// not agree with the counters in the same heartbeat.
	ChallengeMismatch
	// ChallengeDeclined: the client said it could not do the check.
	ChallengeDeclined
)

// ChallengeOutcome is one judged challenge.
type ChallengeOutcome struct {
	Kind   pb.ScanChallengeKind
	Job    string
	Result ChallengeResult
	Detail string
}

// EchoState says what the gateway made of the server timestamp a heartbeat echoes.
type EchoState int

const (
	// EchoNone: the client sent none (an SDK from before it did), or the gateway did not look.
	EchoNone EchoState = iota
	EchoFresh
	// EchoStale: the heartbeat was made from a state of the session that is too old.
	EchoStale
	// EchoUnknown: not the timestamp of anything the gateway sent in this session.
	EchoUnknown
)

// Link is what the gateway itself established about one heartbeat and the connection it
// arrived on. The frame layer already guarantees that the heartbeat came from the holder
// of the session keys, in order and once; these are the things above it. The zero value
// says nothing.
type Link struct {
	// Missing counts heartbeats the client numbered and the gateway never received,
	// directly before this one.
	Missing uint64
	// Repeated: the heartbeat's number is not above the last one received.
	Repeated bool
	// Ignored counts heartbeats the gateway received and did not analyse since the last
	// analysed one (they arrived faster than negotiated, or the gateway was busy). That is
	// the gateway's doing and is recorded so that nobody reads the gap as the client's.
	Ignored uint64
	Echo    EchoState
	EchoAge time.Duration
	// Challenges judged with this heartbeat, and how many were asked with its
	// acknowledgement.
	Challenges []ChallengeOutcome
	Asked      int
	// SDKBuild: whether the build the client names is one the studio registered.
	SDKBuild SDKBuild
	// Attest is what became of the gateway's request for a new signature by the device
	// key, if this heartbeat settled one. AttestExpired is set on the heartbeat with which
	// the session's attestation ran out and its trust level was lowered.
	Attest        AttestResult
	AttestExpired bool
}

// AttestResult is how a request to the device key ended.
type AttestResult int

const (
	AttestNone AttestResult = iota
	// AttestRenewed: the device key signed the fresh nonce in time.
	AttestRenewed
	// AttestMissed: no answer by the deadline, or one that came after it.
	AttestMissed
	// AttestDeclined: the client said it could not sign.
	AttestDeclined
	// AttestFailed: a signature that is not the device key's over this request.
	AttestFailed
)

// SDKBuild says whether the SDK build a client names is known.
type SDKBuild int

const (
	// SDKBuildUnchecked: the studio registered no build, or the client names none.
	SDKBuildUnchecked SDKBuild = iota
	SDKBuildKnown
	SDKBuildUnknown
)

type jobSeen struct{ completed, failed uint64 }

type healthState struct {
	said        bool // the client reported its scanner at least once
	ticks       uint64
	ticksAt     time.Time
	ticksStuck  int
	jobs        map[string]jobSeen
	challenges  int // judged in this session
	badAnswers  int // late, missed, wrong or declined
	lastLevel   CoverageLevel
	unknownSDK  bool
	selfChanged bool
	clock       *clockPoint
	clockBack   int
}

// maxTrackedJobs bounds the per-job state a client can make the gateway keep.
const maxTrackedJobs = 64

func health(rule string, sev Severity, subject, summary string) Evidence {
	return Evidence{Rule: rule, Severity: sev, Score: 0.3, Summary: summary, Subject: subject}
}

// SelfChanged records that the SDK reported its own code changed, for the coverage note.
func (st *ClientState) SelfChanged() { st.health.selfChanged = true }

// Health evaluates the scanner's own report and what the gateway saw of the connection.
// It returns evidence of class health and the session's coverage as of this heartbeat.
func (c Config) Health(st *ClientState, hb *pb.Heartbeat, link Link, now time.Time) ([]Evidence, Coverage) {
	h := &st.health
	var out []Evidence
	var notes []string
	level := CoverageFull
	lower := func(to CoverageLevel, note string) {
		if rank(to) > rank(level) {
			level = to
		}
		if note != "" {
			notes = append(notes, note)
		}
	}

	if link.Missing > 0 {
		out = append(out, health("telemetry_gap", SeverityLow, "",
			fmt.Sprintf("%d heartbeat(s) the client numbered never arrived; what they reported is unknown", link.Missing)))
		lower(CoverageDegraded, "heartbeats missing")
	}
	if link.Attest == AttestFailed {
		out = append(out, health("reattest_failed", SeverityLow, "",
			"asked to sign a fresh request, the client sent a signature that is not the session's device key's; whoever answered does not hold that key"))
	}
	if link.AttestExpired {
		out = append(out, health("attestation_expired", SeverityInfo, "",
			"the device key did not answer the gateway again in time; the session's trust level is capped at 1 until it does"))
	}
	if link.Ignored > 0 {
		out = append(out, health("telemetry_dropped", SeverityInfo, "",
			fmt.Sprintf("the gateway did not analyse %d heartbeat(s): they arrived faster than negotiated or the gateway was busy", link.Ignored)))
	}
	if link.Repeated {
		out = append(out, health("telemetry_replay", SeverityLow, "",
			"a heartbeat whose number is not above the previous one; its counters are not used for coverage"))
		lower(CoverageDegraded, "a heartbeat was repeated")
	}
	switch link.Echo {
	case EchoStale:
		out = append(out, health("telemetry_stale", SeverityLow, "",
			fmt.Sprintf("a heartbeat made from a state of the session %s old; a suspended game or a slow connection does this", link.EchoAge.Round(time.Second))))
		lower(CoverageDegraded, "a heartbeat was stale")
	case EchoUnknown:
		out = append(out, health("telemetry_stale", SeverityLow, "",
			"a heartbeat that answers a server message the gateway did not send in this session"))
		lower(CoverageDegraded, "a heartbeat answered an unknown server message")
	}
	if link.Repeated || link.Echo == EchoStale || link.Echo == EchoUnknown {
		// Such a heartbeat says nothing new about the scanner: the level stays lowered and
		// the counters remembered from the last good one stand.
		return out, c.finish(h, level, notes)
	}

	// The clock rules start their comparison again when a client clock goes back
	// (heartbeat.go). That is right for a wrapped counter, and it must not be silent: a
	// clock that keeps going back never completes a window and is never compared.
	if t := hb.Time; t != nil && t.QpcNs != 0 && t.InterruptTime_100Ns != 0 {
		p := &clockPoint{server: now, qpcNs: t.QpcNs, tickMs: t.TickCountMs, intr: t.InterruptTime_100Ns}
		if h.clock != nil && backwards(h.clock, p) {
			h.clockBack++
			out = append(out, health("clock_restarted", SeverityInfo, "",
				"a client clock went back, so the clock comparison started again; a wrapped counter does this, and so does a clock that is being set"))
		}
		h.clock = p
	}
	if h.clockBack > 1 {
		notes = append(notes, fmt.Sprintf("client clocks went back %d times: the clock rules could not compare across them", h.clockBack))
	}

	sc := hb.Scanner
	switch {
	case sc == nil || pb.ScannerState(sc.State) == pb.ScannerState_SCANNER_STATE_UNSPECIFIED: // #nosec G115 -- the wire carries this enum as a uint32; a value outside the enum matches none of the cases
		if h.said {
			out = append(out, health("coverage_regressed", SeverityLow, "status",
				"the client stopped reporting the state of its scanner"))
			lower(CoverageDegraded, "the scanner's state is no longer reported")
		} else {
			lower(CoverageUnknown, "the client does not report its scanner (an SDK from before it could)")
		}
		return out, c.finish(h, level, notes)
	case pb.ScannerState(sc.State) == pb.ScannerState_SCANNER_STATE_UNAVAILABLE: // #nosec G115 -- the wire carries this enum as a uint32; a value outside the enum matches none of the cases
		h.said = true
		out = append(out, health("scanner_unavailable", SeverityLow, "",
			"the scanner could not be started on this PC, so nothing was scanned; this is missing coverage and says nothing about the player"))
		lower(CoverageNone, "the scanner could not be started")
		return out, c.finish(h, level, notes)
	}
	h.said = true

	if sc.WorkerSuspended > 0 {
		out = append(out, health("scanner_suspended", SeverityLow, "",
			fmt.Sprintf("the scan worker thread is suspended (count %d); a debugger, a crash handler and security software do this too", sc.WorkerSuspended)))
		lower(CoverageDegraded, "the scan worker is suspended")
	}
	// The worker's loop turns at least every 50 ms whatever the game does, so a counter
	// that stands still across heartbeats is a worker that does not run.
	if !h.ticksAt.IsZero() && sc.WorkerTicks == h.ticks {
		h.ticksStuck++
		if h.ticksStuck >= 2 && now.Sub(h.ticksAt) >= minStall {
			out = append(out, health("scanner_stalled", SeverityLow, "ticks",
				fmt.Sprintf("the scan worker has not run for %s", now.Sub(h.ticksAt).Round(time.Second))))
			lower(CoverageNone, "the scan worker does not run")
		}
	} else {
		if !h.ticksAt.IsZero() && sc.WorkerTicks < h.ticks {
			out = append(out, health("coverage_regressed", SeverityLow, "ticks", "the scan worker's counter went back"))
			lower(CoverageDegraded, "a scanner counter went back")
		}
		h.ticks, h.ticksAt, h.ticksStuck = sc.WorkerTicks, now, 0
	}

	var blind, pending []string
	covering := 0
	for _, j := range hb.Coverage {
		prev, known := h.jobs[j.Job]
		if known && (j.RunsCompleted < prev.completed || j.RunsFailed < prev.failed) {
			out = append(out, health("coverage_regressed", SeverityLow, j.Job,
				fmt.Sprintf("job %s reports fewer passes than before", j.Job)))
			lower(CoverageDegraded, "a scanner counter went back")
		}
		failing := known && j.RunsFailed > prev.failed && j.RunsCompleted == prev.completed
		switch {
		case j.Unavailable:
			out = append(out, health("scan_job_unavailable", SeverityInfo, j.Job,
				fmt.Sprintf("job %s cannot work on this PC (%s): no coverage from it", j.Job, failName(j.LastFail))))
			blind = append(blind, j.Job)
		case j.Quarantined:
			blind = append(blind, j.Job)
		case failing || (j.RunsCompleted < c.CoverageMinRuns && j.RunsFailed > 0):
			out = append(out, health("scan_job_failing", SeverityLow, j.Job,
				fmt.Sprintf("job %s ends its passes without having observed (%s, %d failed, %d completed)", j.Job, failName(j.LastFail), j.RunsFailed, j.RunsCompleted)))
			blind = append(blind, j.Job)
		case j.RunsCompleted < c.CoverageMinRuns:
			pending = append(pending, j.Job)
		default:
			covering++
		}
		if j.Panics > 0 && (!known || j.Panics > 0 && j.RunsFailed+j.RunsCompleted == prev.completed+prev.failed) {
			out = append(out, health("scan_job_failing", SeverityLow, j.Job+"|panic", fmt.Sprintf("job %s crashed %d time(s)", j.Job, j.Panics)))
		}
		if known || len(h.jobs) < maxTrackedJobs {
			if h.jobs == nil {
				h.jobs = map[string]jobSeen{}
			}
			h.jobs[j.Job] = jobSeen{j.RunsCompleted, j.RunsFailed}
		}
	}
	unreported := 0
	if n := int(sc.Jobs); n > len(hb.Coverage) {
		unreported = n - len(hb.Coverage)
	}
	sort.Strings(blind)
	switch {
	case len(blind) > 0 && covering == 0:
		lower(CoverageNone, "no job observes: "+strings.Join(blind, ", "))
	case len(blind) > 0:
		lower(CoverageDegraded, "no coverage from: "+strings.Join(blind, ", "))
	case unreported > 0:
		lower(CoverageDegraded, fmt.Sprintf("%d job(s) not reported", unreported))
	case covering == 0:
		lower(CoverageUnknown, "first passes pending")
	case len(pending) > 0:
		lower(CoverageDegraded, fmt.Sprintf("first pass pending for %d job(s)", len(pending)))
	}

	for _, o := range link.Challenges {
		h.challenges++
		what := "a check of the SDK's own code"
		if o.Kind == pb.ScanChallengeKind_SCAN_CHALLENGE_KIND_RUN_JOB {
			what = "a pass of job " + o.Job
		}
		switch o.Result {
		case ChallengeOK:
			continue
		case ChallengeLate:
			out = append(out, health("scan_challenge_late", SeverityInfo, "", "the gateway asked for "+what+" and the answer came after the deadline"))
		case ChallengeMissed:
			out = append(out, health("scan_challenge_missed", SeverityLow, "", "the gateway asked for "+what+" and no answer came"))
		case ChallengeMismatch:
			out = append(out, health("scan_challenge_mismatch", SeverityLow, "",
				"the gateway asked for "+what+" and the answer is not the expected one ("+o.Detail+"); a signal for a reviewer and never proof"))
		case ChallengeDeclined:
			out = append(out, health("scan_challenge_declined", SeverityInfo, o.Job, "the gateway asked for "+what+" and the client could not do it ("+o.Detail+")"))
		}
		h.badAnswers++
	}
	switch link.SDKBuild {
	case SDKBuildUnknown:
		h.unknownSDK = true
		out = append(out, health("sdk_unknown_build", SeverityInfo, "",
			"the client's SDK is not a build the studio registered, so its code cannot be checked against a reference"))
	case SDKBuildKnown:
		h.unknownSDK = false
	}
	return out, c.finish(h, level, notes)
}

// finish adds what stays true for the rest of the session and records the level.
func (c Config) finish(h *healthState, level CoverageLevel, notes []string) Coverage {
	if h.badAnswers > 0 {
		if rank(level) < rank(CoverageDegraded) && level != CoverageUnknown {
			level = CoverageDegraded
		}
		notes = append(notes, fmt.Sprintf("%d of %d scan challenges not answered as expected", h.badAnswers, h.challenges))
	}
	if h.selfChanged {
		if rank(level) < rank(CoverageDegraded) && level != CoverageUnknown {
			level = CoverageDegraded
		}
		notes = append(notes, "the SDK reported its own code changed")
	}
	if h.unknownSDK {
		notes = append(notes, "unregistered SDK build")
	}
	h.lastLevel = level
	return Coverage{Level: level, Note: strings.Join(notes, "; ")}
}

// rank orders the levels from best to worst. Unknown is not better or worse than full; it
// replaces it and gives way to degraded and none.
func rank(l CoverageLevel) int {
	switch l {
	case CoverageFull:
		return 0
	case CoverageUnknown:
		return 1
	case CoverageDegraded:
		return 2
	}
	return 3
}

func failName(f uint32) string {
	switch pb.ScanFail(f) { // #nosec G115 -- the wire carries this enum as a uint32; a value outside the enum matches none of the cases
	case pb.ScanFail_SCAN_FAIL_UNAVAILABLE:
		return "not available on this system"
	case pb.ScanFail_SCAN_FAIL_DENIED:
		return "the system refused access"
	case pb.ScanFail_SCAN_FAIL_READ:
		return "a read failed"
	case pb.ScanFail_SCAN_FAIL_INTERNAL:
		return "an internal error"
	}
	return "no reason given"
}
