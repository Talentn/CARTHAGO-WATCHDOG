package gateway

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"time"

	pb "carthago/backend/gen/carthago/v1"
	"carthago/backend/internal/analyzer"
	"carthago/backend/internal/sdkref"
	"carthago/backend/internal/store"
)

// This file is what the gateway establishes about a session's heartbeats above the frame
// layer: that none is missing, that each was made from a recent state of the session, and
// that the scan worker answers what the gateway asks it.
//
// A scan challenge is data: a kind, a nonce and what to look at. The client never runs
// anything the gateway sends. A challenge reaches the client inside the session's
// encrypted channel, so it comes from the gateway; an answer is tied to its challenge by
// the nonce, so an earlier answer cannot be given again.
//
// What it is worth: switching the scanner off, or leaving its code changed, now takes
// answering these too. A cheat with the privilege of the game can do that, by answering
// from an untouched copy of the SDK or by letting the worker run and hiding from it. So a
// wrong, late or missing answer is recorded as a signal about coverage for a reviewer and
// never counts toward a ban (analyzer: class health).

// SDKBuilds is where the gateway reads the SDK builds a studio registered.
type SDKBuilds interface {
	SDKBuild(ctx context.Context, tenant, codeID string) (*store.SDKBuild, error)
	ListSDKBuilds(ctx context.Context, tenant string) ([]store.SDKBuild, error)
}

const (
	// maxPendingChallenges bounds the unanswered challenges of one session.
	maxPendingChallenges = 2
	maxHeartbeatAnswers  = 16
	maxAnswerDigest      = 64
	maxTrackedJobs       = 64
	// maxCachedBuilds bounds the decoded SDK builds the gateway keeps in memory.
	maxCachedBuilds = 16
	// staleSlack is added to the longer of three heartbeat intervals and the heartbeat
	// timeout: older than that, the state a heartbeat was made from is too old to stand
	// for the present. A client that is merely silent for that long has been ended by the
	// timeout, so what remains is a heartbeat that was held back or sent again.
	staleSlack = 10 * time.Second
)

type pendingChallenge struct {
	c          *pb.ScanChallenge
	sent       time.Time
	deadline   time.Duration
	runsBefore uint64 // RUN_JOB: completed passes of the job when the challenge was made
	want       []byte // SELF_CODE: what an untouched SDK answers
}

// linkState belongs to one connection and is used by its serve loop only.
type linkState struct {
	g        *Gateway
	tenant   string
	interval time.Duration

	numbered bool
	lastSeq  uint64
	missing  uint64
	ignored  uint64

	pending []pendingChallenge
	nextID  uint64
	nextAt  time.Time
	// The build the client named and whether the studio registered it.
	codeID string
	ref    *sdkref.Ref
	build  analyzer.SDKBuild
	runs   map[string]uint64
}

func (g *Gateway) newLink(tenant string, now time.Time) *linkState {
	every := g.cfg.ScanChallengeEvery
	return &linkState{g: g, tenant: tenant, interval: g.cfg.HeartbeatInterval, nextAt: now.Add(min(every, g.cfg.HeartbeatInterval)), runs: map[string]uint64{}}
}

// received notes the number of every heartbeat that arrives, analysed or not. repeated
// is true for one whose number is not above the last.
func (l *linkState) received(hb *pb.Heartbeat) (repeated bool) {
	switch {
	case hb.Seq == 0:
		// A client that numbered its heartbeats does not stop.
		return l.numbered
	case hb.Seq <= l.lastSeq:
		return true
	}
	l.numbered = true
	l.missing += hb.Seq - l.lastSeq - 1
	l.lastSeq = hb.Seq
	return false
}

// observe judges one heartbeat that is about to be analysed and, when it is time, puts a
// new challenge in ack.
func (l *linkState) observe(ctx context.Context, sc *sealedConn, hb *pb.Heartbeat, repeated bool, ack *pb.HeartbeatAck, now time.Time) analyzer.Link {
	link := analyzer.Link{Missing: l.missing, Repeated: repeated, Ignored: l.ignored}
	l.missing, l.ignored = 0, 0

	switch echo := hb.EchoServerTsMs; {
	case echo == 0 && hb.Seq == 0:
	case echo < sc.firstSentMS || echo > sc.lastSentMS:
		link.Echo = analyzer.EchoUnknown
	default:
		link.Echo, link.EchoAge = analyzer.EchoFresh, now.Sub(time.UnixMilli(int64(echo))) // #nosec G115 -- echo was checked above to lie between two times this gateway sent
		if link.EchoAge > max(3*l.interval, l.g.cfg.HeartbeatTimeout)+staleSlack {
			link.Echo = analyzer.EchoStale
		}
	}
	usable := !repeated && link.Echo != analyzer.EchoStale && link.Echo != analyzer.EchoUnknown

	if usable {
		l.judge(hb, &link, now)
	}
	// Whatever this heartbeat was, a challenge nobody answered in time is missed.
	keep := l.pending[:0]
	for _, p := range l.pending {
		if now.Sub(p.sent) > p.deadline+3*l.interval {
			link.Challenges = append(link.Challenges, analyzer.ChallengeOutcome{Kind: pb.ScanChallengeKind(p.c.Kind), Job: p.c.Job, Result: analyzer.ChallengeMissed}) // #nosec G115 -- the wire carries this enum as a uint32; a value outside the enum matches none of the cases
			continue
		}
		keep = append(keep, p)
	}
	l.pending = keep
	if !usable {
		return link
	}
	for _, j := range hb.Coverage {
		if _, known := l.runs[j.Job]; known || len(l.runs) < maxTrackedJobs {
			l.runs[j.Job] = j.RunsCompleted
		}
	}
	s := hb.Scanner
	if s == nil || pb.ScannerState(s.State) != pb.ScannerState_SCANNER_STATE_RUNNING { // #nosec G115 -- the wire carries this enum as a uint32; a value outside the enum matches none of the cases
		return link
	}
	l.lookup(ctx, s.SdkCodeId)
	link.SDKBuild = l.build
	if s.AnswersChallenges && l.g.cfg.ScanChallengeEvery > 0 && !now.Before(l.nextAt) && len(l.pending) < maxPendingChallenges {
		if p, ok := l.make(hb, now); ok {
			l.pending = append(l.pending, p)
			l.nextAt = now.Add(l.g.cfg.ScanChallengeEvery)
			ack.Challenge = p.c
			link.Asked = 1
		}
	}
	return link
}

// judge matches the heartbeat's answers with the challenges that are open.
func (l *linkState) judge(hb *pb.Heartbeat, link *analyzer.Link, now time.Time) {
	for _, a := range hb.Answers {
		at := -1
		for i := range l.pending {
			if l.pending[i].c.Id == a.Id {
				at = i
			}
		}
		if at < 0 {
			// To a challenge that was never made, was answered already or was given up on.
			link.Challenges = append(link.Challenges, analyzer.ChallengeOutcome{Result: analyzer.ChallengeMismatch, Detail: "an answer to no open challenge"})
			continue
		}
		p := l.pending[at]
		l.pending = append(l.pending[:at], l.pending[at+1:]...)
		o := analyzer.ChallengeOutcome{Kind: pb.ScanChallengeKind(p.c.Kind), Job: p.c.Job} // #nosec G115 -- the wire carries this enum as a uint32; a value outside the enum matches none of the cases
		switch status := pb.ScanAnswerStatus(a.Status); {                                  // #nosec G115 -- the wire carries this enum as a uint32; a value outside the enum matches none of the cases
		case status != pb.ScanAnswerStatus_SCAN_ANSWER_STATUS_OK:
			o.Result, o.Detail = analyzer.ChallengeDeclined, answerStatusName(status)
		case o.Kind == pb.ScanChallengeKind_SCAN_CHALLENGE_KIND_SELF_CODE:
			if !hmac.Equal(a.Digest, p.want) {
				o.Result, o.Detail = analyzer.ChallengeMismatch, "the digest of the SDK's code differs from the registered build's"
			}
		default:
			reported, listed := uint64(0), false
			for _, j := range hb.Coverage {
				if j.Job == p.c.Job {
					reported, listed = j.RunsCompleted, true
				}
			}
			switch {
			case !hmac.Equal(a.Digest, sdkref.RunJobAnswer(p.c.Nonce, p.c.Id, p.c.Job, a.RunsCompleted)):
				o.Result, o.Detail = analyzer.ChallengeMismatch, "the answer is not made under this challenge's nonce"
			case a.RunsCompleted <= p.runsBefore:
				o.Result, o.Detail = analyzer.ChallengeMismatch, "no new pass was completed"
			case !listed || reported < a.RunsCompleted:
				o.Result, o.Detail = analyzer.ChallengeMismatch, "the answer does not agree with the pass counts in the same heartbeat"
			}
		}
		// An answer travels in the next heartbeat after the worker made it.
		if o.Result == analyzer.ChallengeOK && now.Sub(p.sent) > p.deadline+l.interval {
			o.Result = analyzer.ChallengeLate
		}
		link.Challenges = append(link.Challenges, o)
	}
}

func answerStatusName(s pb.ScanAnswerStatus) string {
	switch s {
	case pb.ScanAnswerStatus_SCAN_ANSWER_STATUS_UNSUPPORTED:
		return "it has no such check"
	case pb.ScanAnswerStatus_SCAN_ANSWER_STATUS_FAILED:
		return "the check could not observe"
	case pb.ScanAnswerStatus_SCAN_ANSWER_STATUS_UNAVAILABLE:
		return "the job does not run now"
	}
	return "no status given"
}

// lookup finds the registered build the client names, once per build named.
func (l *linkState) lookup(ctx context.Context, codeID []byte) {
	id := hex.EncodeToString(codeID)
	if id == l.codeID && (l.ref != nil || l.build != analyzer.SDKBuildUnchecked) {
		return
	}
	l.codeID, l.ref, l.build = id, nil, analyzer.SDKBuildUnchecked
	if l.g.cfg.SDKBuilds == nil || len(codeID) != 32 {
		return
	}
	ref, err := l.g.sdkBuild(ctx, l.tenant, id)
	switch {
	case err == nil:
		l.ref, l.build = ref, analyzer.SDKBuildKnown
	case errors.Is(err, store.ErrNotFound):
		// Not knowing a build says something only for a studio that registers builds.
		if all, err := l.g.cfg.SDKBuilds.ListSDKBuilds(ctx, l.tenant); err == nil && len(all) > 0 {
			l.build = analyzer.SDKBuildUnknown
		}
	default:
		l.g.log.Warn("read SDK build", "tenant", l.tenant, "err", err)
	}
}

// sdkBuild returns a registered build, decoded, from the gateway's small cache or the store.
func (g *Gateway) sdkBuild(ctx context.Context, tenant, id string) (*sdkref.Ref, error) {
	key := tenant + "|" + id
	g.buildMu.Lock()
	ref := g.builds[key]
	g.buildMu.Unlock()
	if ref != nil {
		return ref, nil
	}
	b, err := g.cfg.SDKBuilds.SDKBuild(ctx, tenant, id)
	if err != nil {
		return nil, err
	}
	raw, err := hex.DecodeString(id)
	if err != nil {
		return nil, err
	}
	if ref, err = sdkref.Decode(raw, b.Code); err != nil {
		return nil, err
	}
	g.buildMu.Lock()
	if len(g.builds) >= maxCachedBuilds {
		clear(g.builds)
	}
	if g.builds == nil {
		g.builds = map[string]*sdkref.Ref{}
	}
	g.builds[key] = ref
	g.buildMu.Unlock()
	return ref, nil
}

// pick returns a number in [0, n) from the system's random source.
func pick(n uint32) uint32 {
	if n <= 1 {
		return 0
	}
	var b [8]byte
	_, _ = rand.Read(b[:])
	return uint32(binary.LittleEndian.Uint64(b[:]) % uint64(n)) // #nosec G115 -- the remainder is below n, which is a uint32
}

// make builds the next challenge: mostly about the SDK's own code when the studio
// registered the client's build, otherwise a pass of one of the jobs the client reports.
func (l *linkState) make(hb *pb.Heartbeat, now time.Time) (pendingChallenge, bool) {
	l.nextID++
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return pendingChallenge{}, false
	}
	var jobs []*pb.JobCoverage
	for _, j := range hb.Coverage {
		if !j.Quarantined && !j.Unavailable && j.Job != "" {
			jobs = append(jobs, j)
		}
	}
	if l.ref != nil && (len(jobs) == 0 || pick(3) != 0) {
		rva, n := l.ref.Pick(pick)
		if want, ok := l.ref.Answer(nonce, rva, n); ok {
			d := max(30*time.Second, 2*l.interval)
			return pendingChallenge{sent: now, deadline: d, want: want, c: &pb.ScanChallenge{Id: l.nextID, Nonce: nonce, DeadlineMs: uint32(d.Milliseconds()), // #nosec G115 -- the wire carries this enum as a uint32; a value outside the enum matches none of the cases
				Kind: uint32(pb.ScanChallengeKind_SCAN_CHALLENGE_KIND_SELF_CODE), Rva: rva, Length: n}}, true
		}
	}
	if len(jobs) == 0 {
		return pendingChallenge{}, false
	}
	j := jobs[pick(uint32(len(jobs)))] // #nosec G115 -- the scanner jobs of one heartbeat, bounded by the message size
	// A pass under the scanner's CPU budget takes its time.
	d := max(2*time.Minute, 4*l.interval)
	return pendingChallenge{sent: now, deadline: d, runsBefore: j.RunsCompleted, c: &pb.ScanChallenge{Id: l.nextID, Nonce: nonce, DeadlineMs: uint32(d.Milliseconds()), // #nosec G115 -- the wire carries this enum as a uint32; a value outside the enum matches none of the cases
		Kind: uint32(pb.ScanChallengeKind_SCAN_CHALLENGE_KIND_RUN_JOB), Job: j.Job}}, true
}
