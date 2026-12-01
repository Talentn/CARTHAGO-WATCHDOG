package gateway

import (
	"bytes"
	"time"

	pb "carthago/backend/gen/carthago/v1"
	"carthago/backend/internal/analyzer"
	"carthago/backend/internal/protocol"
)

// reattest keeps a session's attestation from being verified once and believed for as
// long as heartbeats arrive. During the session the gateway asks the device key to sign a
// nonce it has just made. A key that lives in a TPM cannot be copied, so session keys
// taken to another machine stop being renewed, and when no valid answer has come for
// maxAge the session's trust level is capped at 1 in its next token.
//
// What this does not show: what runs on the machine, or that the machine answering is
// the one playing. A request can be forwarded to the PC that holds the TPM, which then
// has to stay online for as long as the session lasts.
//
// Only sessions whose device key says it is a TPM key are asked. A software key is a
// file and is trust level 0 whatever it signs.
type reattest struct {
	every      time.Duration // between requests; not positive: never ask
	maxAge     time.Duration // how old the last answer may be; not positive: no limit
	interval   time.Duration // the session's heartbeat interval
	requireDMA bool

	active bool
	pub    any
	sid    []byte

	attestedAt time.Time
	nextAsk    time.Time
	pending    *reattestAsk
	expired    bool
	nonce      func() []byte
}

type reattestAsk struct {
	nonce    []byte
	sent     time.Time
	deadline time.Duration
}

const (
	maxDeviceSig     = 128
	maxReattestError = 128
)

func (g *Gateway) newReattest(sess *sessionCtx, sid []byte, now time.Time) *reattest {
	return &reattest{
		every: g.cfg.ReattestEvery, maxAge: g.cfg.AttestMaxAge, interval: g.cfg.HeartbeatInterval,
		requireDMA: g.cfg.RequireDMAProtection,
		active:     sess.claims.AttestFlags&protocol.FlagTPMDeviceKey != 0 && sess.devicePub != nil,
		pub:        sess.devicePub, sid: sid, attestedAt: now, nextAsk: now.Add(g.cfg.ReattestEvery),
		nonce: func() []byte { return randBytes(protocol.NonceLen) },
	}
}

// deadline is how long the client has: a TPM signature takes up to a few hundred
// milliseconds and the answer travels with the next heartbeat.
func (r *reattest) deadline() time.Duration { return max(time.Minute, 3*r.interval) }

// retry is the pause after an answer that was no signature or a wrong one, so that a
// client that cannot sign is not asked with every heartbeat. A request that was never
// answered has already cost its deadline and is repeated at once.
func (r *reattest) retry() time.Duration { return min(r.every, r.deadline()) }

// observe judges the answer in hb, lets an unanswered request run out, decides whether
// the attestation has expired, and puts the next request into ack. It returns what
// became of a request with this heartbeat and whether the expired state changed.
func (r *reattest) observe(hb *pb.Heartbeat, ack *pb.HeartbeatAck, now time.Time) (res analyzer.AttestResult, changed bool) {
	if !r.active {
		return analyzer.AttestNone, false
	}
	if a, p := hb.GetReattest(), r.pending; a != nil && p != nil && bytes.Equal(a.Nonce, p.nonce) {
		// The nonce is used up whatever the answer is worth.
		r.pending = nil
		switch {
		case now.Sub(p.sent) > p.deadline+r.interval:
			res = analyzer.AttestMissed
		case a.Error != "" || len(a.DeviceSig) == 0:
			res = analyzer.AttestDeclined
			r.nextAsk = now.Add(r.retry())
		case !verifyDeviceSig(r.pub, protocol.ReattestDigest(r.sid, p.nonce), a.DeviceSig):
			res = analyzer.AttestFailed
			r.nextAsk = now.Add(r.retry())
		default:
			res = analyzer.AttestRenewed
			r.attestedAt, r.nextAsk = now, now.Add(r.every)
		}
	}
	// An answer to a nonce that is not open (an old one, or one never sent) is not
	// looked at: there is nothing it could prove.
	if p := r.pending; p != nil && now.Sub(p.sent) > p.deadline+r.interval {
		r.pending = nil
		if res == analyzer.AttestNone {
			res = analyzer.AttestMissed
		}
	}

	was := r.expired
	switch {
	case res == analyzer.AttestRenewed:
		r.expired = false
	case res == analyzer.AttestFailed:
		// Somebody holds the session keys and not the device key.
		r.expired = true
	case r.maxAge > 0 && now.Sub(r.attestedAt) > r.maxAge:
		r.expired = true
	}

	if r.pending == nil && r.every > 0 && !now.Before(r.nextAsk) {
		// After a request that ran out nextAsk is in the past, so the next one goes out
		// with this acknowledgement.
		r.pending = &reattestAsk{nonce: r.nonce(), sent: now, deadline: r.deadline()}
		ack.Reattest = &pb.ReattestRequest{Nonce: r.pending.nonce, DeadlineMs: uint32(r.pending.deadline.Milliseconds())} // #nosec G115 -- the deadline is one minute or three heartbeat intervals
	}
	return res, r.expired != was
}

// apply writes the state into a session's claims: the time of the last answer, the
// expired flag, and the level that follows from the flags.
func (r *reattest) apply(c *protocol.Claims) {
	if !r.active {
		return
	}
	c.AttestedAt = protocol.FormatTime(r.attestedAt)
	if r.expired {
		c.AttestFlags |= protocol.FlagAttestationExpired
	} else {
		c.AttestFlags &^= protocol.FlagAttestationExpired
	}
	c.TrustLevel = protocol.TrustLevelWithPolicy(c.AttestFlags, r.requireDMA)
}
