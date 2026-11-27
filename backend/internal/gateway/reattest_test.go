package gateway

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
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
	"carthago/backend/internal/store"
)

// rankedFlags is what a handshake on a PC with a certified TPM and a clean boot verifies.
const rankedFlags = protocol.FlagTPMDeviceKey | protocol.FlagDeviceKeyCertified | protocol.FlagAKBoundToEK | protocol.FlagQuoteVerified |
	protocol.FlagSecureBoot | protocol.FlagHVCI | protocol.FlagTestSigningOff | protocol.FlagKernelDebugOff | protocol.FlagBootDebugOff |
	protocol.FlagCodeIntegrity | protocol.FlagEKCertMatches | protocol.FlagEKChainVerified

// reattestAt drives a reattest by hand, with a clock the test owns. The P-256 key stands
// in for a TPM key: the gateway sees the same public key type and signature either way.
type reattestAt struct {
	t      *testing.T
	r      *reattest
	key    deviceKey
	sid    []byte
	now    time.Time
	claims protocol.Claims
	open   *pb.ReattestRequest
	nonces [][]byte
}

func newReattestAt(t *testing.T, flags uint64, every, maxAge time.Duration) *reattestAt {
	key := p256Key()
	if flags&protocol.FlagTPMDeviceKey == 0 {
		key = softwareKey()
	}
	pub, err := validateDeviceKey(&pb.DeviceKey{Alg: key.alg, PublicKey: key.pub})
	if err != nil {
		t.Fatal(err)
	}
	g := &Gateway{cfg: Config{ReattestEvery: every, AttestMaxAge: maxAge, HeartbeatInterval: 15 * time.Second}}
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	a := &reattestAt{t: t, key: key, sid: bytes.Repeat([]byte{7}, protocol.SessionIDLen), now: now,
		claims: protocol.Claims{TrustLevel: protocol.TrustLevel(flags), AttestFlags: flags}}
	a.r = g.newReattest(&sessionCtx{claims: a.claims, devicePub: pub}, a.sid, now)
	a.r.apply(&a.claims)
	return a
}

func (a *reattestAt) sign(nonce []byte) []byte {
	return a.key.sign(protocol.ReattestDigest(a.sid, nonce))
}

// beat lets d pass and sends one heartbeat carrying answer, as the serve loop does.
func (a *reattestAt) beat(d time.Duration, answer *pb.ReattestAnswer) (analyzer.AttestResult, bool) {
	a.t.Helper()
	a.now = a.now.Add(d)
	ack := &pb.HeartbeatAck{}
	res, changed := a.r.observe(&pb.Heartbeat{Reattest: answer}, ack, a.now)
	a.r.apply(&a.claims)
	if ack.Reattest != nil {
		if len(ack.Reattest.Nonce) != protocol.NonceLen || ack.Reattest.DeadlineMs == 0 {
			a.t.Fatalf("request %+v", ack.Reattest)
		}
		for _, n := range a.nonces {
			if bytes.Equal(n, ack.Reattest.Nonce) {
				a.t.Fatal("a nonce was used twice")
			}
		}
		a.nonces = append(a.nonces, ack.Reattest.Nonce)
		a.open = ack.Reattest
	}
	return res, changed
}

// answer signs the open request, as an honest client does with the next heartbeat.
func (a *reattestAt) answer() *pb.ReattestAnswer {
	if a.open == nil {
		return nil
	}
	n := a.open.Nonce
	a.open = nil
	return &pb.ReattestAnswer{Nonce: n, DeviceSig: a.sign(n)}
}

// A client whose TPM key keeps answering keeps its level, for hours, and the token says
// when the key last answered.
func TestReattestKeepsAnAnsweringSessionAtItsLevel(t *testing.T) {
	a := newReattestAt(t, rankedFlags, 5*time.Minute, 15*time.Minute)
	if a.claims.TrustLevel != protocol.TrustRankedBoot || a.claims.AttestedAt != protocol.FormatTime(a.now) {
		t.Fatalf("at the start: %+v", a.claims)
	}
	renewed := 0
	for range 4 * 60 * 3 { // three hours of heartbeats, 15 s apart
		res, changed := a.beat(15*time.Second, a.answer())
		if changed || a.claims.TrustLevel != protocol.TrustRankedBoot || a.claims.AttestFlags != rankedFlags {
			t.Fatalf("after %s: changed %v, %+v", a.now.Format(time.TimeOnly), changed, a.claims)
		}
		switch res {
		case analyzer.AttestRenewed:
			renewed++
			if a.claims.AttestedAt != protocol.FormatTime(a.now) {
				t.Fatalf("attested_at %s at %s", a.claims.AttestedAt, a.now)
			}
		case analyzer.AttestNone:
		default:
			t.Fatalf("result %v", res)
		}
	}
	// One request every five minutes, each answered one heartbeat later.
	if renewed < 33 || renewed > 36 || len(a.nonces) != renewed {
		t.Fatalf("renewed %d times in three hours, %d requests", renewed, len(a.nonces))
	}
}

// A client that never answers (an SDK from before the request, or session keys that left
// the PC with the TPM) keeps its level for the allowed age and no longer: then it is at
// level 1 with the expired flag, and everything the handshake verified is still listed.
// When the key answers again the level comes back.
func TestReattestExpiresWithoutAnAnswerAndRecovers(t *testing.T) {
	a := newReattestAt(t, rankedFlags, 5*time.Minute, 15*time.Minute)
	start := a.now
	var expiredAt time.Time
	for a.now.Sub(start) < 40*time.Minute {
		res, changed := a.beat(15*time.Second, nil)
		if res != analyzer.AttestNone && res != analyzer.AttestMissed {
			t.Fatalf("result %v", res)
		}
		if changed {
			if !expiredAt.IsZero() {
				t.Fatal("expired twice")
			}
			expiredAt = a.now
		}
		if age := a.now.Sub(start); expiredAt.IsZero() != (age <= 15*time.Minute) {
			t.Fatalf("at age %s: expired %v", age, !expiredAt.IsZero())
		}
		want := protocol.Claims{TrustLevel: protocol.TrustRankedBoot, AttestFlags: rankedFlags, AttestedAt: protocol.FormatTime(start)}
		if !expiredAt.IsZero() {
			want.TrustLevel, want.AttestFlags = protocol.TrustTPMKey, rankedFlags|protocol.FlagAttestationExpired
		}
		if a.claims != want {
			t.Fatalf("at age %s: %+v", a.now.Sub(start), a.claims)
		}
	}
	// It was asked again and again, each time with a new nonce.
	if len(a.nonces) < 20 {
		t.Fatalf("%d requests in 40 minutes without an answer", len(a.nonces))
	}
	res, changed := a.beat(15*time.Second, a.answer())
	if res != analyzer.AttestRenewed || !changed || a.claims.TrustLevel != protocol.TrustRankedBoot || a.claims.AttestFlags != rankedFlags ||
		a.claims.AttestedAt != protocol.FormatTime(a.now) {
		t.Fatalf("after the key answered again: %v %v %+v", res, changed, a.claims)
	}
}

// Every way of answering without the device key at hand fails, and none renews.
func TestReattestRefusesWhatIsNotTheDeviceKeysAnswer(t *testing.T) {
	other := p256Key()
	for _, c := range []struct {
		name string
		// answer builds the reply to the open request n; earlier is a request that was
		// answered correctly before, with its signature.
		answer  func(a *reattestAt, n []byte, earlier *pb.ReattestAnswer) *pb.ReattestAnswer
		wait    time.Duration
		want    analyzer.AttestResult
		expires bool
	}{
		{name: "another key's signature", want: analyzer.AttestFailed, expires: true,
			answer: func(a *reattestAt, n []byte, _ *pb.ReattestAnswer) *pb.ReattestAnswer {
				return &pb.ReattestAnswer{Nonce: n, DeviceSig: other.sign(protocol.ReattestDigest(a.sid, n))}
			}},
		{name: "a signature made for another session", want: analyzer.AttestFailed, expires: true,
			answer: func(a *reattestAt, n []byte, _ *pb.ReattestAnswer) *pb.ReattestAnswer {
				return &pb.ReattestAnswer{Nonce: n, DeviceSig: a.key.sign(protocol.ReattestDigest(bytes.Repeat([]byte{8}, protocol.SessionIDLen), n))}
			}},
		{name: "the handshake's signature again", want: analyzer.AttestFailed, expires: true,
			answer: func(a *reattestAt, n []byte, _ *pb.ReattestAnswer) *pb.ReattestAnswer {
				return &pb.ReattestAnswer{Nonce: n, DeviceSig: a.key.sign(protocol.ProveDigest([32]byte(bytes.Repeat([]byte{1}, 32))))}
			}},
		{name: "an earlier answer's signature under the new nonce", want: analyzer.AttestFailed, expires: true,
			answer: func(_ *reattestAt, n []byte, earlier *pb.ReattestAnswer) *pb.ReattestAnswer {
				return &pb.ReattestAnswer{Nonce: n, DeviceSig: earlier.DeviceSig}
			}},
		{name: "an earlier answer replayed whole", want: analyzer.AttestNone,
			answer: func(_ *reattestAt, _ []byte, earlier *pb.ReattestAnswer) *pb.ReattestAnswer { return earlier }},
		{name: "a nonce the gateway never sent", want: analyzer.AttestNone,
			answer: func(a *reattestAt, _ []byte, _ *pb.ReattestAnswer) *pb.ReattestAnswer {
				n := bytes.Repeat([]byte{9}, protocol.NonceLen)
				return &pb.ReattestAnswer{Nonce: n, DeviceSig: a.sign(n)}
			}},
		{name: "the right signature after the deadline", wait: 2 * time.Minute, want: analyzer.AttestMissed,
			answer: func(a *reattestAt, n []byte, _ *pb.ReattestAnswer) *pb.ReattestAnswer {
				return &pb.ReattestAnswer{Nonce: n, DeviceSig: a.sign(n)}
			}},
		{name: "the client says it cannot sign", want: analyzer.AttestDeclined,
			answer: func(_ *reattestAt, n []byte, _ *pb.ReattestAnswer) *pb.ReattestAnswer {
				return &pb.ReattestAnswer{Nonce: n, Error: "TPM sign: device is locked out"}
			}},
		{name: "an empty signature", want: analyzer.AttestDeclined,
			answer: func(_ *reattestAt, n []byte, _ *pb.ReattestAnswer) *pb.ReattestAnswer {
				return &pb.ReattestAnswer{Nonce: n}
			}},
	} {
		t.Run(c.name, func(t *testing.T) {
			a := newReattestAt(t, rankedFlags, 5*time.Minute, 15*time.Minute)
			a.t = t
			// One honest round first, so that there is an earlier answer to misuse.
			a.beat(5*time.Minute, nil)
			earlier := a.answer()
			if res, _ := a.beat(15*time.Second, earlier); res != analyzer.AttestRenewed {
				t.Fatalf("honest round: %v", res)
			}
			last := a.claims.AttestedAt
			a.beat(5*time.Minute, nil)
			if a.open == nil {
				t.Fatal("no second request")
			}
			n := a.open.Nonce
			a.open = nil
			res, changed := a.beat(15*time.Second+c.wait, c.answer(a, n, earlier))
			if res != c.want || changed != c.expires {
				t.Fatalf("result %v, level changed %v", res, changed)
			}
			if a.claims.AttestedAt != last {
				t.Fatalf("attested_at moved to %s", a.claims.AttestedAt)
			}
			if expired := a.claims.AttestFlags&protocol.FlagAttestationExpired != 0; expired != c.expires || (expired && a.claims.TrustLevel != protocol.TrustTPMKey) {
				t.Fatalf("claims %+v", a.claims)
			}
			// Whatever was sent, the level is gone once the allowed age has passed
			// without a real answer.
			for range 4 * 16 {
				a.open = nil
				a.beat(15*time.Second, nil)
			}
			if a.claims.TrustLevel != protocol.TrustTPMKey || a.claims.AttestFlags&protocol.FlagAttestationExpired == 0 {
				t.Fatalf("16 minutes later: %+v", a.claims)
			}
		})
	}
}

// A client whose key cannot sign says so and is asked again after a pause, not with
// every heartbeat; a request it never answers is repeated as soon as it has run out.
func TestReattestPausesAfterARefusal(t *testing.T) {
	a := newReattestAt(t, rankedFlags, 5*time.Minute, 15*time.Minute)
	for a.open == nil {
		a.beat(15*time.Second, nil)
	}
	asked := len(a.nonces)
	nonce := a.open.Nonce
	a.open = nil
	if res, _ := a.beat(15*time.Second, &pb.ReattestAnswer{Nonce: nonce, Error: "TPM busy"}); res != analyzer.AttestDeclined {
		t.Fatalf("result %v", res)
	}
	if len(a.nonces) != asked {
		t.Fatal("asked again with the acknowledgement of the refusal")
	}
	for range 3 { // 45 s: less than the pause of one minute
		a.beat(15*time.Second, nil)
	}
	if len(a.nonces) != asked {
		t.Fatal("asked again before the pause was over")
	}
	a.beat(15*time.Second, nil)
	if len(a.nonces) != asked+1 {
		t.Fatalf("%d requests after the pause, want %d", len(a.nonces), asked+1)
	}

	// Never answered: it runs out after its deadline and one heartbeat, and the next
	// request leaves with the same acknowledgement.
	a.open = nil
	for range 5 { // 75 s
		a.beat(15*time.Second, nil)
	}
	if len(a.nonces) != asked+1 {
		t.Fatal("a second request while the first was open")
	}
	if res, _ := a.beat(15*time.Second, nil); res != analyzer.AttestMissed || len(a.nonces) != asked+2 {
		t.Fatalf("result %v, %d requests, want missed and %d", res, len(a.nonces), asked+2)
	}
}

// A software key is a file: it is not asked, it has no attested_at, and it stays at 0.
// A TPM key the handshake could not attest is asked like any other and stays at 1.
func TestReattestByKindOfKey(t *testing.T) {
	soft := newReattestAt(t, 0, 5*time.Minute, 15*time.Minute)
	for range 4 * 60 {
		if res, changed := soft.beat(15*time.Second, nil); res != analyzer.AttestNone || changed {
			t.Fatalf("software key: %v %v", res, changed)
		}
	}
	if len(soft.nonces) != 0 || soft.claims != (protocol.Claims{}) {
		t.Fatalf("software key: %d requests, %+v", len(soft.nonces), soft.claims)
	}

	bare := newReattestAt(t, protocol.FlagTPMDeviceKey, 5*time.Minute, 15*time.Minute)
	for range 4 * 30 {
		bare.beat(15*time.Second, bare.answer())
	}
	if len(bare.nonces) < 5 || bare.claims.TrustLevel != protocol.TrustTPMKey || bare.claims.AttestFlags != protocol.FlagTPMDeviceKey || bare.claims.AttestedAt == "" {
		t.Fatalf("unattested TPM key that answers: %d requests, %+v", len(bare.nonces), bare.claims)
	}

	// Switched off by the operator: nobody is asked and nothing expires.
	off := newReattestAt(t, rankedFlags, -1, -1)
	for range 4 * 60 * 5 {
		if _, changed := off.beat(15*time.Second, nil); changed {
			t.Fatal("expired with the check switched off")
		}
	}
	if len(off.nonces) != 0 || off.claims.TrustLevel != protocol.TrustRankedBoot {
		t.Fatalf("switched off: %d requests, %+v", len(off.nonces), off.claims)
	}
}

func newReattestEnv(t *testing.T, every, maxAge time.Duration) *env {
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
		Tenants: map[string]string{"demo": serverKey}, HeartbeatInterval: 20 * time.Millisecond, HeartbeatTimeout: 2 * time.Second,
		TokenTTL: time.Minute, RenewBefore: time.Second, Detections: pl, ScanChallengeEvery: -1,
		ReattestEvery: every, AttestMaxAge: maxAge,
	}, keys, st, log)
	srv := httptest.NewServer(gw.Handler())
	t.Cleanup(srv.Close)
	return &env{gw: gw, srv: srv, keys: keys, st: st}
}

// The whole path over the wire: the request arrives in an acknowledgement, the answer
// travels in the next heartbeat, and a client that stops answering is given a new token
// at once that says so, while the game server watching the session is told and the
// reviewer finds an advisory note. Answering again brings the session back.
func TestReattestOverTheWire(t *testing.T) {
	e := newReattestEnv(t, 60*time.Millisecond, 400*time.Millisecond)
	key := p256Key()
	c, err := handshake(t, e, key, false)
	if err != nil {
		t.Fatal(err)
	}
	verify := func(tok string) *protocol.Claims {
		t.Helper()
		cl, err := protocol.VerifyToken(tokenKeys(e), tok, time.Now(), protocol.DefaultLeeway)
		if err != nil {
			t.Fatal(err)
		}
		return cl
	}
	first := verify(c.session.SessionToken)
	if first.AttestedAt == "" || first.AttestFlags != protocol.FlagTPMDeviceKey {
		t.Fatalf("first token: %+v", first)
	}
	gs := watch(t, e, first.SessionID)
	sid, _ := hex.DecodeString(first.SessionID)

	var open *pb.ReattestRequest
	seq := uint64(0)
	// round sends one heartbeat, answering the open request with sign, and returns the
	// acknowledgement.
	round := func(sign func(d [32]byte) []byte) *pb.HeartbeatAck {
		t.Helper()
		seq++
		hb := beat(seq, c.serverTS, runs("modules", seq))
		if open != nil && sign != nil {
			hb.Reattest = &pb.ReattestAnswer{Nonce: open.Nonce, DeviceSig: sign(protocol.ReattestDigest(sid, open.Nonce))}
			open = nil
		}
		c.send(&pb.ClientMsg{Body: &pb.ClientMsg_Heartbeat{Heartbeat: hb}})
		m, err := c.recv()
		if err != nil || m.GetHeartbeatAck() == nil {
			t.Fatalf("ack %d: %v %v", seq, m, err)
		}
		ack := m.GetHeartbeatAck()
		if ack.Reattest != nil {
			open = ack.Reattest
		}
		time.Sleep(30 * time.Millisecond)
		return ack
	}

	// An answering client: asked several times, never lowered.
	asked := 0
	for range 20 {
		ack := round(key.sign)
		if ack.Reattest != nil {
			asked++
		}
		if ack.RenewedToken != "" {
			if cl := verify(ack.RenewedToken); cl.AttestFlags != protocol.FlagTPMDeviceKey || cl.AttestedAt == "" {
				t.Fatalf("token of an answering client: %+v", cl)
			}
		}
	}
	if asked < 3 {
		t.Fatalf("asked %d times in 20 heartbeats", asked)
	}

	// It stops answering. Within the allowed age plus a few heartbeats a token arrives
	// that carries the expired flag, without waiting for the old one to run out.
	var lowered *protocol.Claims
	for i := 0; i < 40 && lowered == nil; i++ {
		if ack := round(nil); ack.RenewedToken != "" {
			if cl := verify(ack.RenewedToken); cl.AttestFlags&protocol.FlagAttestationExpired != 0 {
				lowered = cl
			}
		}
	}
	if lowered == nil || lowered.TrustLevel != protocol.TrustTPMKey || lowered.AttestFlags != protocol.FlagTPMDeviceKey|protocol.FlagAttestationExpired {
		t.Fatalf("no token with the expired flag: %+v", lowered)
	}
	if up := readGS(t, gs).GetTrust(); up == nil || up.SessionId != first.SessionID || up.AttestFlags != lowered.AttestFlags || up.TrustLevel != protocol.TrustTPMKey || up.AttestedAtMs == 0 {
		t.Fatalf("game server was told %+v", up)
	}
	if s, _ := e.st.GetSession(context.Background(), first.SessionID); s.AttestFlags != lowered.AttestFlags || s.State != store.SessionActive {
		t.Fatalf("stored session %+v", s)
	}

	// The key answers again: the flag goes, and the game server hears of it.
	var restored *protocol.Claims
	for i := 0; i < 40 && restored == nil; i++ {
		if ack := round(key.sign); ack.RenewedToken != "" {
			if cl := verify(ack.RenewedToken); cl.AttestFlags&protocol.FlagAttestationExpired == 0 {
				restored = cl
			}
		}
	}
	if restored == nil || restored.AttestFlags != protocol.FlagTPMDeviceKey {
		t.Fatalf("not restored: %+v", restored)
	}
	if up := readGS(t, gs).GetTrust(); up == nil || up.AttestFlags != protocol.FlagTPMDeviceKey {
		t.Fatalf("game server was told %+v", up)
	}

	// Somebody without the device key answers: lowered at once.
	stranger := p256Key()
	lowered = nil
	for i := 0; i < 40 && lowered == nil; i++ {
		if ack := round(stranger.sign); ack.RenewedToken != "" {
			if cl := verify(ack.RenewedToken); cl.AttestFlags&protocol.FlagAttestationExpired != 0 {
				lowered = cl
			}
		}
	}
	if lowered == nil {
		t.Fatal("a stranger's signature did not lower the session")
	}

	// What the reviewer finds: two advisory notes observed by the gateway, no risk, the
	// session still running, and the counts on the session's telemetry.
	var rules map[string]store.Evidence
	waitFor(t, "the notes about the attestation", func() bool {
		evs, _ := e.st.ListEvidence(context.Background(), "demo", store.EvidenceFilter{SessionID: first.SessionID, Limit: 50})
		rules = map[string]store.Evidence{}
		for _, ev := range evs {
			rules[ev.Rule] = ev
		}
		return len(rules) == 2
	})
	for _, rule := range []string{"attestation_expired", "reattest_failed"} {
		ev, ok := rules[rule]
		if !ok || ev.Tier != int(analyzer.TierAdvisory) || ev.Class != string(analyzer.ClassHealth) || ev.Observer != store.ObserverGateway {
			t.Errorf("%s: %+v (found %v)", rule, ev, ok)
		}
	}
	var link struct {
		Reattested, Unattested int
		AttestExpired          bool `json:"attest_expired"`
	}
	waitFor(t, "the session's telemetry", func() bool {
		tel, err := e.st.GetTelemetry(context.Background(), "demo", first.SessionID)
		return err == nil && json.Unmarshal([]byte(tel.Link), &link) == nil && link.AttestExpired
	})
	if link.Reattested < 3 || link.Unattested < 1 {
		t.Errorf("link %+v", link)
	}
	if s, _ := e.gw.Sessions().Get(first.SessionID); s.State != store.SessionActive {
		t.Fatalf("session %s", s.State)
	}
}

// An answer larger than a signature is refused like any other oversized heartbeat.
func TestReattestAnswerLimits(t *testing.T) {
	ok := &pb.Heartbeat{Reattest: &pb.ReattestAnswer{Nonce: make([]byte, protocol.NonceLen), DeviceSig: make([]byte, 64), Error: "x"}}
	if err := validateHeartbeat(ok); err != nil {
		t.Fatal(err)
	}
	for name, a := range map[string]*pb.ReattestAnswer{
		"nonce":     {Nonce: make([]byte, protocol.NonceLen+1)},
		"signature": {DeviceSig: make([]byte, maxDeviceSig+1)},
		"error":     {Error: string(make([]byte, maxReattestError+1))},
	} {
		if err := validateHeartbeat(&pb.Heartbeat{Reattest: a}); err == nil {
			t.Errorf("oversized %s accepted", name)
		}
	}
}

// The P-256 key of these tests is the key type a TPM device key has.
func TestTestKeyIsATPMKeyType(t *testing.T) {
	k := p256Key()
	pub, err := validateDeviceKey(&pb.DeviceKey{Alg: k.alg, PublicKey: k.pub})
	if _, ok := pub.(*ecdsa.PublicKey); err != nil || !ok || pub.(*ecdsa.PublicKey).Curve != elliptic.P256() {
		t.Fatalf("%T %v", pub, err)
	}
}
