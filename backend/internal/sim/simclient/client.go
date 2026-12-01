// Package simclient is a simulated game client for the simulators: the real client handshake
// and heartbeats over the gateway's client protocol, with a software device key. It reports
// what it is told to report; there is no game and no scanner behind it.
package simclient

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/coder/websocket"
	"google.golang.org/protobuf/proto"

	pb "carthago/backend/gen/carthago/v1"
	"carthago/backend/internal/protocol"
	"carthago/backend/internal/sdkref"
)

// A PC's device key. An account that signs in on the same PC presents the same key.
type DeviceKey struct {
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

func NewDeviceKey() DeviceKey {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	return DeviceKey{pub, priv}
}

// ID is the device id the gateway knows this key by.
func (k DeviceKey) ID() string {
	return protocol.DeviceID(uint8(pb.DeviceKeyAlg_DEVICE_KEY_ALG_ED25519_SOFTWARE), k.pub)
}

// Ticket is the player ticket a studio's backend gives a player it has authenticated,
// for a sign-in on this PC: under the ticket key of the studio's server key, for this
// device key, valid for the default lifetime from now.
func Ticket(serverKey, tenant, name string, dk DeviceKey) string {
	t, err := protocol.IssueTicket(protocol.TicketKey(serverKey), protocol.NewTicket(tenant, name, dk.ID(), time.Now(), protocol.DefaultTicketLifetime))
	if err != nil {
		panic(err)
	}
	return t
}

var ErrBanned = errors.New("refused: banned")

// Player is one simulated game client: a real session with the gateway that sends a
// heartbeat at the gateway's interval and keeps count of everything the gateway sends
// back, which is all a player's client can ever see.
type Player struct {
	Name string
	ws   *websocket.Conn
	SID  []byte
	c2s  []byte
	s2c  []byte

	mu      sync.Mutex
	sendSeq uint64
	// Beat, when set before Play, builds the heartbeat the client sends on beat n,
	// elapsed after Play began. Without it the heartbeats are empty.
	Beat func(n int, elapsed time.Duration) *pb.Heartbeat

	// OnAck, when set before Play, is called with the time between a heartbeat and its
	// acknowledgement (the gateway answers heartbeats in order). For the load test.
	OnAck func(rtt time.Duration)
	sent  []time.Time

	// What the client has received since it signed in.
	acks, notices int
	kicked        string
	closed        bool

	// Legacy, set before the first heartbeat, makes this a client from before heartbeats
	// were numbered and the scanner reported its state: it sends neither.
	Legacy bool
	// What an honest client keeps for its heartbeats: their number, the timestamp of the
	// latest server message, the simulated scanner's pass counts and the scan challenges
	// it has not answered yet.
	beats     uint64
	serverTS  uint64
	started   time.Time
	runs      map[string]uint64
	challenge []*pb.ScanChallenge
}

// simJobs are the scan jobs the simulated scanner reports passes of.
var simJobs = []string{"modules", "memory", "threads", "hooks", "handles"}

// fill makes hb what an honest client of the current SDK sends: numbered, dated by the
// latest server message, with the scanner's state and the answers to the gateway's scan
// challenges. The simulated scanner has no code of its own to check, so it names no SDK
// build and is asked only for passes of the jobs it reports: its own, or the ones the
// caller put into the heartbeat. Called with p.mu held.
func (p *Player) fill(hb *pb.Heartbeat) {
	if p.Legacy || hb.Seq != 0 {
		return
	}
	if p.started.IsZero() {
		p.started = time.Now()
		p.runs = map[string]uint64{}
	}
	p.beats++
	hb.Seq, hb.EchoServerTsMs = p.beats, p.serverTS
	if len(hb.Coverage) == 0 {
		for _, j := range simJobs {
			p.runs[j]++
			hb.Coverage = append(hb.Coverage, &pb.JobCoverage{Job: j, RunsCompleted: p.runs[j]})
		}
	} else {
		// The caller supplies its own jobs and counts. A pass count never goes back, so
		// one that a challenge brought forward stays until the caller's count passes it.
		for _, c := range hb.Coverage {
			if c.RunsCompleted < p.runs[c.Job] {
				c.RunsCompleted = p.runs[c.Job]
			} else {
				p.runs[c.Job] = c.RunsCompleted
			}
		}
	}
	for _, c := range p.challenge {
		a := &pb.ScanAnswer{Id: c.Id, Status: uint32(pb.ScanAnswerStatus_SCAN_ANSWER_STATUS_UNSUPPORTED)}
		if pb.ScanChallengeKind(c.Kind) == pb.ScanChallengeKind_SCAN_CHALLENGE_KIND_RUN_JOB { // #nosec G115 -- the wire carries this enum as a uint32; a value outside the enum matches none of the cases
			for _, job := range hb.Coverage {
				if job.Job != c.Job {
					continue
				}
				// The pass the gateway asked for.
				job.RunsCompleted++
				p.runs[c.Job] = job.RunsCompleted
				a.Status, a.RunsCompleted = uint32(pb.ScanAnswerStatus_SCAN_ANSWER_STATUS_OK), job.RunsCompleted
				a.Digest = sdkref.RunJobAnswer(c.Nonce, c.Id, c.Job, a.RunsCompleted)
				break
			}
		}
		hb.Answers = append(hb.Answers, a)
	}
	p.challenge = nil
	if hb.Scanner == nil {
		hb.Scanner = &pb.ScannerStatus{State: uint32(pb.ScannerState_SCANNER_STATE_RUNNING), Jobs: uint32(len(hb.Coverage)), AnswersChallenges: true, // #nosec G115 -- an enum constant and the number of jobs of a simulated heartbeat
			WorkerTicks: 1 + uint64(time.Since(p.started)/(50*time.Millisecond)) + p.beats} // #nosec G115 -- time since the simulated client started, positive
	}
}

func (p *Player) Send(ctx context.Context, m *pb.ClientMsg) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	m.Seq, m.SessionId, m.ClientTsMs = p.sendSeq, p.SID, uint64(time.Now().UnixMilli())
	if hb := m.GetHeartbeat(); hb != nil {
		p.fill(hb)
		if p.OnAck != nil {
			p.sent = append(p.sent, time.Now())
		}
	}
	pt, err := proto.Marshal(m)
	if err != nil {
		return err
	}
	f, err := protocol.Seal(p.c2s, p.SID, protocol.ClientToServer, p.sendSeq, pt)
	if err != nil {
		return err
	}
	p.sendSeq++
	return p.ws.Write(ctx, websocket.MessageBinary, f)
}

func (p *Player) recv(ctx context.Context, seq uint64) (*pb.ServerMsg, error) {
	_, data, err := p.ws.Read(ctx)
	if err != nil {
		return nil, err
	}
	pt, err := protocol.Open(p.s2c, p.SID, protocol.ServerToClient, seq, data)
	if err != nil {
		return nil, err
	}
	var m pb.ServerMsg
	if err := proto.Unmarshal(pt, &m); err != nil {
		return nil, err
	}
	p.mu.Lock()
	p.serverTS = m.ServerTsMs
	if c := m.GetHeartbeatAck().GetChallenge(); c != nil && len(p.challenge) < 16 {
		p.challenge = append(p.challenge, c)
	}
	p.mu.Unlock()
	return &m, nil
}

// report sends one heartbeat with what the client's scans found.
func (p *Player) Report(ctx context.Context, findings ...*pb.Finding) error {
	return p.Send(ctx, &pb.ClientMsg{Body: &pb.ClientMsg_Heartbeat{Heartbeat: &pb.Heartbeat{Findings: findings}}})
}

// seen is what the client has received so far.
type Seen struct {
	Acks, Notices int
	Kicked        string
	Closed        bool
}

func (p *Player) Seen() Seen {
	p.mu.Lock()
	defer p.mu.Unlock()
	return Seen{p.acks, p.notices, p.kicked, p.closed}
}

func (p *Player) Online() bool {
	s := p.Seen()
	return !s.Closed && s.Kicked == ""
}

// Play keeps the session alive until the gateway ends it or ctx is done.
func (p *Player) Play(ctx context.Context, every time.Duration) {
	go func() {
		start := time.Now()
		t := time.NewTicker(every)
		defer t.Stop()
		for n := 0; ; n++ {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				hb := &pb.Heartbeat{}
				if p.Beat != nil {
					hb = p.Beat(n, time.Since(start))
				}
				if p.Heartbeat(ctx, hb) != nil {
					return
				}
			}
		}
	}()
	go func() {
		defer p.ws.CloseNow()
		for seq := uint64(1); ; seq++ {
			m, err := p.recv(ctx, seq)
			rtt := time.Duration(-1)
			p.mu.Lock()
			switch {
			case err != nil:
				p.closed = true
			case m.GetHeartbeatAck() != nil:
				p.acks++
				if p.OnAck != nil && len(p.sent) > 0 {
					rtt = time.Since(p.sent[0])
					p.sent = p.sent[1:]
				}
			case m.GetEnforcementNotice() != nil:
				p.notices++
			case m.GetKicked() != nil:
				p.kicked = m.GetKicked().Reason
			}
			p.mu.Unlock()
			if rtt >= 0 {
				p.OnAck(rtt)
			}
			if err != nil {
				return
			}
		}
	}()
}

// SignIn runs the client handshake for an account on a PC. It returns ErrBanned when the
// gateway answers with a ban refusal instead of a session.
// ticket is the player ticket the studio gave the client for this sign-in (Ticket makes
// one, as the studio's backend would); with an empty one the session is unbound (or
// refused if the studio requires tickets).
func SignIn(ctx context.Context, url, tenant, name string, identity ed25519.PublicKey, dk DeviceKey, ticket string) (*Player, time.Duration, error) {
	ws, _, err := websocket.Dial(ctx, url, nil)
	if err != nil {
		return nil, 0, err
	}
	fail := func(err error) (*Player, time.Duration, error) {
		ws.CloseNow() // #nosec G104 -- already returning the error that matters
		return nil, 0, err
	}
	eph := make([]byte, 32)
	rand.Read(eph)
	ephPub, _ := protocol.X25519Public(eph)
	hello, _ := proto.Marshal(&pb.Hello{
		ProtocolVersion: protocol.ProtocolVersion, SdkVersion: SDKVersion, TenantId: tenant, BuildId: "sim", ClientEphPub: ephPub,
		DeviceKey: &pb.DeviceKey{Alg: pb.DeviceKeyAlg_DEVICE_KEY_ALG_ED25519_SOFTWARE, PublicKey: dk.pub}, PlayerIdHash: name, ClientTsMs: uint64(time.Now().UnixMilli()),
		PlayerTicket: ticket,
	})
	if err := ws.Write(ctx, websocket.MessageBinary, append([]byte{protocol.FrameHello}, hello...)); err != nil {
		return fail(err)
	}
	_, data, err := ws.Read(ctx)
	if err != nil {
		return fail(err)
	}
	if len(data) == 0 || data[0] != protocol.FrameChallenge {
		return fail(errors.New("expected a Challenge"))
	}
	var ch pb.Challenge
	if err := proto.Unmarshal(data[1:], &ch); err != nil {
		return fail(err)
	}
	th := protocol.TranscriptHash(hello, ch.Body)
	if !ed25519.Verify(identity, protocol.ChallengeSigInput(th), ch.ServerSig) {
		return fail(errors.New("challenge not signed by the gateway's identity key"))
	}
	var body pb.ChallengeBody
	if err := proto.Unmarshal(ch.Body, &body); err != nil {
		return fail(err)
	}
	shared, err := protocol.X25519(eph, body.ServerEphPub)
	if err != nil {
		return fail(err)
	}
	c2s, s2c, err := protocol.DeriveKeys(shared, th)
	if err != nil {
		return fail(err)
	}
	p := &Player{Name: name, ws: ws, SID: body.SessionId, c2s: c2s, s2c: s2c}
	digest := protocol.ProveDigest(th)
	if err := p.Send(ctx, &pb.ClientMsg{Body: &pb.ClientMsg_Prove{Prove: &pb.Prove{DeviceSig: ed25519.Sign(dk.priv, digest[:])}}}); err != nil {
		return fail(err)
	}
	m, err := p.recv(ctx, 0)
	switch {
	case err != nil:
		return fail(err)
	case m.GetBanned() != nil:
		var refusal pb.BanRefusalBody
		if err := proto.Unmarshal(m.GetBanned().Body, &refusal); err != nil || refusal.BanRef == "" {
			return fail(ErrBanned)
		}
		return fail(fmt.Errorf("%w (%s)", ErrBanned, refusal.BanRef))
	case m.GetError() != nil:
		return fail(fmt.Errorf("rejected: %s: %s", m.GetError().Code, m.GetError().Message))
	case m.GetSession() == nil:
		return fail(errors.New("expected a Session"))
	}
	return p, time.Duration(body.HeartbeatIntervalMs) * time.Millisecond, nil
}

// SDKVersion is what the simulated clients name as their SDK in the handshake.
var SDKVersion = "carthago-sim"

// Heartbeat sends one heartbeat as it is, for a simulator that fills in more than findings.
func (p *Player) Heartbeat(ctx context.Context, hb *pb.Heartbeat) error {
	return p.Send(ctx, &pb.ClientMsg{Body: &pb.ClientMsg_Heartbeat{Heartbeat: hb}})
}

// SessionID is the session's id as the gateway and the dashboard write it.
func (p *Player) SessionID() string { return hex.EncodeToString(p.SID) }
