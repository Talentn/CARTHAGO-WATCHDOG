package gateway

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"google.golang.org/protobuf/proto"

	pb "carthago/backend/gen/carthago/v1"
	"carthago/backend/internal/attest"
	"carthago/backend/internal/attest/ekroots"
	"carthago/backend/internal/protocol"
	"carthago/backend/internal/store"
)

// windowsPCRs is the PCR set requested from the client; the verifier accepts no other set.
var windowsPCRs = func() []uint32 {
	out := make([]uint32, len(attest.WindowsPCRs))
	for i, p := range attest.WindowsPCRs {
		out[i] = uint32(p)
	}
	return out
}()

// rejectError is a handshake failure the client is told about.
type rejectError struct {
	code string
	msg  string
}

func (e *rejectError) Error() string { return e.code + ": " + e.msg }

func reject(code, format string, a ...any) error {
	return &rejectError{code: code, msg: fmt.Sprintf(format, a...)}
}

// banRefused ends a handshake for a banned account or device key. The client is sent the
// signed refusal instead of an Error.
type banRefused struct {
	refusal *pb.BanRefusal
	ref     string
	by      string
}

func (e *banRefused) Error() string { return "banned (" + e.ref + ", by " + e.by + ")" }

// sealedConn is the post-Challenge AEAD channel (server side).
type sealedConn struct {
	ws        *websocket.Conn
	sid       []byte
	sendKey   []byte
	recvKey   []byte
	sendSeq   uint64
	recvSeq   uint64
	g         *Gateway
	sessionID string
	// The server timestamps of the first and the latest message sent on this channel: a
	// heartbeat echoes one from between them.
	firstSentMS, lastSentMS uint64
}

func (s *sealedConn) send(ctx context.Context, m *pb.ServerMsg) error {
	m.Seq, m.SessionId, m.ServerTsMs = s.sendSeq, s.sid, uint64(s.g.cfg.Now().UnixMilli())
	pt, err := proto.Marshal(m)
	if err != nil {
		return err
	}
	frame, err := protocol.Seal(s.sendKey, s.sid, protocol.ServerToClient, s.sendSeq, pt)
	if err != nil {
		return err
	}
	if s.sendSeq == 0 {
		s.firstSentMS = m.ServerTsMs
	}
	s.lastSentMS = m.ServerTsMs
	s.sendSeq++
	return s.ws.Write(ctx, websocket.MessageBinary, frame)
}

func (s *sealedConn) open(frame []byte) (*pb.ClientMsg, error) {
	pt, err := protocol.Open(s.recvKey, s.sid, protocol.ClientToServer, s.recvSeq, frame)
	if err != nil {
		return nil, err
	}
	var m pb.ClientMsg
	if err := proto.Unmarshal(pt, &m); err != nil {
		return nil, fmt.Errorf("decode ClientMsg: %w", err)
	}
	if m.Seq != s.recvSeq || !bytes.Equal(m.SessionId, s.sid) {
		return nil, errors.New("ClientMsg seq/session_id do not match the frame")
	}
	s.recvSeq++
	return &m, nil
}

func readFrame(ctx context.Context, ws *websocket.Conn, timeout time.Duration, want byte) ([]byte, error) {
	rctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	typ, data, err := ws.Read(rctx)
	if err != nil {
		return nil, err
	}
	if typ != websocket.MessageBinary || len(data) == 0 || data[0] != want {
		return nil, reject("bad_frame", "expected frame type 0x%02x", want)
	}
	return data, nil
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

func (g *Gateway) handleClient(w http.ResponseWriter, r *http.Request) {
	leave, ok := g.enter(connClient)
	if !ok {
		g.met.handshakes.With("shutting_down").Inc()
		refuseDraining(w)
		return
	}
	defer leave()
	// Refuse before the upgrade when too many handshakes are already in progress.
	ip := remoteIP(r.RemoteAddr)
	if !g.handshakes.Acquire(ip) {
		g.met.handshakes.With("busy").Inc()
		g.log.Warn("handshake refused: too many in progress", "remote", r.RemoteAddr)
		http.Error(w, "too many handshakes in progress", http.StatusServiceUnavailable)
		return
	}
	release := sync.OnceFunc(func() { g.handshakes.Release(ip) })
	defer release()
	ws, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer ws.CloseNow()
	defer g.closeOnDrain(ws)()
	ws.SetReadLimit(helloReadLimit)
	ctx := r.Context()
	began := time.Now()
	sc, hb, err := g.handshake(ctx, ws)
	if err != nil {
		if g.Draining() {
			// closeOnDrain has told the client; it is not the client's handshake that failed.
			g.met.handshakes.With("shutting_down").Inc()
			return
		}
		var banned *banRefused
		if errors.As(err, &banned) && sc != nil {
			g.met.handshakes.With("banned").Inc()
			g.log.Info("handshake refused: banned", "remote", r.RemoteAddr, "ban", banned.ref, "matched", banned.by)
			_ = sc.send(ctx, &pb.ServerMsg{Body: &pb.ServerMsg_Banned{Banned: banned.refusal}})
			ws.Close(websocket.StatusPolicyViolation, "banned") // #nosec G104 -- the connection is being dropped for cause; an error of the closing handshake changes nothing
			return
		}
		var re *rejectError
		code, msg, result := "internal", "handshake failed", "error"
		if errors.As(err, &re) {
			code, msg, result = re.code, re.msg, "rejected"
		} else if isPeerGone(err) {
			// The client went away or said nothing in time: not the gateway's fault.
			result = "rejected"
		}
		g.met.handshakes.With(result).Inc()
		g.log.Warn("handshake rejected", "remote", r.RemoteAddr, "code", code, "err", err)
		if sc != nil {
			_ = sc.send(ctx, &pb.ServerMsg{Body: &pb.ServerMsg_Error{Error: &pb.Error{Code: code, Message: msg}}})
		}
		reason := code + ": " + msg
		if len(reason) > 120 {
			reason = reason[:120]
		}
		ws.Close(websocket.StatusPolicyViolation, reason) // #nosec G104 -- the connection is being dropped for cause; an error of the closing handshake changes nothing
		return
	}
	release()
	g.met.handshakes.With("ok").Inc()
	g.met.handshakeSeconds.Observe(time.Since(began).Seconds())
	ws.SetReadLimit(sessionReadLimit)
	g.serve(ctx, ws, sc, hb)
}

// isPeerGone reports whether a handshake ended because of the connection, not because
// of something the gateway could not do: the peer closed it, or a read ran out of time.
func isPeerGone(err error) bool {
	return websocket.CloseStatus(err) != -1 || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) ||
		errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed)
}

type sessionCtx struct {
	claims protocol.Claims
	expiry time.Time
	// devicePub is the device key the handshake verified, for the requests that follow.
	devicePub any
}

func validateDeviceKey(k *pb.DeviceKey) (any, error) {
	if k == nil {
		return nil, reject("bad_hello", "missing device key")
	}
	switch k.Alg {
	case pb.DeviceKeyAlg_DEVICE_KEY_ALG_ED25519_SOFTWARE:
		if len(k.PublicKey) != ed25519.PublicKeySize {
			return nil, reject("bad_hello", "Ed25519 device key must be 32 bytes")
		}
		return ed25519.PublicKey(k.PublicKey), nil
	case pb.DeviceKeyAlg_DEVICE_KEY_ALG_ECDSA_P256_TPM:
		x, y := elliptic.Unmarshal(elliptic.P256(), k.PublicKey)
		if x == nil {
			return nil, reject("bad_hello", "P-256 device key must be an uncompressed point on the curve")
		}
		return &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, nil
	}
	return nil, reject("bad_hello", "unsupported device key algorithm %v", k.Alg)
}

func verifyDeviceSig(pub any, digest [32]byte, sig []byte) bool {
	switch k := pub.(type) {
	case ed25519.PublicKey:
		return ed25519.Verify(k, digest[:], sig)
	case *ecdsa.PublicKey:
		return len(sig) == 64 && ecdsa.Verify(k, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
	}
	return false
}

// handshake runs Hello -> Challenge -> Prove -> Session. sc is non-nil once the AEAD channel
// exists, so failures after that point can be reported to the client in a sealed Error.
func (g *Gateway) handshake(ctx context.Context, ws *websocket.Conn) (sc *sealedConn, hb *sessionCtx, err error) {
	now := g.cfg.Now()
	helloFrame, err := readFrame(ctx, ws, g.cfg.HelloTimeout, protocol.FrameHello)
	if err != nil {
		return nil, nil, err
	}
	helloBytes := helloFrame[1:]
	var hello pb.Hello
	if err := proto.Unmarshal(helloBytes, &hello); err != nil {
		return nil, nil, reject("bad_hello", "decode: %v", err)
	}
	if hello.ProtocolVersion != protocol.ProtocolVersion {
		return nil, nil, reject("bad_version", "protocol %d not supported", hello.ProtocolVersion)
	}
	if _, ok := g.cfg.Tenants[hello.TenantId]; !ok {
		return nil, nil, reject("unknown_tenant", "tenant %.64q", hello.TenantId)
	}
	if sl, ok := g.handshakes.(StudioHandshakeLimiter); ok && !sl.AllowStudio(ctx, hello.TenantId) {
		return nil, nil, reject("busy", "too many handshakes for studio")
	}
	if err := validateHello(&hello); err != nil {
		return nil, nil, err
	}
	if len(hello.ClientEphPub) != 32 {
		return nil, nil, reject("bad_hello", "client_eph_pub must be 32 bytes")
	}
	devicePub, err := validateDeviceKey(hello.DeviceKey)
	if err != nil {
		return nil, nil, err
	}
	deviceID := protocol.DeviceID(uint8(hello.DeviceKey.Alg), hello.DeviceKey.PublicKey) // #nosec G115 -- validateDeviceKey above accepted only the two known algorithms
	isTPM := hello.DeviceKey.Alg == pb.DeviceKeyAlg_DEVICE_KEY_ALG_ECDSA_P256_TPM
	// Whose session this is: the studio's word, never the client's (tickets.go).
	// Checked before the store is read or any key is made for this handshake.
	who, err := g.bind(ctx, &hello, deviceID, now)
	if err != nil {
		return nil, nil, err
	}
	player := who.player

	dev, err := g.store.GetDevice(ctx, deviceID)
	if errors.Is(err, store.ErrNotFound) {
		dev = &store.Device{DeviceID: deviceID, TenantID: hello.TenantId, KeyAlg: int32(hello.DeviceKey.Alg), PublicKey: hello.DeviceKey.PublicKey, FirstSeen: now}
	} else if err != nil {
		return nil, nil, err
	} else if dev.TenantID != hello.TenantId {
		return nil, nil, reject("bad_hello", "device key registered to another tenant")
	}

	// Attestation plan: reuse a bound AK, or enroll the presented one via the EK challenge.
	var attestReq *pb.AttestRequest
	var pending *attest.Enrollment
	var notes []string
	// ekChecked: the EK certificate chain was verified in this handshake. The status stored
	// with the device is from an earlier day and an earlier root bundle; on its own it does
	// not count towards trust 2 and 3.
	ekChecked := false
	if isTPM && hello.TpmAttestationAvailable {
		attestReq = &pb.AttestRequest{Pcrs: windowsPCRs, CertifyDeviceKey: true}
		enr := hello.TpmEnrollment
		switch {
		case enr != nil && len(dev.AKPublic) > 0 && bytes.Equal(enr.AkPublic, dev.AKPublic):
			if rep, err := attest.RecheckEK(enr.EkPublic, enr.EkCerts, enr.EkChainCerts, enr.TpmManufacturer, g.cfg.FetchEKCerts, g.cfg.EKRoots, now, dev.EKPublicSHA256); err != nil {
				notes = append(notes, "EK recheck: "+err.Error())
				dev.EKChain, dev.EKChainRoot = string(ekroots.StatusInvalid), ""
			} else {
				dev.EKCertMatches, dev.EKChain, dev.EKChainRoot = rep.CertMatchesEK, string(rep.ChainStatus), rep.Root
				notes = append(notes, rep.Notes...)
			}
			ekChecked = true
		case enr != nil:
			pending, err = attest.PrepareEnrollment(enr.EkPublic, enr.EkCerts, enr.EkChainCerts, attest.AKParams{
				Public: enr.AkPublic, CreateData: enr.AkCreateData, CreateAttestation: enr.AkCreateAttestation, CreateSignature: enr.AkCreateSignature,
			}, enr.TpmManufacturer, g.cfg.FetchEKCerts, g.cfg.EKRoots, now)
			if err != nil {
				notes = append(notes, "AK enrollment rejected: "+err.Error())
				attestReq = nil
			} else {
				attestReq.EkChallenge = &pb.EkChallenge{ObjectPublic: pending.Challenge.ObjectPublic, Duplicate: pending.Challenge.Duplicate, InSymSeed: pending.Challenge.InSymSeed}
				ekChecked = true
			}
		case len(dev.AKPublic) == 0:
			notes = append(notes, "TPM available but no AK enrollment presented")
			attestReq = nil
		}
	} else if isTPM {
		notes = append(notes, "client reported TPM attestation unavailable")
	}

	ephSecret := randBytes(32)
	ephPub, err := protocol.X25519Public(ephSecret)
	if err != nil {
		return nil, nil, err
	}
	sid := randBytes(protocol.SessionIDLen)
	body := &pb.ChallengeBody{
		ServerNonce: randBytes(protocol.NonceLen), ServerEphPub: ephPub, SessionId: sid, ServerTsMs: uint64(now.UnixMilli()),
		Attest:              attestReq,
		HeartbeatIntervalMs: uint32(g.cfg.HeartbeatInterval.Milliseconds()), HeartbeatTimeoutMs: uint32(g.cfg.HeartbeatTimeout.Milliseconds()), // #nosec G115 -- the configured heartbeat interval and timeout, seconds to minutes
	}
	bodyBytes, err := proto.Marshal(body)
	if err != nil {
		return nil, nil, err
	}
	th := protocol.TranscriptHash(helloBytes, bodyBytes)
	ch, err := proto.Marshal(&pb.Challenge{Body: bodyBytes, ServerSig: ed25519.Sign(g.keys.Identity, protocol.ChallengeSigInput(th)), ServerKeyId: g.keys.IdentityKID})
	if err != nil {
		return nil, nil, err
	}
	if err := ws.Write(ctx, websocket.MessageBinary, append([]byte{protocol.FrameChallenge}, ch...)); err != nil {
		return nil, nil, err
	}
	shared, err := protocol.X25519(ephSecret, hello.ClientEphPub)
	if err != nil {
		return nil, nil, reject("bad_hello", "client ephemeral key: %v", err)
	}
	c2s, s2c, err := protocol.DeriveKeys(shared, th)
	if err != nil {
		return nil, nil, err
	}
	sc = &sealedConn{ws: ws, sid: sid, sendKey: s2c, recvKey: c2s, g: g, sessionID: hex.EncodeToString(sid)}

	proveTimeout := g.cfg.ProveTimeoutNoAttest
	if attestReq != nil {
		ws.SetReadLimit(proveReadLimit)
		proveTimeout = g.cfg.ProveTimeout
	}
	proveFrame, err := readFrame(ctx, ws, proveTimeout, protocol.FrameSealed)
	if err != nil {
		return sc, nil, err
	}
	msg, err := sc.open(proveFrame)
	if err != nil {
		return sc, nil, reject("bad_prove", "%v", err)
	}
	prove := msg.GetProve()
	if prove == nil {
		return sc, nil, reject("bad_prove", "first sealed message must be Prove")
	}
	if !verifyDeviceSig(devicePub, protocol.ProveDigest(th), prove.DeviceSig) {
		return sc, nil, reject("bad_device_sig", "device key signature over the transcript is invalid")
	}
	// Only now is it known that the client holds the device key it named.
	if err := g.spendTicket(ctx, who, now); err != nil {
		return sc, nil, err
	}
	if g.cfg.Bans != nil {
		ban, err := g.cfg.Bans.Refused(ctx, hello.TenantId, player, deviceID)
		if err != nil {
			return sc, nil, err
		}
		if ban != nil {
			refusal, err := protocol.SignBan(g.keys.Identity, g.keys.IdentityKID, &pb.BanRefusalBody{
				SessionId: sc.sid, TenantId: hello.TenantId, PlayerIdHash: player, IssuedAtMs: uint64(now.UnixMilli()), BanRef: ban.Ref,
			})
			if err != nil {
				return sc, nil, err
			}
			by := "device key"
			if ban.PlayerHash == player {
				by = "account"
			}
			return sc, nil, &banRefused{refusal: refusal, ref: ban.Ref, by: by}
		}
	}

	flags := uint64(0)
	if isTPM {
		flags |= protocol.FlagTPMDeviceKey
	}
	var boot *attest.BootResult
	if attestReq != nil {
		f, b, n := g.verifyAttestation(ctx, dev, pending, prove.Attestation, hello.GetEnv(), hello.DeviceKey.PublicKey, protocol.QuoteNonce(th))
		f, n = capUncheckedEK(f, n, ekChecked)
		flags |= f
		boot = b
		notes = append(notes, n...)
	}
	dev.LastSeen = now
	if err := g.store.UpsertDevice(ctx, dev); err != nil {
		return sc, nil, err
	}

	trust := protocol.TrustLevelWithPolicy(flags, g.cfg.RequireDMAProtection)
	expiry := now.Add(g.cfg.TokenTTL)
	claims := protocol.Claims{
		Iss: protocol.TokenIssuer, Tenant: hello.TenantId, PlayerHash: player, DeviceID: deviceID, SessionID: sc.sessionID,
		Iat: protocol.FormatTime(now), Exp: protocol.FormatTime(expiry), TrustLevel: trust, AttestFlags: flags,
		PlayerBound: who.bound,
	}
	if !who.bound {
		notes = append(notes, "no player ticket: the session is unbound and belongs to no account")
	}
	if isTPM {
		// The device key signed this handshake's transcript a moment ago.
		claims.AttestedAt = protocol.FormatTime(now)
	}
	token, err := protocol.SignToken(g.keys.Token, claims)
	if err != nil {
		return sc, nil, err
	}
	rec := store.Session{
		SessionID: sc.sessionID, TenantID: hello.TenantId, PlayerHash: player, DeviceID: deviceID,
		TrustLevel: trust, AttestFlags: flags, CreatedAt: now, ExpiresAt: expiry, LastHeartbeat: now, Bound: who.bound,
	}
	hb = &sessionCtx{claims: claims, expiry: expiry, devicePub: devicePub}
	if err := g.sessions.Start(rec, g.cfg.HeartbeatTimeout); err != nil {
		return sc, nil, err
	}
	// Before the client has its answer, so the studio's matchmaking is never told
	// "normal" about a session that is in the shadow pool. What the client is sent next
	// is the same either way.
	if who.bound && g.cfg.Pool != nil {
		g.cfg.Pool.Connected(ctx, rec)
	}
	if boot != nil {
		a := &store.Attestation{SessionID: rec.SessionID, DeviceID: deviceID, VerifiedAt: now, QuoteOK: boot.QuoteOK, RankedPolicy: boot.Policy.Ranked,
			Failures: strings.Join(boot.Policy.RankedFailures, "; ")}
		if s := boot.Security; s != nil {
			a.SecureBoot, a.HVCI, a.DMAProtection, a.TestSigning, a.KernelDebug, a.BootDebug, a.CodeIntegrity = s.SecureBoot, s.HVCI, flags&protocol.FlagDMAProtection != 0, s.TestSigning, s.KernelDebug, s.BootDebug, s.CodeIntegrity
		}
		if err := g.store.AddAttestation(ctx, a); err != nil {
			g.log.Warn("persist attestation", "err", err)
		}
	}
	if n := g.recordDriverList(ctx, rec, prove.DriverList, protocol.DriverListNonce(th), boot, now); n != "" {
		notes = append(notes, n)
	}
	if err := sc.send(ctx, &pb.ServerMsg{Body: &pb.ServerMsg_Session{Session: &pb.Session{
		SessionToken: token, TrustLevel: trust, AttestFlags: flags, ExpiresAtMs: uint64(expiry.UnixMilli()), Notes: notes, PlayerBound: who.bound,
	}}}); err != nil {
		return sc, nil, err
	}
	g.log.Info("session issued", "session", sc.sessionID, "tenant", hello.TenantId, "player", player, "device", deviceID,
		"player_bound", who.bound, "trust_level", trust, "attest_flags", fmt.Sprintf("%#x", flags), "ak_enrolled_now", pending != nil && flags&protocol.FlagAKBoundToEK != 0,
		"notes", notes, "handshake_ms", g.cfg.Now().Sub(now).Milliseconds())
	return sc, hb, nil
}

// verifyAttestation turns TPM evidence into attest_flags. A failure lowers trust; it never
// fails the handshake (plan §5.4: graceful fallback trust levels).
func (g *Gateway) verifyAttestation(ctx context.Context, dev *store.Device, pending *attest.Enrollment, ev *pb.TpmEvidence, env *pb.EnvReport, deviceSEC1 []byte, nonce [32]byte) (uint64, *attest.BootResult, []string) {
	var notes []string
	if ev == nil {
		return 0, nil, []string{"no TPM evidence in Prove"}
	}
	if ev.Error != "" {
		notes = append(notes, "client: "+ev.Error)
	}
	akPub := dev.AKPublic
	// seen is the device as this handshake's evidence describes it. A newly enrolled AK
	// is written to the stored row only once it has also certified the device key, so an
	// enrollment that fails halfway does not replace a binding that was proven.
	seen := *dev
	if pending != nil {
		if err := pending.VerifyEKCertify(ev.EkCertifyAttest, ev.EkCertifySignature); err != nil {
			return 0, nil, append(notes, "AK-to-EK binding failed: "+err.Error())
		}
		akPub = pending.AKPublic
		seen.AKPublic, seen.BoundVia, seen.EKPublicSHA256, seen.EKCertMatches = pending.AKPublic, "ek-certify", pending.EKPublicSHA256, pending.EK.CertMatchesEK
		seen.EKChain, seen.EKChainRoot = string(pending.EK.ChainStatus), pending.EK.Root
		notes = append(notes, pending.EK.Notes...)
	}
	if len(akPub) == 0 {
		return 0, nil, append(notes, "no bound AK")
	}
	flags := protocol.FlagAKBoundToEK | ekChainFlags(&seen)
	switch ekroots.Status(seen.EKChain) {
	case ekroots.StatusVerified:
		notes = append(notes, "EK certificate chain verified to "+seen.EKChainRoot)
	case ekroots.StatusUnknownVendor:
		notes = append(notes, "EK certificate does not chain to a bundled manufacturer root; trust capped at 1")
	case ekroots.StatusInvalid:
		notes = append(notes, "EK certificate chain invalid; trust capped at 1")
	case ekroots.StatusNoCert:
		notes = append(notes, "no EK certificate for this EK; trust capped at 1")
	default:
		notes = append(notes, "EK certificate chain not checked for this device yet; trust capped at 1")
	}
	if err := attest.VerifyDeviceKeyCertify(akPub, ev.DeviceKeyPublicArea, deviceSEC1, ev.DeviceKeyCertifyAttest, ev.DeviceKeyCertifySignature, nonce[:]); err != nil {
		notes = append(notes, "device key not certified: "+err.Error())
		if pending != nil {
			notes = append(notes, "the new AK is not kept with the device")
		}
	} else {
		flags |= protocol.FlagDeviceKeyCertified
		*dev = seen
	}
	pcrs := make([]attest.PCRValue, 0, len(ev.Pcrs))
	for _, p := range ev.Pcrs {
		pcrs = append(pcrs, attest.PCRValue{Index: int(p.Index), Digest: p.Digest})
	}
	boot := attest.VerifyBootEvidence(akPub, nonce[:], ev.Quote, ev.QuoteSignature, pcrs, ev.EventLog)
	for _, c := range boot.Checks {
		if !c.OK {
			notes = append(notes, c.Name+": "+c.Detail)
		}
	}
	if boot.QuoteOK {
		flags |= protocol.FlagQuoteVerified
		if s := boot.Security; s != nil {
			set := func(cond bool, f uint64) {
				if cond {
					flags |= f
				}
			}
			set(s.SecureBoot, protocol.FlagSecureBoot)
			set(s.HVCI, protocol.FlagHVCI)
			set(!s.TestSigning, protocol.FlagTestSigningOff)
			set(!s.KernelDebug, protocol.FlagKernelDebugOff)
			set(!s.BootDebug, protocol.FlagBootDebugOff)
			set(s.CodeIntegrity == "enabled", protocol.FlagCodeIntegrity)
			switch {
			case s.DMAProtection:
				flags |= protocol.FlagDMAProtection
			case env != nil && env.DmaProtection == pb.DmaProtectionStatus_DMA_PROTECTION_STATUS_ON:
				flags |= protocol.FlagDMAProtection
				notes = append(notes, "Kernel DMA Protection reported by Windows user-mode query (not enforced in PCR 12 VBS policy)")
			}
			if g.cfg.RequireDMAProtection {
				effective := *s
				effective.DMAProtection = flags&protocol.FlagDMAProtection != 0
				boot.Policy = attest.EvaluatePolicy(true, &effective, attest.PolicyOptions{RequireDMAProtection: true})
			}
		}
	}
	notes = append(notes, boot.Policy.RankedFailures...)
	return flags, boot, notes
}

// capUncheckedEK removes the verified-chain flag when the EK certificate chain was not
// verified in this handshake (a bound device that presented no EK).
func capUncheckedEK(flags uint64, notes []string, ekChecked bool) (uint64, []string) {
	if ekChecked || flags&protocol.FlagEKChainVerified == 0 {
		return flags, notes
	}
	return flags &^ protocol.FlagEKChainVerified, append(notes, "EK not presented in this handshake: the stored EK certificate chain status was not re-checked; trust capped at 1")
}

// ekChainFlags maps a device's stored EK chain status to attest_flags.
func ekChainFlags(dev *store.Device) uint64 {
	var f uint64
	if dev.EKCertMatches {
		f |= protocol.FlagEKCertMatches
	}
	switch ekroots.Status(dev.EKChain) {
	case ekroots.StatusVerified:
		if dev.EKCertMatches {
			f |= protocol.FlagEKChainVerified
		}
	case ekroots.StatusUnknownVendor:
		f |= protocol.FlagEKChainUnknownVendor
	case ekroots.StatusInvalid:
		f |= protocol.FlagEKChainInvalid
	}
	return f
}

// serve handles heartbeats until the client leaves or the session is kicked.
func (g *Gateway) serve(ctx context.Context, ws *websocket.Conn, sc *sealedConn, sess *sessionCtx) {
	id := sc.sessionID
	kicked := make(chan string, 1)
	if !g.sessions.Attach(id, func(reason string) { kicked <- reason }) {
		reason := "kicked"
		if s, ok := g.sessions.Get(id); ok && s.KickReason != "" {
			reason = s.KickReason
		}
		kicked <- reason
	}
	defer g.sessions.Detach(id)
	notices := make(chan *pb.EnforcementNotice, maxNoticesPerSession)
	g.sessions.AttachNotices(id, func(n *pb.EnforcementNotice) {
		select {
		case notices <- n:
		default:
		}
	})
	if d := g.cfg.TestNoticeAfter; d > 0 {
		t := time.AfterFunc(d, func() {
			g.Notice(id, pb.EnforcementCategory_ENFORCEMENT_CATEGORY_TEST, pb.EnforcementSeverity_ENFORCEMENT_SEVERITY_NOTICE)
		})
		defer t.Stop()
	}

	limiter := newHeartbeatLimiter(g.cfg.HeartbeatInterval, g.cfg.Now())
	skipped := 0
	link := g.newLink(sess.claims.Tenant, g.cfg.Now())
	again := g.newReattest(sess, sc.sid, g.cfg.Now())
	frames := make(chan []byte)
	readErr := make(chan error, 1)
	go func() {
		for {
			typ, data, err := ws.Read(ctx)
			if err != nil {
				readErr <- err
				return
			}
			if typ != websocket.MessageBinary {
				continue
			}
			select {
			case frames <- data:
			case <-ctx.Done():
				return
			}
		}
	}()

	for {
		select {
		case reason := <-kicked:
			// A notice raised just before the session was ended still reaches the client.
			for pending := true; pending; {
				select {
				case n := <-notices:
					_ = sc.send(ctx, &pb.ServerMsg{Body: &pb.ServerMsg_EnforcementNotice{EnforcementNotice: n}})
				default:
					pending = false
				}
			}
			_ = sc.send(ctx, &pb.ServerMsg{Body: &pb.ServerMsg_Kicked{Kicked: &pb.Kicked{Reason: reason}}})
			ws.Close(websocket.StatusPolicyViolation, "kicked: "+reason) // #nosec G104 -- the connection is being dropped for cause; an error of the closing handshake changes nothing
			return
		case n := <-notices:
			if err := sc.send(ctx, &pb.ServerMsg{Body: &pb.ServerMsg_EnforcementNotice{EnforcementNotice: n}}); err != nil {
				return
			}
		case err := <-readErr:
			if !g.Draining() {
				g.log.Info("client disconnected; heartbeat deadline still running", "session", id, "err", err)
			}
			return
		case frame := <-frames:
			m, err := sc.open(frame)
			if err != nil {
				g.log.Warn("bad client frame", "session", id, "err", err)
				g.sessions.Kick(id, "protocol_violation")
				ws.Close(websocket.StatusPolicyViolation, "protocol violation") // #nosec G104 -- the connection is being dropped for cause; an error of the closing handshake changes nothing
				return
			}
			hbm := m.GetHeartbeat()
			if hbm == nil {
				continue
			}
			if err := validateHeartbeat(hbm); err != nil {
				g.met.heartbeats.With("invalid").Inc()
				g.log.Warn("oversized heartbeat", "session", id, "err", err)
				g.sessions.Kick(id, "protocol_violation")
				ws.Close(websocket.StatusPolicyViolation, "protocol violation") // #nosec G104 -- the connection is being dropped for cause; an error of the closing handshake changes nothing
				return
			}
			// A heartbeat within the allowed rate refreshed the deadline moments ago, so an
			// excess one is acknowledged and otherwise ignored: no store write, no token
			// signature, no analysis.
			repeated := link.received(hbm)
			if !limiter.allow(g.cfg.Now()) {
				g.met.heartbeats.With("rate_limited").Inc()
				link.ignored++
				if skipped++; skipped == 1 {
					g.log.Warn("heartbeats arriving faster than negotiated; extra ones are ignored", "session", id)
				}
				if err := sc.send(ctx, &pb.ServerMsg{Body: &pb.ServerMsg_HeartbeatAck{HeartbeatAck: &pb.HeartbeatAck{}}}); err != nil {
					return
				}
				continue
			}
			ack := &pb.HeartbeatAck{}
			var newExpiry time.Time
			now := g.cfg.Now()
			attested, trustChanged := again.observe(hbm, ack, now)
			again.apply(&sess.claims)
			if trustChanged {
				if again.expired {
					g.met.reattest.With("expired").Inc()
				} else {
					g.met.reattest.With("renewed").Inc()
				}
				g.sessions.SetTrust(id, sess.claims.TrustLevel, sess.claims.AttestFlags, again.attestedAt)
				g.log.Info("session attestation", "session", id, "expired", again.expired, "trust_level", sess.claims.TrustLevel,
					"attest_flags", fmt.Sprintf("%#x", sess.claims.AttestFlags), "last_answer", again.attestedAt.UTC().Format(time.RFC3339))
			}
			// A token that says more than is true now is replaced at once, not when it
			// is about to run out.
			if trustChanged || sess.expiry.Sub(now) < g.cfg.RenewBefore {
				c := sess.claims
				newExpiry = now.Add(g.cfg.TokenTTL)
				c.Iat, c.Exp = protocol.FormatTime(now), protocol.FormatTime(newExpiry)
				if tok, err := protocol.SignToken(g.keys.Token, c); err == nil {
					ack.RenewedToken, ack.RenewedExpiresAtMs = tok, uint64(newExpiry.UnixMilli())
					sess.claims, sess.expiry = c, newExpiry
				}
			}
			if !g.sessions.Heartbeat(id, newExpiry) {
				continue // already kicked; the kicked channel delivers the notice
			}
			seen := link.observe(ctx, sc, hbm, repeated, ack, now)
			seen.Attest, seen.AttestExpired = attested, trustChanged && again.expired
			result := "accepted"
			if d := g.cfg.Detections; d != nil {
				if rec, ok := g.sessions.Get(id); ok && !d.HeartbeatFrom(rec, hbm, seen) {
					// Not analysed: the pipeline was busy. The next heartbeat says so.
					link.ignored++
					result = "not_analysed"
				}
			}
			g.met.heartbeats.With(result).Inc()
			if s := hbm.Sched; s != nil {
				g.log.Debug("heartbeat", "session", id, "activity", hbm.Activity, "worker_cpu_ms", float64(s.WorkerCpuNs)/1e6,
					"slices", s.Slices, "frames", s.Frames, "findings", len(hbm.Findings))
			}
			if err := sc.send(ctx, &pb.ServerMsg{Body: &pb.ServerMsg_HeartbeatAck{HeartbeatAck: ack}}); err != nil {
				return
			}
		}
	}
}
