package gateway

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"google.golang.org/protobuf/proto"

	pb "carthago/backend/gen/carthago/v1"
	"carthago/backend/internal/protocol"
	"carthago/backend/internal/store"
)

func fetchPublicKeys(t *testing.T, baseURL string) PublicKeys {
	t.Helper()
	resp, err := http.Get(baseURL + "/v1/keys") // #nosec G107 -- local httptest server URL in unit test
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1/keys: status %d", resp.StatusCode)
	}
	var pk PublicKeys
	if err := json.NewDecoder(resp.Body).Decode(&pk); err != nil {
		t.Fatal(err)
	}
	return pk
}

func verifyTokenWithPublished(pk PublicKeys, token string) (*protocol.Claims, string, error) {
	keys := make(map[string]ed25519.PublicKey, len(pk.TokenKeys))
	for _, k := range pk.TokenKeys {
		raw, err := hex.DecodeString(k.PublicKey)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return nil, "", fmt.Errorf("bad published key %s", k.KID)
		}
		keys[k.KID] = ed25519.PublicKey(raw)
	}
	claims, err := protocol.VerifyToken(keys, token, time.Now(), 30*time.Second)
	if err != nil {
		return nil, "", err
	}
	// Extract the kid that verified the token.
	for kid, pub := range keys {
		if _, err := protocol.VerifyToken(map[string]ed25519.PublicKey{kid: pub}, token, time.Now(), 30*time.Second); err == nil {
			return claims, kid, nil
		}
	}
	return claims, "", nil
}

// handshakeWithIdentityPins performs a client handshake verifying the gateway Challenge
// against a list of pinned server identity keys (simulating a game build carrying
// current + backup identity pins during rotation).
func handshakeWithIdentityPins(t *testing.T, srvURL string, pins []ed25519.PublicKey) (*pb.Session, string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	wsURL := "ws" + strings.TrimPrefix(srvURL, "http") + "/v1/client"
	ws, _, err := websocket.Dial(ctx, wsURL, nil)
	if err != nil {
		return nil, "", err
	}
	defer ws.Close(websocket.StatusNormalClosure, "")

	dk := softwareKey()
	devID := protocol.DeviceID(uint8(dk.alg), dk.pub)
	ticket, err := protocol.IssueTicket(protocol.TicketKey(serverKey), protocol.NewTicket("demo", "player-rot", devID, time.Now(), time.Minute))
	if err != nil {
		return nil, "", err
	}
	eph := make([]byte, 32)
	if _, err := rand.Read(eph); err != nil {
		return nil, "", err
	}
	ephPub, err := protocol.X25519Public(eph)
	if err != nil {
		return nil, "", err
	}
	helloBytes, err := proto.Marshal(&pb.Hello{
		ProtocolVersion: 1,
		SdkVersion:      "rot-test",
		TenantId:        "demo",
		BuildId:         "b1",
		ClientEphPub:    ephPub,
		DeviceKey:       &pb.DeviceKey{Alg: dk.alg, PublicKey: dk.pub},
		PlayerIdHash:    "player-rot",
		ClientTsMs:      uint64(time.Now().UnixMilli()),
		PlayerTicket:    ticket,
	})
	if err != nil {
		return nil, "", err
	}
	if err := ws.Write(ctx, websocket.MessageBinary, append([]byte{protocol.FrameHello}, helloBytes...)); err != nil {
		return nil, "", err
	}
	_, chFrame, err := ws.Read(ctx)
	if err != nil {
		return nil, "", err
	}
	if len(chFrame) == 0 || chFrame[0] != protocol.FrameChallenge {
		return nil, "", fmt.Errorf("unexpected frame type %v", chFrame)
	}
	var ch pb.Challenge
	if err := proto.Unmarshal(chFrame[1:], &ch); err != nil {
		return nil, "", err
	}
	var matched ed25519.PublicKey
	for _, pin := range pins {
		if protocol.KeyID(pin) == ch.ServerKeyId {
			matched = pin
			break
		}
	}
	if matched == nil {
		return nil, ch.ServerKeyId, fmt.Errorf("challenge signed by unpinned server_key_id %q", ch.ServerKeyId)
	}
	th := protocol.TranscriptHash(helloBytes, ch.Body)
	if !ed25519.Verify(matched, protocol.ChallengeSigInput(th), ch.ServerSig) {
		return nil, ch.ServerKeyId, errors.New("challenge signature invalid")
	}
	var body pb.ChallengeBody
	if err := proto.Unmarshal(ch.Body, &body); err != nil {
		return nil, ch.ServerKeyId, err
	}
	shared, err := protocol.X25519(eph, body.ServerEphPub)
	if err != nil {
		return nil, ch.ServerKeyId, err
	}
	c2s, s2c, err := protocol.DeriveKeys(shared, th)
	if err != nil {
		return nil, ch.ServerKeyId, err
	}
	c := &testClient{t: t, ws: ws, sid: body.SessionId, c2s: c2s, s2c: s2c}
	c.send(&pb.ClientMsg{Body: &pb.ClientMsg_Prove{Prove: &pb.Prove{DeviceSig: dk.sign(protocol.ProveDigest(th))}}})
	msg, err := c.recv()
	if err != nil {
		return nil, ch.ServerKeyId, err
	}
	if msg.GetSession() == nil {
		return nil, ch.ServerKeyId, fmt.Errorf("expected Session, got %+v", msg)
	}
	return msg.GetSession(), ch.ServerKeyId, nil
}

// Rehearsal of BE-07 / OPS-04: zero-downtime 3-phase session-token key rotation
// (stage -> promote -> retire) across gateway restarts and multi-key game servers,
// without any game client update.
func TestTokenKeyRotationEndToEnd(t *testing.T) {
	dir := t.TempDir()
	st := store.NewMemory()
	startGW := func() (*httptest.Server, *Keys) {
		k, err := LoadOrCreateKeys(dir)
		if err != nil {
			t.Fatal(err)
		}
		k.TLSPins = []string{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
		if err := k.WritePublic(filepath.Join(dir, "public-keys.json")); err != nil {
			t.Fatal(err)
		}
		gw := New(Config{
			Tenants: map[string]string{"demo": serverKey},
			// Short intervals so test finishes fast.
			HeartbeatInterval: 100 * time.Millisecond, HeartbeatTimeout: time.Second,
			TokenTTL: 5 * time.Minute, RenewBefore: time.Minute,
		}, k, st, slog.New(slog.NewTextHandler(io.Discard, nil)))
		srv := httptest.NewServer(gw.Handler())
		return srv, k
	}

	// Phase 0: initial state, one token key.
	srv0, k0 := startGW()
	oldKID := k0.TokenKID
	idPin := k0.Identity.Public().(ed25519.PublicKey)
	pk0 := fetchPublicKeys(t, srv0.URL)
	if len(pk0.TokenKeys) != 1 || pk0.TokenKeys[0].KID != oldKID {
		t.Fatalf("phase 0 token_keys: %+v", pk0.TokenKeys)
	}
	srv0.Close()

	// Phase 1: stage next token key -> public-keys.json & /v1/keys list [old, next],
	// gateway still signs with old key.
	kStaged, err := RotateTokenKey(dir, PhaseStage)
	if err != nil {
		t.Fatal(err)
	}
	newKID := kStaged.NextTokenKID
	if newKID == "" || newKID == oldKID {
		t.Fatalf("staged kid invalid: old=%s new=%s", oldKID, newKID)
	}
	// Verify TLSPins was preserved in public-keys.json on disk.
	if pins := readExistingTLSPins(filepath.Join(dir, "public-keys.json")); len(pins) != 1 {
		t.Fatalf("tls_spki_sha256 lost during stage: %v", pins)
	}
	srv1, _ := startGW()
	pk1 := fetchPublicKeys(t, srv1.URL)
	if len(pk1.TokenKeys) != 2 {
		t.Fatalf("phase 1 token_keys want 2, got %+v", pk1.TokenKeys)
	}
	sessOld, _, err := handshakeWithIdentityPins(t, srv1.URL, []ed25519.PublicKey{idPin})
	if err != nil {
		t.Fatalf("phase 1 handshake: %v", err)
	}
	if _, kid, err := verifyTokenWithPublished(pk1, sessOld.SessionToken); err != nil || kid != oldKID {
		t.Fatalf("phase 1 token verify: kid=%s want %s err=%v", kid, oldKID, err)
	}
	srv1.Close()

	// Phase 2: promote -> gateway now signs with new key while /v1/keys lists [new, old].
	// Game servers accept BOTH already-minted old tokens and newly minted tokens!
	if _, err := RotateTokenKey(dir, PhasePromote); err != nil {
		t.Fatal(err)
	}
	srv2, _ := startGW()
	pk2 := fetchPublicKeys(t, srv2.URL)
	if len(pk2.TokenKeys) != 2 || pk2.TokenKeys[0].KID != newKID || pk2.TokenKeys[1].KID != oldKID {
		t.Fatalf("phase 2 token_keys want [%s, %s], got %+v", newKID, oldKID, pk2.TokenKeys)
	}
	sessNew, _, err := handshakeWithIdentityPins(t, srv2.URL, []ed25519.PublicKey{idPin})
	if err != nil {
		t.Fatalf("phase 2 handshake: %v", err)
	}
	if _, kid, err := verifyTokenWithPublished(pk2, sessNew.SessionToken); err != nil || kid != newKID {
		t.Fatalf("phase 2 new token verify: kid=%s want %s err=%v", kid, newKID, err)
	}
	if _, kid, err := verifyTokenWithPublished(pk2, sessOld.SessionToken); err != nil || kid != oldKID {
		t.Fatalf("phase 2 old token must still verify during overlap: kid=%s err=%v", kid, err)
	}
	srv2.Close()

	// Phase 3: retire -> token.prev.key removed; /v1/keys lists only [new].
	// Old token is now rejected while new token still verifies.
	if _, err := RotateTokenKey(dir, PhaseRetire); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "token.prev.key")); !os.IsNotExist(err) {
		t.Fatalf("token.prev.key still exists after retire: %v", err)
	}
	srv3, _ := startGW()
	defer srv3.Close()
	pk3 := fetchPublicKeys(t, srv3.URL)
	if len(pk3.TokenKeys) != 1 || pk3.TokenKeys[0].KID != newKID {
		t.Fatalf("phase 3 token_keys want [%s], got %+v", newKID, pk3.TokenKeys)
	}
	if _, kid, err := verifyTokenWithPublished(pk3, sessNew.SessionToken); err != nil || kid != newKID {
		t.Fatalf("phase 3 new token verify: kid=%s err=%v", kid, err)
	}
	if _, _, err := verifyTokenWithPublished(pk3, sessOld.SessionToken); err == nil {
		t.Fatal("phase 3 old token should be rejected after retire")
	}
}

// Rehearsal of BE-07 / OPS-04: 3-phase server-identity key rotation (stage -> promote ->
// retire). Clients carrying both pins ([old, new]) connect seamlessly across promote,
// while clients pinned only to the old single key are rejected after promote.
func TestIdentityKeyRotationEndToEnd(t *testing.T) {
	dir := t.TempDir()
	st := store.NewMemory()
	startGW := func() (*httptest.Server, *Keys) {
		k, err := LoadOrCreateKeys(dir)
		if err != nil {
			t.Fatal(err)
		}
		gw := New(Config{
			Tenants:           map[string]string{"demo": serverKey},
			HeartbeatInterval: 100 * time.Millisecond, HeartbeatTimeout: time.Second,
			TokenTTL: 5 * time.Minute, RenewBefore: time.Minute,
		}, k, st, slog.New(slog.NewTextHandler(io.Discard, nil)))
		return httptest.NewServer(gw.Handler()), k
	}

	srv0, k0 := startGW()
	oldPin := k0.Identity.Public().(ed25519.PublicKey)
	oldKID := k0.IdentityKID
	srv0.Close()

	// Phase 1: stage next identity key -> /v1/keys publishes server_identity_backup.
	k1, err := RotateIdentityKey(dir, PhaseStage)
	if err != nil {
		t.Fatal(err)
	}
	newPin := k1.NextIdentity.Public().(ed25519.PublicKey)
	newKID := k1.NextIdentityKID
	srv1, _ := startGW()
	pk1 := fetchPublicKeys(t, srv1.URL)
	if pk1.ServerIdentity.KID != oldKID || pk1.ServerIdentityBackup == nil || pk1.ServerIdentityBackup.KID != newKID {
		t.Fatalf("phase 1 identity keys: active=%+v backup=%+v", pk1.ServerIdentity, pk1.ServerIdentityBackup)
	}
	// Both single-pin (old) and dual-pin ([old, new]) clients connect before promote.
	if _, kid, err := handshakeWithIdentityPins(t, srv1.URL, []ed25519.PublicKey{oldPin}); err != nil || kid != oldKID {
		t.Fatalf("phase 1 single-pin handshake: kid=%s err=%v", kid, err)
	}
	if _, kid, err := handshakeWithIdentityPins(t, srv1.URL, []ed25519.PublicKey{oldPin, newPin}); err != nil || kid != oldKID {
		t.Fatalf("phase 1 dual-pin handshake: kid=%s err=%v", kid, err)
	}
	srv1.Close()

	// Phase 2: promote -> gateway signs Challenges with new identity key.
	// Dual-pin client connects seamlessly; old single-pin client fails pin check.
	if _, err := RotateIdentityKey(dir, PhasePromote); err != nil {
		t.Fatal(err)
	}
	srv2, _ := startGW()
	pk2 := fetchPublicKeys(t, srv2.URL)
	if pk2.ServerIdentity.KID != newKID || pk2.ServerIdentityBackup != nil {
		t.Fatalf("phase 2 identity keys: active=%+v backup=%+v", pk2.ServerIdentity, pk2.ServerIdentityBackup)
	}
	if _, kid, err := handshakeWithIdentityPins(t, srv2.URL, []ed25519.PublicKey{oldPin, newPin}); err != nil || kid != newKID {
		t.Fatalf("phase 2 dual-pin handshake failed: kid=%s err=%v", kid, err)
	}
	if _, _, err := handshakeWithIdentityPins(t, srv2.URL, []ed25519.PublicKey{oldPin}); err == nil {
		t.Fatal("phase 2 old single-pin client should have failed verification")
	}
	srv2.Close()

	// Phase 3: retire -> identity.prev.key removed; new single-pin client connects.
	if _, err := RotateIdentityKey(dir, PhaseRetire); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "identity.prev.key")); !os.IsNotExist(err) {
		t.Fatalf("identity.prev.key still exists after retire: %v", err)
	}
	srv3, _ := startGW()
	defer srv3.Close()
	if _, kid, err := handshakeWithIdentityPins(t, srv3.URL, []ed25519.PublicKey{newPin}); err != nil || kid != newKID {
		t.Fatalf("phase 3 new single-pin handshake: kid=%s err=%v", kid, err)
	}
}

func TestForceKeyRotationRevokesImmediately(t *testing.T) {
	dir := t.TempDir()
	k0, err := LoadOrCreateKeys(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := RotateTokenKey(dir, PhaseStage); err != nil {
		t.Fatal(err)
	}
	kTok, err := RotateTokenKey(dir, PhaseForce)
	if err != nil {
		t.Fatal(err)
	}
	if kTok.TokenKID == k0.TokenKID || kTok.NextToken != nil || kTok.PrevToken != nil {
		t.Fatalf("force token rotation left old or overlap keys: %+v", kTok.Public())
	}
	if _, err := RotateIdentityKey(dir, PhaseStage); err != nil {
		t.Fatal(err)
	}
	kID, err := RotateIdentityKey(dir, PhaseForce)
	if err != nil {
		t.Fatal(err)
	}
	if kID.IdentityKID == k0.IdentityKID || kID.NextIdentity != nil || kID.PrevIdentity != nil {
		t.Fatalf("force identity rotation left old or overlap keys: %+v", kID.Public())
	}
}
