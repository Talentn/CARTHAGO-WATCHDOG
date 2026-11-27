package gateway

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	pb "carthago/backend/gen/carthago/v1"
	"carthago/backend/internal/analyzer"
	"carthago/backend/internal/bans"
	"carthago/backend/internal/store"
)

// A gateway as it starts, with the ban policy off: a client that reports strong evidence
// gets its notice, the evidence is on record with its tier, and nobody is banned. The
// session goes on, and the next handshake of the account and the device key is taken.
func TestDefaultGatewayBansNobody(t *testing.T) {
	e := newBanEnv(t, false)
	ctx := context.Background()
	if p := e.bans.Policy(); p.Mode != bans.ModeOff {
		t.Fatalf("the policy of a new ban service: %s", p)
	}
	key := softwareKey()
	c, err := handshake(t, e.env, key, false)
	if err != nil {
		t.Fatal(err)
	}
	sess := sessionOf(t, e.env, c)
	// Strong findings about the renderer library and its code.
	patch := &pb.Finding{Code: uint32(pb.FindingCode_FINDING_CODE_CODE_PATCH), A: 0x1000, B: 0x10, Detail: "OPENGL32.dll>glBegin"}
	sendFindings(c, rendererFinding(), patch)
	if n := recvNotice(t, c); n == nil {
		t.Fatal("no notice for strong evidence")
	}
	// The session is still served.
	c.send(&pb.ClientMsg{Body: &pb.ClientMsg_Heartbeat{Heartbeat: &pb.Heartbeat{}}})
	deadline := time.Now().Add(3 * time.Second)
	for {
		rows, _ := e.st.ListEvidence(ctx, "demo", store.EvidenceFilter{SessionID: sess.SessionID, MinTier: int(analyzer.TierStrong), Limit: 10})
		if len(rows) >= 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the strong evidence was not recorded")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if s, ok := e.gw.Sessions().Get(sess.SessionID); !ok || s.State != store.SessionActive {
		t.Fatalf("the session was ended: %+v", s)
	}
	list, _ := e.st.ListBans(ctx, "demo", 0)
	props, _ := e.st.ListBanProposals(ctx, "demo", "", 0)
	if len(list) != 0 || len(props) != 0 {
		t.Fatalf("bans %+v, proposals %+v", list, props)
	}
	if got, _ := e.bans.Refused(ctx, "demo", "player-1", sess.DeviceID); got != nil {
		t.Fatalf("refused: %+v", got)
	}
	c2, err := handshake(t, e.env, key, false)
	if err != nil || c2 == nil {
		t.Fatalf("the next handshake of the same account and device key: %v", err)
	}
	// What a reviewer sees: the evidence amounts to something, and the decision is theirs.
	a, err := e.bans.Assess(ctx, "demo", "player-1", time.Now())
	if err != nil || a.Tier < analyzer.TierStrong {
		t.Fatalf("assessment: %+v %v", a, err)
	}
}

// Under an explicit policy the gateway's ban is temporary: it refuses the next handshake
// with a signed refusal, and stops refusing when its time is over.
func TestPolicyBanIsTemporaryOverTheWire(t *testing.T) {
	e := newBanEnv(t, true)
	ctx := context.Background()
	key := softwareKey()
	c, err := handshake(t, e.env, key, false)
	if err != nil {
		t.Fatal(err)
	}
	sendFindings(c, rendererFinding())
	if reason, _ := recvKick(t, c); reason != bans.KickReason {
		t.Fatalf("session ended with %q", reason)
	}
	list, _ := e.st.ListBans(ctx, "demo", 0)
	if len(list) != 1 || !list[0].Automatic() || !list[0].Temporary() || list[0].ExpiresAt.Sub(list[0].EffectiveAt) > store.MaxAutomaticBan {
		t.Fatalf("bans: %+v", list)
	}
	c, err = handshake(t, e.env, key, false)
	if body := refusal(t, e.env, c, err); body.BanRef != list[0].Ref {
		t.Fatalf("refusal: %v", body)
	}
	// The ban's time is over.
	e.bans.Now = func() time.Time { return list[0].ExpiresAt.Add(time.Second) }
	if _, err := handshake(t, e.env, key, false); err != nil {
		t.Fatalf("a handshake after the ban ended: %v", err)
	}
}

// The appeals API takes the studio's server key, files an appeal only for the player the
// ban is on, and tells the studio's backend the state and nothing of the reviewer's note.
func TestAppealsAPI(t *testing.T) {
	e := newBanEnv(t, false)
	ctx := context.Background()
	b, _, err := e.bans.Ban(ctx, bans.Request{Session: store.Session{SessionID: "s1", TenantID: "demo", PlayerHash: "max", DeviceID: "d1"}, By: "rev", Reason: "seen on video"})
	if err != nil {
		t.Fatal(err)
	}
	call := func(method, path, key, body string) (int, map[string]any) {
		t.Helper()
		req, _ := http.NewRequest(method, e.srv.URL+path, strings.NewReader(body))
		if key != "" {
			req.Header.Set("Authorization", "Bearer "+key)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		out := map[string]any{}
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
	appeal := `{"ban_ref":"` + b.Ref + `","player_id_hash":"max","statement":"I was not\u0000 playing\nthat day"}`
	for _, key := range []string{"", "nope"} {
		if code, _ := call("POST", "/v1/appeals", key, appeal); code != http.StatusUnauthorized {
			t.Errorf("POST /v1/appeals with key %q: %d, want 401", key, code)
		}
		if code, _ := call("GET", "/v1/appeals?ban_ref="+b.Ref+"&player_id_hash=max", key, ""); code != http.StatusUnauthorized {
			t.Errorf("GET /v1/appeals with key %q: %d, want 401", key, code)
		}
	}
	for name, body := range map[string]string{
		"another player": `{"ban_ref":"` + b.Ref + `","player_id_hash":"zed","statement":"x"}`,
		"no such ban":    `{"ban_ref":"CW-NONE-NONE","player_id_hash":"max","statement":"x"}`,
	} {
		if code, _ := call("POST", "/v1/appeals", serverKey, body); code != http.StatusNotFound {
			t.Errorf("%s: %d, want 404", name, code)
		}
	}
	for name, body := range map[string]string{
		"an unknown field": `{"ban_ref":"` + b.Ref + `","player_id_hash":"max","lift":true}`,
		"no player":        `{"ban_ref":"` + b.Ref + `"}`,
		"not JSON":         `lift it`,
	} {
		if code, _ := call("POST", "/v1/appeals", serverKey, body); code != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", name, code)
		}
	}
	code, out := call("POST", "/v1/appeals", serverKey, appeal)
	if code != http.StatusCreated || out["status"] != store.AppealOpen || out["ban_ref"] != b.Ref {
		t.Fatalf("appeal: %d %v", code, out)
	}
	if code, again := call("POST", "/v1/appeals", serverKey, appeal); code != http.StatusOK || again["id"] != out["id"] {
		t.Fatalf("the same appeal again: %d %v", code, again)
	}
	open, _ := e.st.ListBanAppeals(ctx, "demo", store.AppealOpen, 0, 0)
	if len(open) != 1 || open[0].Statement != "I was not playing that day" || open[0].PlayerHash != "max" {
		t.Fatalf("stored appeal: %+v", open)
	}
	// It changes nothing by itself.
	if got, _ := e.bans.Refused(ctx, "demo", "max", "d1"); got == nil {
		t.Fatal("an appeal lifted the ban")
	}
	if _, _, err := e.bans.DecideAppeal(ctx, "demo", open[0].ID, "bea", false, false, "the reviewer's private note"); err != nil {
		t.Fatal(err)
	}
	code, out = call("GET", "/v1/appeals?ban_ref="+b.Ref+"&player_id_hash=max", serverKey, "")
	if code != http.StatusOK || out["status"] != store.AppealUpheld || out["decided_ms"] == nil {
		t.Fatalf("state: %d %v", code, out)
	}
	if raw, _ := json.Marshal(out); strings.Contains(string(raw), "private note") || strings.Contains(string(raw), "bea") {
		t.Fatalf("the answer carries the reviewer's note or name: %s", raw)
	}
	if code, _ := call("GET", "/v1/appeals?ban_ref="+b.Ref+"&player_id_hash=zed", serverKey, ""); code != http.StatusNotFound {
		t.Errorf("another player's state: %d, want 404", code)
	}
	if code, _ := call("POST", "/v1/appeals", serverKey, appeal); code != http.StatusTooManyRequests {
		t.Errorf("an appeal right after one was upheld: %d, want 429", code)
	}
}
