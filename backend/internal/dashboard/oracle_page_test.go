package dashboard

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"carthago/backend/internal/analyzer"
	"carthago/backend/internal/protocol"
	"carthago/backend/internal/store"
)

func TestOracleIntelligencePage(t *testing.T) {
	f := newOracleFixture(t, testOracle)
	ctx := context.Background()

	// Signed-out requests must redirect to /login.
	if w := f.do("GET", "/oracle", nil, nil, nil); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/login" {
		t.Fatalf("signed-out /oracle: %d %q", w.Code, w.Header().Get("Location"))
	}

	// Add a multi-session toggle cheater with trust downgrade.
	for i, sc := range []float64{0.04, 0.06, 0.92} {
		sid := "tog-" + itoa(i+1)
		tl := uint32(protocol.TrustRankedBoot)
		band := store.OracleBandClear
		if sc > 0.5 {
			tl = protocol.TrustSoftware
			band = store.OracleBandReview
		}
		_ = f.st.PutSession(ctx, &store.Session{
			SessionID: sid, TenantID: "demo", PlayerHash: "toggler", DeviceID: "dtog",
			TrustLevel: tl, State: store.SessionClosed,
			CreatedAt: f.now.Add(time.Duration(i-4) * time.Hour), LastHeartbeat: f.now.Add(time.Duration(i-4) * time.Hour),
		})
		_ = f.st.PutOracleScore(ctx, &store.OracleScore{
			TenantID: "demo", SessionID: sid, PlayerHash: "toggler", ModelID: "cob-0123456789ab",
			FeatureVersion: 1, Score: sc, Band: band, Signals: `[]`, Features: secretFeatures,
			UpdatedAt: f.now.Add(time.Duration(i-4) * time.Hour),
		})
	}
	_ = f.st.AddEvidence(ctx, []store.Evidence{
		{TenantID: "demo", PlayerHash: "toggler", SessionID: "tog-3", Source: store.SourceGameplay, Rule: "angle_snap", Mechanism: analyzer.MechGameplay, Severity: 3, Score: 0.85, ObservedAt: f.now.Add(-time.Hour)},
	})

	// Add a reviewer label on carol so leaderboard and calibration show real numbers.
	_ = f.st.SetSessionLabel(ctx, &store.SessionLabel{
		TenantID: "demo", SessionID: "cccc3333", PlayerHash: "carol",
		Label: store.LabelConfirmedCheat, CheatType: "aim_assistance", Reviewer: "ada", LabelledAt: f.now,
	}, store.LabelSet, "")

	c := f.login(t, "demo", "demo-key")
	w := f.do("GET", "/oracle", c, nil, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("GET /oracle: %d %s", w.Code, w.Body.String())
	}
	body := w.Body.String()

	for _, want := range []string{
		"<h1>Carthago Oracle</h1>",
		"Priority triage queue",
		"Toggle &amp; escalation watchlist",
		"Signal precision leaderboard",
		"Calibration &amp; reviewer agreement health",
		"Ban-learned cheat proposals",
		"toggler",
		"Toggle spike",
		"Ranked boot → Software",
		`<span class="tag bad">toggle</span>`,
		`<svg class="spark"`,
		"blind review",
		"Gameplay analysis",
		"100.0%",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("/oracle missing %q", want)
		}
	}

	// Blind review: bob's unlabelled local AI opinion must NOT leak on /oracle.
	for _, secret := range []string{"The client reported patched game code", "Client tampering", "82%"} {
		if strings.Contains(body, secret) {
			t.Errorf("/oracle leaked unlabelled AI opinion (%q)", secret)
		}
	}

	// CSP & markup hygiene: no inline style or script.
	for _, bad := range []string{"<script", " style=", "onclick", "javascript:"} {
		if strings.Contains(body, bad) {
			t.Errorf("/oracle contains forbidden markup %q", bad)
		}
	}

	// Tenant isolation: rival studio sees only its own player, never demo's toggler or bob.
	rival := f.login(t, "rival", "rival-key")
	rbody := f.do("GET", "/oracle?all=1", rival, nil, nil).Body.String()
	if !strings.Contains(rbody, "rival-player") {
		t.Error("rival /oracle missing rival-player")
	}
	for _, leak := range []string{"toggler", "bob", "carol", "alice"} {
		if strings.Contains(rbody, leak) {
			t.Errorf("rival /oracle leaked demo player %q", leak)
		}
	}
}

func TestSessionEvidenceBriefRespectsBlindReview(t *testing.T) {
	f := newOracleFixture(t, testOracle)
	c := f.login(t, "demo", "demo-key")

	// Before bob's session is labelled, its AI opinion AND evidence brief recommendation stay hidden.
	body := f.do("GET", "/sessions/bbbb2222", c, nil, nil).Body.String()
	if !strings.Contains(body, "The case brief and triage recommendation stay hidden alongside the AI opinion") {
		t.Error("unlabelled session with AI opinion did not gate the evidence brief")
	}
	if strings.Contains(body, "<h3>Why flagged</h3>") {
		t.Error("unlabelled session with AI opinion rendered Why flagged before reviewer labelled")
	}

	// Once reviewer saves a label, both AI opinion and Evidence Brief appear.
	tok := f.csrf(t, c, "bbbb2222")
	w := f.do("POST", "/sessions/bbbb2222/label", c, url.Values{"csrf": {tok}, "label": {"confirmed_cheat"}, "cheat_type": {"client_tampering"}, "reviewer": {"Ada"}}, sameSiteHdr)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("save label: %d", w.Code)
	}
	body = f.do("GET", "/sessions/bbbb2222", c, nil, nil).Body.String()
	for _, want := range []string{"<h3>Evidence brief</h3>", "<h3>Why flagged</h3>", "<h3>Counter-evidence &amp; caution notes</h3>", "Code integrity fired on code_patch"} {
		if !strings.Contains(body, want) {
			t.Errorf("labelled session page missing %q", want)
		}
	}
}
