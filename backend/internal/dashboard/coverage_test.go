package dashboard

import (
	"context"
	"strings"
	"testing"
	"time"

	"carthago/backend/internal/protocol"
	"carthago/backend/internal/store"
)

// The session page says how much the scanner accounts for, in words a reviewer can act
// on, and says that none of it counts toward a ban.
func TestSessionPageShowsScanCoverage(t *testing.T) {
	f := newOracleFixture(t, testOracle)
	ctx := context.Background()
	f.addUser(t, "demo", "rev", store.RoleReviewer, goodPW)
	rev := f.signIn(t, "demo", "rev", goodPW)
	now := time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)
	put := func(id, level, note, link, coverage string) {
		if err := f.st.PutTelemetry(ctx, &store.Telemetry{SessionID: id, UpdatedAt: now, CoverageLevel: level, CoverageNote: note, Link: link, Coverage: coverage}); err != nil {
			t.Fatal(err)
		}
	}
	put("aaaa1111", "full", "", `{"seq":41,"scanner":"running","ticks":9000,"sdk":"`+strings.Repeat("ab", 32)+`","sdk_build":"registered","answers":true,"asked":7,"ok":7}`,
		`[{"job":"modules","runs":40,"overruns":0}]`)
	put("bbbb2222", "degraded", "no coverage from: handles; 2 of 5 scan challenges not answered as expected",
		`{"seq":90,"missing":4,"stale":1,"scanner":"running","suspended":1,"sdk":"`+strings.Repeat("cd", 32)+`","sdk_build":"unregistered","answers":true,"asked":5,"ok":3,"missed":1,"mismatch":1}`,
		`[{"job":"modules","runs":40,"overruns":0,"failed":2,"last_fail":3},{"job":"handles","runs":0,"overruns":0,"failed":6,"last_fail":2,"unavailable":true},{"job":"memory","runs":0,"overruns":0,"failed":3,"last_fail":2}]`)
	put("cccc3333", "unknown", "the client does not report its scanner (an SDK from before it could)", `{}`, ``)

	for id, wants := range map[string][]string{
		"aaaa1111": {"<b>full</b>", "numbered to 41", "0 missing", "7 asked", "7 answered as expected", "</span> registered", "never counted toward a ban"},
		"bbbb2222": {`<b class="bad">degraded</b>`, "no coverage from: handles", "4 missing", "1 stale", "worker suspended", "1 missed, 1 wrong", "not a registered build",
			"cannot work on this PC", "no pass observed: the system refused access", "2 failed: a read failed"},
		"cccc3333": {"<b>unknown</b>", "not reported by this client", "not numbered by this client", "this client does not answer them"},
	} {
		body := f.get(rev, "/sessions/"+id).Body.String()
		for _, want := range wants {
			if !strings.Contains(body, want) {
				t.Errorf("%s: the page lacks %q", id, want)
			}
		}
	}
	// A session from before the gateway recorded coverage shows unknown, not full.
	if err := f.st.PutTelemetry(ctx, &store.Telemetry{SessionID: "aaaa1111", UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if body := f.get(rev, "/sessions/aaaa1111").Body.String(); !strings.Contains(body, "<b>unknown</b>") || strings.Contains(body, "<b>full</b>") {
		t.Error("a session without a recorded coverage level is not shown as unknown")
	}
}

// A session whose attestation ran out says so where its trust is shown, with how often
// the device key answered again, and level 3 is not described as a clean player.
func TestSessionPageShowsAttestationRenewal(t *testing.T) {
	f := newOracleFixture(t, testOracle)
	ctx := context.Background()
	f.addUser(t, "demo", "rev", store.RoleReviewer, goodPW)
	rev := f.signIn(t, "demo", "rev", goodPW)
	now := time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)

	ranked := f.get(rev, "/sessions/aaaa1111").Body.String()
	for _, want := range []string{"says nothing about what runs since"} {
		if !strings.Contains(ranked, want) {
			t.Errorf("level 3: the page lacks %q", want)
		}
	}
	if strings.Contains(ranked, "attestation expired") || strings.Contains(ranked, "<dt>Renewal</dt>") {
		t.Error("a session that was never asked again shows a renewal")
	}

	sess, err := f.st.GetSession(ctx, "aaaa1111")
	if err != nil {
		t.Fatal(err)
	}
	sess.TrustLevel, sess.AttestFlags = protocol.TrustTPMKey, sess.AttestFlags|protocol.FlagAttestationExpired
	if err := f.st.PutSession(ctx, sess); err != nil {
		t.Fatal(err)
	}
	if err := f.st.PutTelemetry(ctx, &store.Telemetry{SessionID: "aaaa1111", UpdatedAt: now, CoverageLevel: "full",
		Link: `{"seq":41,"scanner":"running","reattested":3,"unattested":2,"attest_expired":true}`}); err != nil {
		t.Fatal(err)
	}
	body := f.get(rev, "/sessions/aaaa1111").Body.String()
	for _, want := range []string{"attestation expired", "<dt>Renewal</dt>", "device key answered again 3 time(s)", "2 request(s) not answered as expected",
		`<b class="bad">expired</b>`, "attestation missing, failed or not renewed"} {
		if !strings.Contains(body, want) {
			t.Errorf("expired: the page lacks %q", want)
		}
	}
}
