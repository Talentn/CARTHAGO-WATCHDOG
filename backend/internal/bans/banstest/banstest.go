// Package banstest is for the tests of the packages that sit around the ban service: it
// switches a ban policy on and puts a player before it the way the pipeline does.
package banstest

import (
	"context"
	"testing"

	"carthago/backend/internal/analyzer"
	"carthago/backend/internal/bans"
	"carthago/backend/internal/provenance"
	"carthago/backend/internal/store"
)

// EnforceOnStrong is a policy no gateway starts with: a temporary ban on one strong
// observation.
func EnforceOnStrong() bans.Policy {
	return bans.Policy{Mode: bans.ModeEnforce, MinTier: analyzer.TierStrong, Duration: bans.DefaultDuration}
}

// Store is where Found puts its evidence.
type Store interface {
	AddEvidence(ctx context.Context, evs []store.Evidence) error
}

// Found puts client evidence of each rule on record for the session's player, one
// observation a rule, and then puts the player before the service's policy.
func Found(t testing.TB, st Store, s *bans.Service, sess store.Session, rules ...string) bans.Outcome {
	t.Helper()
	sess.Bound = true
	if ps, ok := st.(interface {
		PutSession(context.Context, *store.Session) error
	}); ok && sess.SessionID != "" {
		if err := ps.PutSession(context.Background(), &sess); err != nil {
			t.Fatal(err)
		}
	}
	var evs []store.Evidence
	for _, rule := range rules {
		e := store.Evidence{TenantID: sess.TenantID, PlayerHash: sess.PlayerHash, SessionID: sess.SessionID, Source: store.SourceClient, Rule: rule,
			Severity: int(analyzer.SeverityCritical), Score: 1, Integrity: true, Summary: rule + " (test)", ObservedAt: s.Now()}
		provenance.Stamp(&e, analyzer.TierOf(rule), store.ObserverClient, int(sess.TrustLevel), "test", sess.SessionID)
		evs = append(evs, e)
	}
	if err := st.AddEvidence(context.Background(), evs); err != nil {
		t.Fatal(err)
	}
	out, err := s.Consider(context.Background(), sess)
	if err != nil {
		t.Fatal(err)
	}
	return out
}
