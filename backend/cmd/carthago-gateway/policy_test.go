package main

import (
	"testing"
	"time"

	"carthago/backend/internal/analyzer"
	"carthago/backend/internal/bans"
)

// The gateway's flags: with none given nothing is banned automatically; the older
// -auto-ban means enforce only when -ban-policy is not given; and no flag value gives a
// policy without an end or below strong.
func TestBanPolicyFlags(t *testing.T) {
	week := 7 * 24 * time.Hour
	for _, c := range []struct {
		mode, tier string
		d          time.Duration
		autoBan    bool
		want       bans.Policy
		bad        bool
	}{
		{"", "corroborated", week, false, bans.Policy{Mode: bans.ModeOff, MinTier: analyzer.TierCorroborated, Duration: week}, false},
		{"", "corroborated", week, true, bans.Policy{Mode: bans.ModeEnforce, MinTier: analyzer.TierCorroborated, Duration: week}, false},
		{"off", "corroborated", week, true, bans.Policy{Mode: bans.ModeOff, MinTier: analyzer.TierCorroborated, Duration: week}, false},
		{"review", "strong", week, false, bans.Policy{Mode: bans.ModeReview, MinTier: analyzer.TierStrong, Duration: week}, false},
		{"enforce", "conclusive", 24 * time.Hour, false, bans.Policy{Mode: bans.ModeEnforce, MinTier: analyzer.TierConclusive, Duration: 24 * time.Hour}, false},
		{"permanent", "strong", week, false, bans.Policy{}, true},
		{"enforce", "suspicious", week, false, bans.Policy{}, true},
		{"enforce", "advisory", week, false, bans.Policy{}, true},
		{"enforce", "nonsense", week, false, bans.Policy{}, true},
		{"enforce", "strong", 0, false, bans.Policy{}, true},
		{"enforce", "strong", 31 * 24 * time.Hour, false, bans.Policy{}, true},
	} {
		got, err := banPolicyOf(c.mode, c.tier, c.d, c.autoBan)
		if c.bad != (err != nil) || (!c.bad && got != c.want) {
			t.Errorf("-ban-policy=%q -ban-min-tier=%q -ban-duration=%v -auto-ban=%v: %+v %v", c.mode, c.tier, c.d, c.autoBan, got, err)
		}
	}
	if def := bans.DefaultPolicy(); def.Mode != bans.ModeOff {
		t.Fatalf("the default policy is %s", def)
	}
}
