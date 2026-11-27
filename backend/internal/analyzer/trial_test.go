package analyzer

import (
	"testing"

	pb "carthago/backend/gen/carthago/v1"
)

// establishedRules are the rules that existed when the trial mode was introduced. A rule
// that is added to the table later must start flag-only (TrialByDefault): it is recorded
// and compared before it adds to anybody's risk. Adding a name here instead is a decision
// to let a rule count from its first day, and should be reviewed as one.
var establishedRules = []string{
	"renderer_replaced", "foreign_module", "code_changed", "mapped_image", "external_writer", RuleKnownCheat,
	"economy_balance_mismatch", "economy_no_source", "economy_unknown_source", "economy_balance_short", "economy_over_limit",
	"headshot_rate", "time_to_damage", "macro_interval", "command_rate", "injected_input",
	"angle_snap", "information_leak", "information_leak_live", "decoy_reaction",
	"oracle_score", "oracle_opinion",
	"overlay_reader", "overlay_window", "external_reader", "external_handle", "memory_tool", "debugger",
	"system_library_replaced", "system_library_shadowed", "game_file_changed", "new_game_module", "module_signature",
	"code_patch", "api_hook", "image_not_in_loader", "unbacked_exec", "module_not_image", "thread_start_unbacked", "external_exec_regions",
	"vulnerable_driver", "driver_vulnerable", "driver_unsigned", "driver_test_signing",
	"time_source_divergence", "clock_drift",
	"scanner_stalled", "scan_quarantined", "scan_coverage", "evidence_flood", "scanner_unavailable", "scanner_suspended",
	"scan_job_unavailable", "scan_job_failing", "coverage_regressed",
	"telemetry_gap", "telemetry_dropped", "telemetry_replay", "telemetry_stale", "clock_restarted",
	"scan_challenge_late", "scan_challenge_missed", "scan_challenge_mismatch", "scan_challenge_declined",
	"sdk_self_check", "sdk_unknown_build", "attestation_expired", "reattest_failed",
}

func TestANewRuleStartsOnTrial(t *testing.T) {
	established := map[string]bool{}
	for _, r := range establishedRules {
		established[r] = true
		if _, ok := ruleTable[r]; !ok {
			t.Errorf("%s is listed as established and is not in the rules' table", r)
		}
	}
	for r := range ruleTable {
		if !established[r] && !TrialByDefault[r] {
			t.Errorf("%s is a new rule: it must start flag-only (add it to TrialByDefault)", r)
		}
	}
	on := Defaults().Trial
	for r := range TrialByDefault {
		if !Triable(r) {
			t.Errorf("%s starts on trial and the pipeline does not write its evidence, so the trial would not apply", r)
		}
		if !on[r] {
			t.Errorf("%s starts on trial and Defaults() does not have it", r)
		}
	}
	if len(on) != len(TrialByDefault) {
		t.Errorf("Defaults() has %d rules on trial, the list has %d", len(on), len(TrialByDefault))
	}
}

// Flag-only evidence is advice whatever its rule and whatever it carries: the strongest
// evidence the table knows, marked as on trial, is not strong and is of no tier a ban
// decision reads.
func TestFlagOnlyEvidenceIsNeverStrong(t *testing.T) {
	c := Defaults()
	for r, info := range ruleTable {
		e := Evidence{Rule: r, Severity: SeverityCritical, Score: 1, Integrity: true, Notice: pb.EnforcementCategory_ENFORCEMENT_CATEGORY_GAME_INTEGRITY}
		plain := e.Tier()
		if info.Tier == TierStrong && plain != TierStrong {
			t.Fatalf("fixture: %s evidence is %s without the trial", r, plain)
		}
		c.Trial = map[string]bool{r: true}
		marked := c.Mark(e)
		if marked.Trial == "" || marked.Strong() || marked.Tier() != TierAdvisory {
			t.Errorf("%s on trial: trial %q, strong %v, tier %s", r, marked.Trial, marked.Strong(), marked.Tier())
		}
		// A rule may also mark its own evidence, for a kind of player it is not validated for.
		e.Trial = "not validated for this input device"
		if e.Strong() || e.Tier() != TierAdvisory {
			t.Errorf("%s marked by the rule: strong %v, tier %s", r, e.Strong(), e.Tier())
		}
	}
	if ClassTrial.Enforceable() || ClassTrial.Risk() {
		t.Error("the trial class must neither count toward a ban nor add to risk")
	}
	if got := Defaults().Mark(Evidence{Rule: "angle_snap"}); got.Trial != "" {
		t.Errorf("a rule that is not on trial was marked: %q", got.Trial)
	}
}

func TestOnlyPipelineRulesCanBePutOnTrial(t *testing.T) {
	for _, r := range []string{"angle_snap", "headshot_rate", "information_leak", "decoy_reaction", "renderer_replaced", "unbacked_exec", "time_source_divergence", "scanner_stalled"} {
		if !Triable(r) {
			t.Errorf("%s cannot be put on trial", r)
		}
	}
	for _, r := range []string{"economy_no_source", "economy_over_limit", "driver_unsigned", "oracle_score", "no_such_rule", ""} {
		if Triable(r) {
			t.Errorf("%s can be put on trial, and nothing would honour it", r)
		}
	}
}
