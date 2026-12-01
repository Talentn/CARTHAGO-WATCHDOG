package analyzer

import (
	"strings"
	"testing"

	pb "carthago/backend/gen/carthago/v1"
)

func packInputMetrics(nullDev, inj uint16, mice, hid uint8, quant uint16) uint64 {
	return uint64(nullDev) | uint64(inj)<<16 | uint64(mice)<<32 | uint64(hid)<<40 | uint64(quant)<<48
}

func TestInputAnomalyStrictlyTrialAdvisoryAndNonEnforceable(t *testing.T) {
	info := InfoOf(RuleInputAnomaly)
	if info.Tier != TierAdvisory || info.Class != ClassTrial || info.Mechanism != MechInput {
		t.Fatalf("unexpected RuleInputAnomaly info: %+v", info)
	}
	if info.Class.Enforceable() || info.Class.Risk() {
		t.Fatalf("RuleInputAnomaly must never be enforceable or add risk: %+v", info)
	}
	if !TrialByDefault[RuleInputAnomaly] {
		t.Fatal("input_anomaly must start in TrialByDefault")
	}

	flags := uint64(pb.InputAnomalyFlag_INPUT_ANOMALY_FLAG_NULL_DEVICE_BURST |
		pb.InputAnomalyFlag_INPUT_ANOMALY_FLAG_CONCURRENT_MICE |
		pb.InputAnomalyFlag_INPUT_ANOMALY_FLAG_SUSPICIOUS_HID_PROFILE)
	metrics := packInputMetrics(14, 0, 2, 1, 0)
	cfg := Defaults()
	e, ok := cfg.ClassifyInputAnomalyFinding(&pb.Finding{
		Code:   uint32(pb.FindingCode_FINDING_CODE_INPUT_ANOMALY),
		A:      flags,
		B:      metrics,
		Detail: `null_dev,multi_mouse,hid:2341:8036\..\C:\Users\bob`,
	})
	if !ok {
		t.Fatal("expected input anomaly finding to classify")
	}
	if e.Rule != RuleInputAnomaly || e.Integrity || e.Strong() || e.Tier() != TierAdvisory {
		t.Fatalf("unexpected evidence: %+v (tier=%s)", e, e.Tier())
	}
	if !strings.Contains(e.Summary, "null_device_burst") || !strings.Contains(e.Summary, "concurrent_mice") || !strings.Contains(e.Summary, "suspicious_hid_profile") {
		t.Fatalf("summary missing indicators: %q", e.Summary)
	}
	if strings.Contains(e.Summary, "Users") || strings.Contains(e.Summary, `\`) {
		t.Fatalf("unsanitized path leaked into summary: %q", e.Summary)
	}

	// Even when promoted out of TrialByDefault, input_anomaly MUST stay TierAdvisory and non-enforceable.
	promoted := Defaults()
	delete(promoted.Trial, RuleInputAnomaly)
	pe := promoted.Mark(e)
	if pe.Strong() || pe.Tier() != TierAdvisory || InfoOf(pe.Rule).Class.Enforceable() {
		t.Fatalf("promoted input_anomaly must still never be strong or enforceable: %+v tier=%s", pe, pe.Tier())
	}

	// Zero flags must be ignored.
	if _, ok := cfg.ClassifyInputAnomalyFinding(&pb.Finding{
		Code: uint32(pb.FindingCode_FINDING_CODE_INPUT_ANOMALY),
	}); ok {
		t.Fatal("zero-flag input anomaly should be ignored")
	}
}
