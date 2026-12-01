package analyzer

import (
	"strings"
	"testing"

	pb "carthago/backend/gen/carthago/v1"
)

func yaraB(offset uint64, kind pb.YaraTargetKind, count uint8) uint64 {
	return (offset & ((1 << 48) - 1)) | (uint64(kind)&0xff)<<48 | uint64(count)<<56
}

func TestClassifyYaraFindingModuleAndMemory(t *testing.T) {
	c := Defaults()

	modFinding := &pb.Finding{
		Job:    "yara_scan",
		Code:   uint32(pb.FindingCode_FINDING_CODE_YARA_MATCH),
		A:      0x7ff610000000,
		B:      yaraB(0x1f4, pb.YaraTargetKind_YARA_TARGET_KIND_MODULE, 2),
		Detail: "synthetic_marker_alpha",
		Target: "synthetic_mod.dll",
	}
	e, ok := c.ClassifyYaraFinding(modFinding)
	if !ok {
		t.Fatal("expected module YARA finding to classify")
	}
	if e.Rule != RuleYaraMatch || e.Severity != SeverityMedium || e.Integrity {
		t.Fatalf("unexpected evidence: %+v", e)
	}
	if !strings.Contains(e.Summary, `"synthetic_marker_alpha"`) ||
		!strings.Contains(e.Summary, "module synthetic_mod.dll") ||
		!strings.Contains(e.Summary, "0x1f4") ||
		!strings.Contains(e.Summary, "(2 hits)") {
		t.Fatalf("unexpected summary: %q", e.Summary)
	}

	memFinding := &pb.Finding{
		Job:    "yara_scan",
		Code:   uint32(pb.FindingCode_FINDING_CODE_YARA_MATCH),
		A:      0x40000000,
		B:      yaraB(0x40, pb.YaraTargetKind_YARA_TARGET_KIND_MEMORY_REGION, 1),
		Detail: "synthetic_hex_pattern",
	}
	em, ok := c.ClassifyYaraFinding(memFinding)
	if !ok || em.Rule != RuleYaraMatch || !strings.Contains(em.Summary, "game memory region at 0x40000000+0x40") {
		t.Fatalf("unexpected memory evidence: ok=%v %+v", ok, em)
	}

	// ClassifyFinding compatibility path works without Target.
	ec, ok := c.ClassifyFinding(uint32(pb.FindingCode_FINDING_CODE_YARA_MATCH), 0x2000, yaraB(0x10, pb.YaraTargetKind_YARA_TARGET_KIND_MODULE, 1), "rule_compat")
	if !ok || ec.Rule != RuleYaraMatch || !strings.Contains(ec.Summary, "loaded module") {
		t.Fatalf("compat ClassifyFinding failed: ok=%v %+v", ok, ec)
	}
}

func TestYaraFindingSanitizationAndRejections(t *testing.T) {
	c := Defaults()

	// Empty or control-only rule names are rejected.
	if _, ok := c.ClassifyYaraFinding(&pb.Finding{
		Code:   uint32(pb.FindingCode_FINDING_CODE_YARA_MATCH),
		Detail: " \n\t ",
	}); ok {
		t.Fatal("empty rule name should be rejected")
	}

	// Path separators in target are stripped to base name only; control characters removed.
	e, ok := c.ClassifyYaraFinding(&pb.Finding{
		Code:   uint32(pb.FindingCode_FINDING_CODE_YARA_MATCH),
		A:      0x1000,
		B:      yaraB(0, pb.YaraTargetKind_YARA_TARGET_KIND_MODULE, 1),
		Detail: "rule_\nname/bad",
		Target: `C:\Users\Alice\AppData\mod_safe.dll`,
	})
	if !ok {
		t.Fatal("expected sanitized YARA finding to classify")
	}
	if strings.Contains(e.Summary, "Users") || strings.Contains(e.Summary, "\n") || !strings.Contains(e.Summary, "module mod_safe.dll") {
		t.Fatalf("target or rule was not sanitized: %q", e.Summary)
	}
}

func TestYaraMatchStartsOnTrialAndIsNeverStrong(t *testing.T) {
	if !TrialByDefault[RuleYaraMatch] {
		t.Fatal("yara_match must start in TrialByDefault")
	}
	info := InfoOf(RuleYaraMatch)
	if info.Tier != TierSuspicious || info.Class != ClassIntegrity || info.Mechanism != MechYara {
		t.Fatalf("unexpected ruleTable info: %+v", info)
	}

	c := Defaults()
	e, ok := c.ClassifyYaraFinding(&pb.Finding{
		Code:   uint32(pb.FindingCode_FINDING_CODE_YARA_MATCH),
		A:      0x1000,
		B:      yaraB(0x20, pb.YaraTargetKind_YARA_TARGET_KIND_MEMORY_REGION, 1),
		Detail: "synthetic_rule",
	})
	if !ok {
		t.Fatal("expected classification")
	}

	// Default config marks it flag-only (TierAdvisory).
	marked := c.Mark(e)
	if marked.Trial == "" || marked.Tier() != TierAdvisory || marked.Strong() {
		t.Fatalf("default trial marking failed: %+v tier=%s strong=%v", marked, marked.Tier(), marked.Strong())
	}

	// Even when promoted out of trial, a single client YARA hit is never TierStrong.
	delete(c.Trial, RuleYaraMatch)
	promoted := c.Mark(e)
	if promoted.Trial != "" || promoted.Tier() != TierSuspicious || promoted.Strong() || promoted.Integrity {
		t.Fatalf("promoted yara_match must remain suspicious/non-integrity: %+v tier=%s strong=%v", promoted, promoted.Tier(), promoted.Strong())
	}
}
