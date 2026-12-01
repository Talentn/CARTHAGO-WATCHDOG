package analyzer

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	pb "carthago/backend/gen/carthago/v1"
	"carthago/backend/internal/byovd"
)

func TestClassifyVulnerableDriverSanitizesAndDistinguishesHashVsName(t *testing.T) {
	sum := sha256.Sum256([]byte("carthago-test-fixture:byovd-driver"))
	sumHex := hex.EncodeToString(sum[:])

	m, err := byovd.NewFromPolicy(&byovd.PolicyFile{
		SchemaVersion: byovd.SchemaVersion,
		Entries: []byovd.DriverEntry{
			{Name: "customvuln.sys", SHA256: sumHex, Family: "FixtureVuln"},
		},
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Defaults()
	cfg.BYOVD = m

	// Exact SHA-256 match labels byovd_hash_match even if renamed and strips user paths.
	eHash, ok := cfg.ClassifyVulnerableDriverFinding(&pb.Finding{
		Code:       uint32(pb.FindingCode_FINDING_CODE_VULNERABLE_DRIVER),
		Detail:     `C:\Users\secretuser\Downloads\renamed.sys`,
		FileSha256: sum[:],
	})
	if !ok {
		t.Fatal("expected hash match finding to classify")
	}
	if eHash.Rule != RuleVulnerableDriver || eHash.Integrity || eHash.Strong() {
		t.Fatalf("unexpected hash evidence flags: %+v", eHash)
	}
	if !strings.Contains(eHash.Summary, string(byovd.MatchHash)) || !strings.Contains(eHash.Summary, sumHex) {
		t.Fatalf("hash summary missing label/hash: %q", eHash.Summary)
	}
	if strings.Contains(eHash.Summary, "secretuser") {
		t.Fatalf("user directory leaked into summary: %q", eHash.Summary)
	}

	// Name-only match labels byovd_name_match.
	eName, ok := cfg.ClassifyVulnerableDriverFinding(&pb.Finding{
		Code:   uint32(pb.FindingCode_FINDING_CODE_VULNERABLE_DRIVER),
		Detail: `C:\Users\secretuser\AsIO2.sys`,
	})
	if !ok {
		t.Fatal("expected name match finding to classify")
	}
	if !strings.Contains(eName.Summary, string(byovd.MatchName)) || !strings.Contains(eName.Summary, "AsIO2.sys") {
		t.Fatalf("name summary missing label/base: %q", eName.Summary)
	}
	if strings.Contains(eName.Summary, "secretuser") {
		t.Fatalf("user directory leaked into summary: %q", eName.Summary)
	}

	// Vulnerable driver must start in TrialByDefault and never be enforceable.
	if !TrialByDefault[RuleVulnerableDriver] {
		t.Fatal("vulnerable_driver must start in TrialByDefault")
	}
	if InfoOf(RuleVulnerableDriver).Class.Enforceable() {
		t.Fatal("vulnerable_driver must never be enforceable for standalone auto-ban")
	}
	marked := cfg.Mark(eHash)
	if marked.Trial == "" || marked.Tier() != TierAdvisory {
		t.Fatalf("default trial marking failed: %+v", marked)
	}
}
