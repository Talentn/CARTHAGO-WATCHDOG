package analyst

import (
	"testing"

	"carthago/backend/internal/analyzer"
)

// The Oracle's families and the evidence tiers agree: nothing it files under play, input,
// timing, the PC's environment or the scanner's health is strong, so none of it counts
// toward a ban; and what it files under aim, input or the scanner's health is of a class
// that enforcement does not read at all.
func TestStatisticalFamiliesNeverBan(t *testing.T) {
	for rule, fam := range ruleFamily {
		switch fam {
		case FamilyAim, FamilyInformation, FamilyInput, FamilySpeedTime, FamilyEnvironment, FamilyScanner:
			if analyzer.TierOf(rule) >= analyzer.TierStrong {
				t.Errorf("%s (%s) is in the strong tier", rule, fam)
			}
		}
		switch fam {
		case FamilyAim, FamilyInput, FamilyScanner:
			if analyzer.InfoOf(rule).Class.Enforceable() {
				t.Errorf("%s (%s) is of a class that enforcement reads", rule, fam)
			}
		}
	}
}
