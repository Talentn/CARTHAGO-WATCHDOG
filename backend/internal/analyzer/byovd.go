package analyzer

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"

	pb "carthago/backend/gen/carthago/v1"
	"carthago/backend/internal/byovd"
)

// ClassifyVulnerableDriverFinding classifies a client-reported
// FINDING_CODE_VULNERABLE_DRIVER finding against the configured BYOVD matcher,
// sanitizing the driver base filename (never retaining user directory paths)
// and distinguishing exact SHA-256 matches (byovd_hash_match) from
// base-filename family matches (byovd_name_match).
//
// Vulnerable driver matches are ClassEnvironment / TrialByDefault corroborating
// signals and never trigger standalone auto-ban or auto-kick.
func (c Config) ClassifyVulnerableDriverFinding(f *pb.Finding) (Evidence, bool) {
	if f == nil {
		return Evidence{}, false
	}
	base := byovd.SanitizeBaseName(f.Detail)
	shaHex := ""
	if len(f.FileSha256) == sha256.Size {
		shaHex = hex.EncodeToString(f.FileSha256)
	}
	if base == "" && shaHex == "" {
		return Evidence{}, false
	}
	m := c.BYOVD
	if m == nil {
		m = byovd.Default()
	}
	res := m.Match(base, shaHex, "", "")
	if res.Matched && res.Kind == byovd.MatchHash {
		name := res.BaseName
		if name == "" {
			name = "unknown.sys"
		}
		summary := fmt.Sprintf("known-vulnerable driver loaded (%s): %s (SHA-256 %s)", byovd.MatchHash, name, res.SHA256)
		if res.Family != "" {
			summary = fmt.Sprintf("known-vulnerable driver loaded (%s, %s): %s (SHA-256 %s)", byovd.MatchHash, res.Family, name, res.SHA256)
		}
		return ev(RuleVulnerableDriver, SeverityMedium, 0.75, false, summary), true
	}
	if res.Matched && res.Kind == byovd.MatchName {
		if shaHex != "" {
			return ev(RuleVulnerableDriver, SeverityLow, 0.5, false,
				fmt.Sprintf("known-vulnerable driver loaded (%s): %s (SHA-256 %s)", byovd.MatchName, res.BaseName, shaHex)), true
		}
		return ev(RuleVulnerableDriver, SeverityLow, 0.5, false,
			fmt.Sprintf("known-vulnerable driver loaded (%s): %s", byovd.MatchName, res.BaseName)), true
	}
	// Client reported a driver not present in the server's name/hash policy (for
	// example an older or custom client list): still record a sanitized name-only
	// low-severity environment signal so nothing is silently lost.
	if base != "" {
		return ev(RuleVulnerableDriver, SeverityLow, 0.5, false,
			fmt.Sprintf("known-vulnerable driver loaded (%s): %s", byovd.MatchName, base)), true
	}
	return Evidence{}, false
}
