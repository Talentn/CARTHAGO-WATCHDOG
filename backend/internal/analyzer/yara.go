package analyzer

import (
	"fmt"
	"strings"

	pb "carthago/backend/gen/carthago/v1"
)

const maxYaraFieldBytes = 47

// YaraMatch is the decoded, sanitized content of a FINDING_CODE_YARA_MATCH finding.
type YaraMatch struct {
	Rule       string
	TargetKind pb.YaraTargetKind
	Target     string
	Base       uint64
	Offset     uint64
	Matches    uint8
}

// ParseYaraFinding decodes and sanitizes a client FINDING_CODE_YARA_MATCH payload.
// It returns ok=false when the finding carries no valid rule name.
func ParseYaraFinding(a, b uint64, detail, target string) (YaraMatch, bool) {
	rule := sanitizeYaraToken(detail)
	if rule == "" {
		return YaraMatch{}, false
	}
	offset := b & ((1 << 48) - 1)
	kind := pb.YaraTargetKind((b >> 48) & 0xff) // #nosec G115 -- masked to 8 bits (0..255), fits int32 enum cleanly
	matches := uint8(b >> 56)                   // #nosec G115 -- top 8 bits of uint64
	cleanTarget := sanitizeYaraBaseName(target)
	return YaraMatch{
		Rule:       rule,
		TargetKind: kind,
		Target:     cleanTarget,
		Base:       a,
		Offset:     offset,
		Matches:    matches,
	}, true
}

// ClassifyYaraFinding classifies a FINDING_CODE_YARA_MATCH finding including its Target
// base name. Client-reported YARA hits start flag-only (TrialByDefault) and remain
// non-integrity suspicious evidence even after promotion, so a single unverified client
// YARA hit can never trigger an automatic kick or ban on its own.
func (c Config) ClassifyYaraFinding(f *pb.Finding) (Evidence, bool) {
	if f == nil || pb.FindingCode(f.Code) != pb.FindingCode_FINDING_CODE_YARA_MATCH { // #nosec G115 -- wire carries enum as uint32; non-matching values are ignored
		return Evidence{}, false
	}
	return classifyYara(f.A, f.B, f.Detail, f.Target)
}

func classifyYara(a, b uint64, detail, target string) (Evidence, bool) {
	m, ok := ParseYaraFinding(a, b, detail, target)
	if !ok {
		return Evidence{}, false
	}
	var where string
	switch m.TargetKind {
	case pb.YaraTargetKind_YARA_TARGET_KIND_MODULE:
		if m.Target != "" {
			where = fmt.Sprintf("module %s at %#x+%#x", m.Target, m.Base, m.Offset)
		} else {
			where = fmt.Sprintf("loaded module at %#x+%#x", m.Base, m.Offset)
		}
	case pb.YaraTargetKind_YARA_TARGET_KIND_MEMORY_REGION:
		where = fmt.Sprintf("game memory region at %#x+%#x", m.Base, m.Offset)
	default:
		where = fmt.Sprintf("game process target at %#x+%#x", m.Base, m.Offset)
	}
	summary := fmt.Sprintf("YARA rule %q matched %s", m.Rule, where)
	if m.Matches > 1 {
		summary = fmt.Sprintf("%s (%d hits)", summary, m.Matches)
	}
	return ev(RuleYaraMatch, SeverityMedium, 0.6, false, summary), true
}

// YaraTargetKindName returns a short canonical name for raw JSON provenance records.
func YaraTargetKindName(k pb.YaraTargetKind) string {
	switch k {
	case pb.YaraTargetKind_YARA_TARGET_KIND_MODULE:
		return "module"
	case pb.YaraTargetKind_YARA_TARGET_KIND_MEMORY_REGION:
		return "memory_region"
	default:
		return "unspecified"
	}
}

func sanitizeYaraToken(s string) string {
	var b strings.Builder
	for i := 0; i < len(s) && b.Len() < maxYaraFieldBytes; i++ {
		c := s[i]
		if c >= 0x21 && c <= 0x7e && c != '/' && c != '\\' {
			b.WriteByte(c)
		}
	}
	return b.String()
}

// sanitizeYaraBaseName strips any directory prefix in case a modified client sends a path,
// keeping only a bounded printable ASCII file base name.
func sanitizeYaraBaseName(s string) string {
	if i := strings.LastIndexAny(s, `/\`); i >= 0 {
		s = s[i+1:]
	}
	return sanitizeYaraToken(s)
}
