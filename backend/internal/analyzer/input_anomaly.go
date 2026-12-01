package analyzer

import (
	"fmt"
	"strings"

	pb "carthago/backend/gen/carthago/v1"
)

// InputAnomaly is the decoded, sanitized representation of a client-reported
// FINDING_CODE_INPUT_ANOMALY (user-mode mouse Raw Input / HID forensics).
type InputAnomaly struct {
	Flags              uint64
	IndicatorNames     []string
	NullDeviceEvents   uint16
	InjectedEvents     uint16
	ConcurrentMice     uint8
	SuspiciousHIDCount uint8
	QuantizationX1000  uint16
	Detail             string
}

const allKnownInputAnomalyFlags = uint64(pb.InputAnomalyFlag_INPUT_ANOMALY_FLAG_NULL_DEVICE_BURST) |
	uint64(pb.InputAnomalyFlag_INPUT_ANOMALY_FLAG_LLMHF_INJECTED) |
	uint64(pb.InputAnomalyFlag_INPUT_ANOMALY_FLAG_CONCURRENT_MICE) |
	uint64(pb.InputAnomalyFlag_INPUT_ANOMALY_FLAG_SUSPICIOUS_HID_PROFILE) |
	uint64(pb.InputAnomalyFlag_INPUT_ANOMALY_FLAG_POLLING_QUANTIZATION)

// SanitizeInputDetail keeps only safe compact ASCII indicator tokens (alphanumeric,
// underscore, colon, comma, hyphen) capped at 47 bytes so paths, serial numbers, or
// control characters can never enter evidence records.
func SanitizeInputDetail(raw string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(raw) {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') ||
			r == '_' || r == ':' || r == ',' || r == '-' {
			b.WriteRune(r)
			if b.Len() >= 47 {
				break
			}
		}
	}
	return b.String()
}

// ParseInputAnomaly decodes Finding.a, Finding.b, and Finding.detail for
// FINDING_CODE_INPUT_ANOMALY. Returns ok=false if no known indicator flag is set.
func ParseInputAnomaly(a, b uint64, detail string) (InputAnomaly, bool) {
	flags := a & allKnownInputAnomalyFlags
	if flags == 0 {
		return InputAnomaly{}, false
	}
	var names []string
	if flags&uint64(pb.InputAnomalyFlag_INPUT_ANOMALY_FLAG_NULL_DEVICE_BURST) != 0 {
		names = append(names, "null_device_burst")
	}
	if flags&uint64(pb.InputAnomalyFlag_INPUT_ANOMALY_FLAG_LLMHF_INJECTED) != 0 {
		names = append(names, "llmhf_injected")
	}
	if flags&uint64(pb.InputAnomalyFlag_INPUT_ANOMALY_FLAG_CONCURRENT_MICE) != 0 {
		names = append(names, "concurrent_mice")
	}
	if flags&uint64(pb.InputAnomalyFlag_INPUT_ANOMALY_FLAG_SUSPICIOUS_HID_PROFILE) != 0 {
		names = append(names, "suspicious_hid_profile")
	}
	if flags&uint64(pb.InputAnomalyFlag_INPUT_ANOMALY_FLAG_POLLING_QUANTIZATION) != 0 {
		names = append(names, "polling_quantization")
	}
	quant := uint16((b >> 48) & 0xffff)
	if quant > 1000 {
		quant = 1000
	}
	return InputAnomaly{
		Flags:              flags,
		IndicatorNames:     names,
		NullDeviceEvents:   uint16(b & 0xffff),
		InjectedEvents:     uint16((b >> 16) & 0xffff),
		ConcurrentMice:     uint8((b >> 32) & 0xff),
		SuspiciousHIDCount: uint8((b >> 40) & 0xff),
		QuantizationX1000:  quant,
		Detail:             SanitizeInputDetail(detail),
	}, true
}

// ClassifyInputAnomalyFinding turns a client-reported FINDING_CODE_INPUT_ANOMALY
// into advisory/trial Evidence. It is strictly non-integrity, ClassTrial,
// TierAdvisory, and can never trigger standalone auto-ban or auto-kick even if
// promoted.
func (c Config) ClassifyInputAnomalyFinding(f *pb.Finding) (Evidence, bool) {
	if f == nil {
		return Evidence{}, false
	}
	parsed, ok := ParseInputAnomaly(f.A, f.B, f.Detail)
	if !ok {
		return Evidence{}, false
	}
	var details []string
	if parsed.NullDeviceEvents > 0 {
		details = append(details, fmt.Sprintf("null_dev=%d", parsed.NullDeviceEvents))
	}
	if parsed.InjectedEvents > 0 {
		details = append(details, fmt.Sprintf("injected=%d", parsed.InjectedEvents))
	}
	if parsed.ConcurrentMice >= 2 {
		details = append(details, fmt.Sprintf("concurrent_mice=%d", parsed.ConcurrentMice))
	}
	if parsed.SuspiciousHIDCount > 0 {
		details = append(details, fmt.Sprintf("hid_profiles=%d", parsed.SuspiciousHIDCount))
	}
	if parsed.QuantizationX1000 > 0 {
		details = append(details, fmt.Sprintf("quant=%.1f%%", float64(parsed.QuantizationX1000)/10.0))
	}
	score := 0.35
	if len(parsed.IndicatorNames) >= 2 {
		score = 0.5
	}
	summary := fmt.Sprintf("mouse raw-input anomaly (%s)", strings.Join(parsed.IndicatorNames, ", "))
	if len(details) > 0 {
		summary += ": " + strings.Join(details, ", ")
	}
	return ev(RuleInputAnomaly, SeverityLow, score, false, summary), true
}
