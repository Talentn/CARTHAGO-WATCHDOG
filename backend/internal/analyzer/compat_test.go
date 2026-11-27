package analyzer

import (
	"testing"
	"time"

	pb "carthago/backend/gen/carthago/v1"
)

// What ordinary software does to a game process, as the client reports it. Each line is
// something an honest player's PC produces. None of it may be strong evidence, integrity
// evidence, or severe enough for the kick policy at any setting it accepts, and so none
// of it can reach a ban. A change to a rule that turns one of these into more than a
// note fails here before it reaches a player.
func TestOrdinarySoftwareIsNeverStrongEvidence(t *testing.T) {
	c := Defaults()
	rwx := uint64(pb.UnbackedFlags_UNBACKED_FLAGS_PRIVATE|pb.UnbackedFlags_UNBACKED_FLAGS_WRITABLE) << 48
	for _, tc := range []struct {
		software string
		code     pb.FindingCode
		a, b     uint64
		detail   string
		// atMost is the highest severity this may have; info for what is on the allowlist.
		atMost Severity
	}{
		{"Steam overlay window", pb.FindingCode_FINDING_CODE_OVERLAY_WINDOW, 1, 0, "GameOverlayRenderer64.dll", SeverityInfo},
		{"Steam client window", pb.FindingCode_FINDING_CODE_OVERLAY_WINDOW, 1, 0, "steam.exe", SeverityInfo},
		{"Steam overlay graphics hook", pb.FindingCode_FINDING_CODE_CODE_PATCH, 0, 0, "dxgi.dll>GameOverlayRenderer64.dll", SeverityInfo},
		{"Steam overlay library-load hook", pb.FindingCode_FINDING_CODE_API_HOOK, 0, uint64(pb.WatchedApi_WATCHED_API_KERNELBASE_LOAD_LIBRARY_EX_W), "gameoverlayrenderer64.dll", SeverityInfo},
		{"OBS game capture hook", pb.FindingCode_FINDING_CODE_CODE_PATCH, 0, 0, "dxgi.dll>graphics-hook64.dll", SeverityInfo},
		{"RivaTuner / Afterburner frame counter hook", pb.FindingCode_FINDING_CODE_CODE_PATCH, 0, 0, "d3d11.dll>rtsshooks64.dll", SeverityInfo},
		{"NVIDIA ShadowPlay capture hook", pb.FindingCode_FINDING_CODE_CODE_PATCH, 0, 0, "dxgi.dll>nvspcap64.dll", SeverityInfo},
		{"OBS holding a handle to the game", pb.FindingCode_FINDING_CODE_EXTERNAL_HANDLE, 1, 0x1410, "obs64.exe", SeverityInfo},
		{"Discord overlay handle", pb.FindingCode_FINDING_CODE_EXTERNAL_HANDLE, 1, 0x38, "discordhook64.dll", SeverityInfo},
		{"a launcher that is not on the list, with full access", pb.FindingCode_FINDING_CODE_EXTERNAL_HANDLE, 1, 0x1fffff, "epicgameslauncher.exe", SeverityLow},
		{"an overlay that is not on the list", pb.FindingCode_FINDING_CODE_OVERLAY_WINDOW, 1, 0, "fps-counter.exe", SeverityLow},
		{"JIT code of a scripting runtime or a browser view", pb.FindingCode_FINDING_CODE_UNBACKED_EXEC, 0x1000, 0x1000, "", SeverityInfo},
		{"a hook's relay page: private, writable, executable", pb.FindingCode_FINDING_CODE_UNBACKED_EXEC, 0x1000, 0x1000 | rwx, "", SeverityInfo},
		{"a hardware monitor's driver (fan control, RGB)", pb.FindingCode_FINDING_CODE_VULNERABLE_DRIVER, 0, 0, "winring0x64.sys", SeverityLow},
		{"a crash handler that sets the debugged flag", pb.FindingCode_FINDING_CODE_DEBUGGER, uint64(pb.DebugSignal_DEBUG_SIGNAL_PEB_BEING_DEBUGGED), 0, "", SeverityLow},
		{"an unsigned library the game ships", pb.FindingCode_FINDING_CODE_MODULE_SIGNATURE, 0x1000, sigB(pb.ModuleSignature_MODULE_SIGNATURE_NONE, pb.ModulePathClass_MODULE_PATH_CLASS_GAME_DIR), "hw.dll", SeverityInfo},
		{"a signed overlay library from its own folder", pb.FindingCode_FINDING_CODE_MODULE_SIGNATURE, 0x1000, sigB(pb.ModuleSignature_MODULE_SIGNATURE_VALID, pb.ModulePathClass_MODULE_PATH_CLASS_OTHER), "overlay.dll", SeverityInfo},
		{"an unsigned library of a mod or a capture tool", pb.FindingCode_FINDING_CODE_MODULE_SIGNATURE, 0x1000, sigB(pb.ModuleSignature_MODULE_SIGNATURE_NONE, pb.ModulePathClass_MODULE_PATH_CLASS_OTHER), "x.dll", SeverityLow},
		{"another process with executable private memory (any browser)", pb.FindingCode_FINDING_CODE_EXTERNAL_EXEC_REGIONS, 7, 0x40000 | rwx, "", SeverityInfo},
	} {
		e, ok := c.ClassifyFinding(uint32(tc.code), tc.a, tc.b, tc.detail)
		if !ok {
			continue // no standalone verdict at all is the best outcome
		}
		if e.Severity > tc.atMost || e.Integrity || e.Strong() || e.Tier() >= TierStrong || e.Notice != 0 {
			t.Errorf("%s: %s is severity %s, integrity %v, tier %v, notice %v", tc.software, e.Rule, e.Severity, e.Integrity, e.Tier(), e.Notice)
		}
	}

	// Input that reaches the game through an injector: Steam Input, remote play, an
	// on-screen keyboard, a switch-access tool. All of a session's input, for minutes.
	now := time.Unix(1_700_000_000, 0)
	var st ClientState
	for i := range 20 {
		hb := &pb.Heartbeat{Input: &pb.InputStats{MouseEvents: 5000, Injected: 5000}}
		for _, e := range c.Heartbeat(&st, hb, now.Add(time.Duration(i)*5*time.Second)) {
			if e.Severity > SeverityLow || e.Integrity || e.Strong() || e.Notice != 0 {
				t.Fatalf("injected input, heartbeat %d: %+v", i, e)
			}
		}
	}

	// None of the rules above is one the ban policy reads on its own account: what makes
	// evidence bannable is Strong, which each of them was just shown not to be. The rules
	// that score play can never be strong at all.
	for _, r := range StatisticalRules {
		if TierOf(r) >= TierStrong || InfoOf(r).Class.Enforceable() && r != "economy_over_limit" {
			t.Errorf("%s: tier %v, class %s", r, TierOf(r), InfoOf(r).Class)
		}
	}
}
