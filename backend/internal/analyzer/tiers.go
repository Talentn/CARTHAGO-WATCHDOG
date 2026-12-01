package analyzer

import (
	"fmt"
	"time"

	pb "carthago/backend/gen/carthago/v1"
)

// Tier says how much one piece of evidence, or a player's evidence taken together, can
// carry. Only the first three are ever the tier of a single row. Corroborated and
// conclusive are reached by several rows that are independent of each other (see
// Assess in internal/bans); no rule can be given them in the table below.
type Tier int

const (
	// TierAdvisory is advice to a person: the Oracle's score and opinion, the health of
	// the scanner, reports. It adds nothing to a decision.
	TierAdvisory Tier = iota
	// TierSuspicious is a reason for a person to look: a statistical or behavioural rule,
	// or a finding that an honest PC or a modified but honest build also produces.
	TierSuspicious
	// TierStrong is a hard observation about the game process or the studio's ledger that
	// ordinary software does not produce. It is still one observation, reported by a
	// client that may be wrong or lied to, or by one game server's bookkeeping.
	TierStrong
	// TierCorroborated is strong evidence from at least two mechanisms that do not share
	// a cause.
	TierCorroborated
	// TierConclusive is corroborated evidence that includes a file on the studio's list
	// of known cheats, which a person put there.
	TierConclusive
)

func (t Tier) String() string {
	switch t {
	case TierAdvisory:
		return "advisory"
	case TierSuspicious:
		return "suspicious"
	case TierStrong:
		return "strong"
	case TierCorroborated:
		return "corroborated"
	case TierConclusive:
		return "conclusive"
	}
	return "unknown"
}

// ParseTier reads a tier's name.
func ParseTier(s string) (Tier, bool) {
	for t := TierAdvisory; t <= TierConclusive; t++ {
		if t.String() == s {
			return t, true
		}
	}
	return TierAdvisory, false
}

// Class says what kind of thing a rule observes. It decides whether the rule's evidence
// may ever count toward enforcement, whatever tier is written next to it, how long the
// evidence lives and whether it adds to a player's risk.
type Class string

const (
	// ClassIntegrity: the game process and what touches it, seen on the player's PC.
	ClassIntegrity Class = "integrity"
	// ClassEnvironment: the state of the PC around the game (drivers).
	ClassEnvironment Class = "environment"
	// ClassLedger: the economy ledger, from what the studio's game servers report.
	ClassLedger Class = "ledger"
	// ClassStatistical: a rate or a distribution against a threshold.
	ClassStatistical Class = "statistical"
	// ClassBehavioural: how somebody aims, moves and reacts in a match.
	ClassBehavioural Class = "behavioural"
	// ClassAdvisory: the Oracle, players' reports, community review.
	ClassAdvisory Class = "advisory"
	// ClassHealth: whether the scanner and its telemetry are working. A scanner that is
	// unavailable is not evidence that its player cheats.
	ClassHealth Class = "health"
	// ClassTrial: evidence that is recorded flag-only. Either its rule is on trial
	// (Config.Trial), or the rule has not been validated for this kind of player
	// (Evidence.Trial). The row is written with what the rule found so that the rule can be
	// compared with the others before it counts; it adds nothing to risk, raises no
	// notice, never kicks and is never read by a ban decision.
	ClassTrial Class = "trial"
)

// Enforceable reports whether evidence of this class can count toward a ban that the
// gateway proposes or makes by itself. Statistical, behavioural, advisory, health and
// environment evidence never can, and neither can a class nobody named.
func (c Class) Enforceable() bool { return c == ClassIntegrity || c == ClassLedger }

// Risk reports whether evidence of this class adds to a player's risk on the dashboard.
// Advice and the scanner's health do not: they are shown, and they say nothing about
// whether the player cheats.
func (c Class) Risk() bool { return c != ClassAdvisory && c != ClassHealth && c != ClassTrial }

// Lifetime is how long evidence of this class counts after it was observed. After that
// the row is history: it is shown, and it adds nothing to risk or to a decision.
func (c Class) Lifetime() time.Duration {
	switch c {
	case ClassHealth:
		return 7 * 24 * time.Hour
	case ClassStatistical, ClassBehavioural, ClassAdvisory, ClassTrial:
		return 30 * 24 * time.Hour
	}
	return 90 * 24 * time.Hour
}

// Mechanisms: evidence from the same mechanism shares a cause and counts once toward
// corroboration, however many rules or rows it produced.
const (
	MechModules  = "modules"     // which files the game loaded, and their signatures and hashes
	MechCode     = "code"        // executable code compared with the file it came from
	MechMemory   = "memory"      // memory regions and threads of the game process
	MechHandles  = "handles"     // other programs with access to the game process
	MechWindows  = "windows"     // windows drawn over the game
	MechDebug    = "debug"       // debugger signals
	MechClock    = "clock"       // time sources
	MechInput    = "input"       // input counters
	MechDrivers  = "drivers"     // loaded kernel drivers
	MechLedger   = "ledger"      // the economy ledger
	MechGameplay = "gameplay"    // match telemetry from the game server
	MechOracle   = "oracle"      // the Oracle
	MechScanner  = "scanner"     // the scanner's own health and coverage
	MechTelem    = "telemetry"   // continuity and freshness of what the client sends
	MechAttest   = "attestation" // whether the device key still answers the gateway
	MechYara     = "yara"        // YARA rule matches inside the game process
)

// RuleInfo is what the table knows about a rule.
type RuleInfo struct {
	// Tier is the most one row of this rule can be. It is never above strong.
	Tier      Tier
	Class     Class
	Mechanism string
}

// ruleTable is every rule, in one place. A rule that is not listed is suspicious and of no
// class, so a new rule cannot reach enforcement by being forgotten here.
var ruleTable = map[string]RuleInfo{
	// Seen changing inside the game process by the companion (companion.go).
	"renderer_replaced": {TierStrong, ClassIntegrity, MechModules}, // an unsigned renderer library in place of the system's
	"foreign_module":    {TierStrong, ClassIntegrity, MechModules}, // an unsigned DLL injected from outside the game folder
	"code_changed":      {TierStrong, ClassIntegrity, MechCode},    // rewritten code; only of the renderer or client library, see Strong
	"mapped_image":      {TierStrong, ClassIntegrity, MechMemory},  // an image mapped by hand, outside the loader
	"external_writer":   {TierStrong, ClassIntegrity, MechHandles}, // an unsigned outside program with a handle that writes the game's memory
	// A module of the game whose file is on the studio's list of known cheat files. The
	// same module scan reports it, so with the module rules above it is one mechanism.
	RuleKnownCheat: {TierStrong, ClassIntegrity, MechModules},

	// The economy ledger (internal/economy): money in a player's hands that the reports
	// of the studio's own game servers do not explain.
	"economy_balance_mismatch": {TierStrong, ClassLedger, MechLedger}, // a reported balance above the ledger
	"economy_no_source":        {TierStrong, ClassLedger, MechLedger}, // money reported without a source
	"economy_unknown_source":   {TierStrong, ClassLedger, MechLedger}, // money from a source the studio does not have
	// A balance below the ledger is a spend the game server did not report.
	"economy_balance_short": {TierSuspicious, ClassLedger, MechLedger},
	// Earning faster than the studio's limits is a statistic.
	"economy_over_limit": {TierSuspicious, ClassStatistical, MechLedger},

	// Rates and distributions over a match.
	"headshot_rate": {TierSuspicious, ClassStatistical, MechGameplay}, "time_to_damage": {TierSuspicious, ClassStatistical, MechGameplay},
	RuleReactionBaseline: {TierSuspicious, ClassStatistical, MechGameplay},
	"macro_interval":     {TierSuspicious, ClassStatistical, MechGameplay}, "command_rate": {TierSuspicious, ClassStatistical, MechGameplay},
	"injected_input": {TierSuspicious, ClassStatistical, MechInput},
	// User-mode Raw Input (WM_INPUT) mouse/HID forensics: strictly ClassTrial +
	// TierAdvisory (zero risk by default; never standalone auto-ban or auto-kick
	// even if promoted).
	RuleInputAnomaly: {TierAdvisory, ClassTrial, MechInput},
	// How somebody aims and reacts.
	"angle_snap": {TierSuspicious, ClassBehavioural, MechGameplay}, "information_leak": {TierSuspicious, ClassBehavioural, MechGameplay},
	"information_leak_live": {TierSuspicious, ClassBehavioural, MechGameplay}, "decoy_reaction": {TierSuspicious, ClassBehavioural, MechGameplay},
	RuleDecoyInteraction: {TierSuspicious, ClassBehavioural, MechGameplay},
	// The Oracle's score and opinion are advice to a reviewer and are not evidence rules at
	// all; they are named here so that nobody adds them above.
	"oracle_score": {TierAdvisory, ClassAdvisory, MechOracle}, "oracle_opinion": {TierAdvisory, ClassAdvisory, MechOracle},
	// Overlays, readers, tools and debuggers: ordinary programs do these too.
	"overlay_reader": {TierSuspicious, ClassIntegrity, MechHandles}, "overlay_window": {TierSuspicious, ClassIntegrity, MechWindows},
	"external_reader": {TierSuspicious, ClassIntegrity, MechHandles}, "external_handle": {TierSuspicious, ClassIntegrity, MechHandles},
	"memory_tool": {TierSuspicious, ClassIntegrity, MechHandles}, "debugger": {TierSuspicious, ClassIntegrity, MechDebug},
	// What a patch or a mod of the game also produces.
	"system_library_replaced": {TierSuspicious, ClassIntegrity, MechModules}, "system_library_shadowed": {TierSuspicious, ClassIntegrity, MechModules},
	"game_file_changed": {TierSuspicious, ClassIntegrity, MechModules}, "new_game_module": {TierSuspicious, ClassIntegrity, MechModules},
	"module_signature": {TierSuspicious, ClassIntegrity, MechModules},
	// The in-process scanner's findings carry no word on when or from where a change came.
	"code_patch": {TierSuspicious, ClassIntegrity, MechCode}, "api_hook": {TierSuspicious, ClassIntegrity, MechCode},
	"image_not_in_loader": {TierSuspicious, ClassIntegrity, MechMemory}, "unbacked_exec": {TierSuspicious, ClassIntegrity, MechMemory},
	"module_not_image": {TierSuspicious, ClassIntegrity, MechModules}, "thread_start_unbacked": {TierSuspicious, ClassIntegrity, MechMemory},
	"external_exec_regions": {TierSuspicious, ClassIntegrity, MechMemory},
	// Client-side YARA matches are reported by the untrusted client over studio-supplied
	// rules: they start flag-only (TrialByDefault) and are capped at suspicious so a single
	// unverified client YARA hit can never trigger an automatic ban on its own.
	RuleYaraMatch: {TierSuspicious, ClassIntegrity, MechYara},
	// Drivers: the state of the PC, from the client's scan and from Windows' signed driver
	// list read by the gateway at the handshake.
	"vulnerable_driver": {TierSuspicious, ClassEnvironment, MechDrivers}, "driver_vulnerable": {TierSuspicious, ClassEnvironment, MechDrivers},
	"driver_unsigned": {TierSuspicious, ClassEnvironment, MechDrivers}, "driver_test_signing": {TierSuspicious, ClassEnvironment, MechDrivers},
	// Clocks.
	"time_source_divergence": {TierSuspicious, ClassIntegrity, MechClock}, "clock_drift": {TierSuspicious, ClassIntegrity, MechClock},
	// The health of the scanner and of what the client sends. Advice only: a PC under
	// load, an antivirus or a crash produces every one of these.
	"scanner_stalled": {TierAdvisory, ClassHealth, MechScanner}, "scan_quarantined": {TierAdvisory, ClassHealth, MechScanner},
	"scan_coverage": {TierAdvisory, ClassHealth, MechScanner}, "evidence_flood": {TierAdvisory, ClassHealth, MechTelem},
	"scanner_unavailable": {TierAdvisory, ClassHealth, MechScanner}, "scanner_suspended": {TierAdvisory, ClassHealth, MechScanner},
	"scan_job_unavailable": {TierAdvisory, ClassHealth, MechScanner}, "scan_job_failing": {TierAdvisory, ClassHealth, MechScanner},
	"coverage_regressed": {TierAdvisory, ClassHealth, MechScanner},
	// Continuity and freshness of the heartbeats, as the gateway saw them.
	"telemetry_gap": {TierAdvisory, ClassHealth, MechTelem}, "telemetry_dropped": {TierAdvisory, ClassHealth, MechTelem},
	"telemetry_replay": {TierAdvisory, ClassHealth, MechTelem}, "telemetry_stale": {TierAdvisory, ClassHealth, MechTelem},
	"clock_restarted": {TierAdvisory, ClassHealth, MechTelem},
	// Scan challenges and the SDK's checks of itself. They raise what it costs to switch
	// the scanner off unseen. A cheat with the privilege of the game can answer them from
	// an untouched copy, and security software trips them, so they are advice whatever
	// they say: never on the way to a ban.
	"scan_challenge_late": {TierAdvisory, ClassHealth, MechScanner}, "scan_challenge_missed": {TierAdvisory, ClassHealth, MechScanner},
	"scan_challenge_mismatch": {TierAdvisory, ClassHealth, MechScanner}, "scan_challenge_declined": {TierAdvisory, ClassHealth, MechScanner},
	"sdk_self_check": {TierAdvisory, ClassHealth, MechScanner}, "sdk_unknown_build": {TierAdvisory, ClassHealth, MechScanner},
	// The device key did not answer the gateway again in time, or answered wrongly. The
	// session's trust level is lowered for it, which is the whole consequence: an SDK
	// from before the request existed and a TPM that is slow or busy both do this.
	"attestation_expired": {TierAdvisory, ClassHealth, MechAttest}, "reattest_failed": {TierAdvisory, ClassHealth, MechAttest},
}

// RuleKnownCheat is the rule of KnownCheat evidence.
const RuleKnownCheat = "known_cheat"

// RuleYaraMatch is the rule of client-reported YARA signature matches.
const RuleYaraMatch = "yara_match"

// RuleVulnerableDriver is the rule of client-reported BYOVD loaded driver findings.
const RuleVulnerableDriver = "vulnerable_driver"

// RuleInputAnomaly is the rule of client-reported mouse Raw Input / HID forensics findings.
const RuleInputAnomaly = "input_anomaly"

// RuleDecoyInteraction is the rule of authenticated game-server phantom decoy interactions.
const RuleDecoyInteraction = "decoy_interaction"

// KnownCheat is the evidence for a module of the game whose file has the SHA-256 of an
// entry of the studio's list of known cheat files. The hash decides: the file's name, its
// folder, its signature and whether an earlier start already had it do not matter.
func KnownCheat(cheat, module, sha256 string) Evidence {
	if module == "" {
		module = "a file"
	}
	e := ev(RuleKnownCheat, SeverityCritical, 1, true,
		fmt.Sprintf("known cheat %q: the game loaded %s, which is on the list of known cheat files (SHA-256 %s)", cheat, module, sha256))
	e.Notice = pb.EnforcementCategory_ENFORCEMENT_CATEGORY_GAME_INTEGRITY
	return e
}

// StatisticalRules are the rules that score play or input, with the advice of the Oracle.
// None of them may be strong, and none is of a class that enforcement reads.
var StatisticalRules = []string{
	"angle_snap", "headshot_rate", "time_to_damage", RuleReactionBaseline, "information_leak", "information_leak_live", "decoy_reaction", RuleDecoyInteraction,
	"macro_interval", "command_rate", "injected_input", RuleInputAnomaly, "oracle_score", "oracle_opinion", "economy_over_limit",
}

// TrialByDefault are the rules that run flag-only until an operator promotes them
// (Config.Trial, the gateway's -promote-rules). A rule that is new goes here first: it is
// recorded and compared before it adds to anybody's risk. The test of this package holds
// the list of rules that existed before the trial mode did; a rule that is in neither
// fails it.
var TrialByDefault = map[string]bool{
	// New with the cross-match baseline. On the synthetic suite it finds reaction times the
	// lobby comparison cannot, and it also flags a fast honest player with a much better
	// connection than the others (docs/detection-validation.md).
	RuleReactionBaseline: true,
	// New client-side YARA signature scanning: starts flag-only so studios can validate
	// their rule sets against real players before letting matches add to dashboard risk.
	RuleYaraMatch: true,
	// BYOVD vulnerable driver denylist matches: several known vulnerable drivers ship
	// with legitimate hardware utilities, so matches start flag-only and never trigger
	// standalone auto-ban or auto-kick.
	RuleVulnerableDriver: true,
	// User-mode mouse Raw Input (WM_INPUT) / HID forensics: strictly trial/advisory
	// with zero risk by default and never standalone auto-ban or auto-kick even if promoted.
	RuleInputAnomaly: true,
	// Authenticated game-server phantom decoy interaction telemetry: requires repeated
	// corroborated interactions across distinct invisible decoys and starts flag-only.
	RuleDecoyInteraction: true,
}

// Triable reports whether a rule can be put on trial: it is a rule of the table whose
// evidence the pipeline writes. The economy ledger, the driver list read at the handshake
// and the Oracle write their own rows and do not consult the trial list, so naming one of
// their rules would silently do nothing.
func Triable(rule string) bool {
	info, ok := ruleTable[rule]
	if !ok || info.Class == ClassLedger || info.Class == ClassAdvisory {
		return false
	}
	switch rule {
	case "driver_vulnerable", "driver_unsigned", "driver_test_signing", "economy_over_limit":
		return false
	}
	return true
}

// Rules lists every rule of the table.
func Rules() []string {
	out := make([]string, 0, len(ruleTable))
	for r := range ruleTable {
		out = append(out, r)
	}
	return out
}

// InfoOf is what the table knows about a rule. A rule that is not listed is suspicious,
// of no class and of no mechanism.
func InfoOf(rule string) RuleInfo {
	if i, ok := ruleTable[rule]; ok {
		return i
	}
	return RuleInfo{Tier: TierSuspicious}
}

// TierOf is the most one row of a rule can be; suspicious for a rule that is not listed.
func TierOf(rule string) Tier { return InfoOf(rule).Tier }

// Strong reports whether this evidence is of the strong tier: its rule is, and it is the
// kind of that rule which raises the cheater alert by default. That leaves out what the
// first recorded start of the game already had, what an operator's opt-in is needed for,
// anything below high severity, and rewritten engine code, which a listen server's
// add-ons also produce. Strong evidence is what a ban policy counts; by itself it bans
// nobody.
func (e Evidence) Strong() bool {
	return TierOf(e.Rule) == TierStrong && e.Integrity && e.Severity >= SeverityHigh &&
		e.Notice != pb.EnforcementCategory_ENFORCEMENT_CATEGORY_UNSPECIFIED && !e.NoticeOptIn && !e.engineCode && e.Trial == ""
}

// Tier is the tier of this one piece of evidence: strong when Strong says so, otherwise
// what the rule's row in the table allows, and never above suspicious then. Flag-only
// evidence is advisory whatever its rule.
func (e Evidence) Tier() Tier {
	if e.Trial != "" {
		return TierAdvisory
	}
	if e.Strong() {
		return TierStrong
	}
	return min(TierOf(e.Rule), TierSuspicious)
}
