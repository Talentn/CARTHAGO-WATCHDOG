package store

import (
	"context"
	"sort"
	"time"
)

// Evidence is one detection verdict about one player, from a client finding or a gameplay
// rule. Severity follows analyzer.Severity (0 info .. 4 critical).
type Evidence struct {
	ID         int64
	TenantID   string
	PlayerHash string
	SessionID  string
	MatchID    string
	Source     string // "client" | "gameplay"
	Rule       string
	Severity   int
	Score      float64
	Integrity  bool
	// Bot marks gameplay evidence about an Computer-controlled slot. It is kept so a studio can see how
	// the rules read machine aim, and is excluded from every risk and flag count.
	Bot        bool
	Summary    string
	Raw        string
	ObservedAt time.Time

	// Provenance. Tier follows analyzer.Tier and is never above strong for one row; Class
	// and Mechanism follow analyzer.Class and the mechanism names. Observer is who saw it.
	// TrustLevel is the trust level of the session it was observed in, -1 when it was not
	// observed in a session.
	Tier       int
	Class      string
	Mechanism  string
	Observer   string
	TrustLevel int
	// Fingerprint names what was observed, the same in every session of the player: risk
	// and corroboration count a fingerprint once. Dedup names the finding within its
	// session: AddEvidence does not add a second row with the same tenant, session and
	// Dedup, it raises Occurrences and LastSeen of the row that is there. Empty: no
	// de-duplication.
	Fingerprint string
	Dedup       string
	Occurrences int
	LastSeen    time.Time
	// ExpiresAt is when the row stops counting toward risk and decisions. AddEvidence
	// sets it to DefaultEvidenceLifetime after ObservedAt when it is zero.
	ExpiresAt time.Time
}

// Expired: the row is history at now.
func (e *Evidence) Expired(now time.Time) bool {
	return !e.ExpiresAt.IsZero() && !e.ExpiresAt.After(now)
}

// CountsTowardRisk: the row is of a class that adds to a player's risk. Advice, the
// scanner's health and flag-only evidence do not (analyzer.Class.Risk).
func (e *Evidence) CountsTowardRisk() bool {
	return e.Class != ClassAdvisory && e.Class != ClassHealth && e.Class != ClassTrial
}

// The classes that add nothing to risk, as analyzer names them. A row of ClassTrial is
// flag-only: its rule is on trial, or is not validated for this kind of player.
const (
	ClassAdvisory = "advisory"
	ClassHealth   = "health"
	ClassTrial    = "trial"
)

// DefaultEvidenceLifetime is how long a row counts when its writer set no end.
const DefaultEvidenceLifetime = 90 * 24 * time.Hour

const (
	SourceClient   = "client"
	SourceGameplay = "gameplay"
)

// Who observed a piece of evidence.
const (
	ObserverClient     = "client"      // the SDK or its companion, on the player's PC
	ObserverGateway    = "gateway"     // the gateway itself, from what it verified
	ObserverGameServer = "game_server" // one of the studio's game servers
)

// Telemetry is the latest scanner health a session reported.
type Telemetry struct {
	SessionID          string
	UpdatedAt          time.Time
	Activity           uint32
	WorkerCPUNs        uint64
	Slices             uint64
	SliceCPUMaxNs      uint64
	SliceOverruns      uint64
	Frames             uint64
	JobsQuarantined    uint32
	FindingsDropped    uint64
	FindingsTotal      uint64
	InputThreadCPUNs   uint64
	MouseEvents        uint64
	InjectedEvents     uint64
	MitigationsApplied uint64
	MitigationsFailed  uint64
	Coverage           string // JSON list of per-job coverage
	// CoverageLevel is analyzer.CoverageLevel: how much of what the scanner is there to
	// see this session's heartbeats account for. CoverageNote says why. Link is a JSON
	// object with what the gateway saw of the connection. None of it is evidence.
	CoverageLevel string
	CoverageNote  string
	Link          string
}

// SessionRow is a session as the dashboard lists it.
type SessionRow struct {
	Session
	EvidenceCount int
	MaxSeverity   int // -1 when there is no evidence
}

// PlayerRow aggregates one player's sessions and evidence for a tenant.
type PlayerRow struct {
	PlayerHash    string
	Sessions      int
	LastSeen      time.Time
	TrustLevel    uint32 // of the most recent session
	EvidenceCount int
	MaxSeverity   int
	Integrity     int     // integrity (client-tamper) evidence count
	Risk          float64 // see RiskWeight
	TopRule       string  // rule of the highest-severity evidence
	Bot           bool    // an Computer-controlled slot: evidence is shown, risk stays 0
}

// Overview is the dashboard's headline numbers for a tenant.
type Overview struct {
	OnlineSessions int
	Sessions       int // created since the window start
	Players        int
	FlaggedPlayers int
	Evidence       int // above info, since the window start
	TrustLevels    [4]int
	Matches        int
}

type EvidenceFilter struct {
	PlayerHash  string
	SessionID   string
	MatchID     string
	MinSeverity int
	// MinTier leaves out rows below a tier. ActiveAt, when set, leaves out rows that have
	// expired at that time.
	MinTier  int
	ActiveAt time.Time
	// Class, when set, keeps only rows of that class (ClassTrial lists the flag-only rows).
	Class string
	Limit int
}

type SessionFilter struct {
	PlayerHash string
	Limit      int
}

type PlayerFilter struct {
	FlaggedOnly bool
	Limit       int
	// Now is the time risk is computed at: evidence that has expired by then adds
	// nothing. Zero is the current time.
	Now time.Time
}

func (f PlayerFilter) now() time.Time {
	if f.Now.IsZero() {
		return time.Now()
	}
	return f.Now
}

// EvidenceStore persists detections for the pipeline and serves the dashboard's read-only,
// tenant-scoped queries. Every read takes the tenant id and must never return another
// tenant's rows.
type EvidenceStore interface {
	// AddEvidence stores rows and sets their ID, Occurrences and ExpiresAt. A row whose
	// Dedup is already stored for its tenant and session is not added again: the stored
	// row's Occurrences and LastSeen are raised, and the row comes back with that ID and
	// an Occurrences above 1.
	AddEvidence(ctx context.Context, ev []Evidence) error
	PutTelemetry(ctx context.Context, t *Telemetry) error
	// AdvanceMatch records batch seq for a match; fresh=false means seq was not above the last
	// accepted one (a retry or replay) and the batch must not be analysed.
	AdvanceMatch(ctx context.Context, tenant, matchID string, seq uint64, at time.Time, over bool) (fresh bool, err error)

	// Overview counts since a time; a session is online when its last heartbeat is not
	// before online. Evidence that has expired at now adds nothing to who is flagged.
	Overview(ctx context.Context, tenant string, since, online, now time.Time) (Overview, error)
	ListSessions(ctx context.Context, tenant string, f SessionFilter) ([]SessionRow, error)
	GetTelemetry(ctx context.Context, tenant, sessionID string) (*Telemetry, error)
	ListEvidence(ctx context.Context, tenant string, f EvidenceFilter) ([]Evidence, error)
	GetEvidence(ctx context.Context, tenant string, id int64) (*Evidence, error)
	ListPlayers(ctx context.Context, tenant string, f PlayerFilter) ([]PlayerRow, error)

	GameplayStore
}

// RiskWeight is a severity's contribution to a player's risk, multiplied by the evidence score.
// Info evidence (allowlisted overlays) adds nothing. A player's risk is the sum over what
// was observed, not over rows: rows with the same Fingerprint count once, at their highest,
// so the same finding in ten sessions is not ten times the risk. Expired rows, rows about
// bots, advice, the scanner's health and flag-only rows add nothing.
var RiskWeight = [5]float64{0, 1, 3, 6, 10}

// FlaggedRisk is the risk at which a player is listed as flagged: one confident medium, or any
// high or critical verdict.
const FlaggedRisk = 1.5

func riskOf(severity int, score float64) float64 {
	if severity < 0 || severity >= len(RiskWeight) {
		return 0
	}
	return RiskWeight[severity] * score
}

func limitOr(n, def int) int {
	if n <= 0 || n > 1000 {
		return def
	}
	return n
}

func sortPlayers(rows []PlayerRow) {
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Risk != rows[j].Risk {
			return rows[i].Risk > rows[j].Risk
		}
		return rows[i].LastSeen.After(rows[j].LastSeen)
	})
}

var (
	_ EvidenceStore = (*Postgres)(nil)
	_ EvidenceStore = (*Memory)(nil)
)
