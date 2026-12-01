package store

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// ErrConflict: the row would duplicate one that must be unique (a user name in a tenant).
var ErrConflict = errors.New("already exists")

// Dashboard roles, from least to most privileged.
const (
	RoleReadOnly = "read_only"
	RoleReviewer = "reviewer"
	RoleAdmin    = "admin"
)

// DashUser is one person's dashboard account in one tenant.
type DashUser struct {
	ID           int64
	TenantID     string
	Name         string
	Role         string
	PasswordHash string
	// TOTPSecret is the sealed two-factor secret; nil until the user has enrolled.
	TOTPSecret []byte
	// TOTPLastStep is the last time step a code was accepted for, so a code works once.
	TOTPLastStep      int64
	Disabled          bool
	CreatedAt         time.Time
	CreatedBy         string
	PasswordChangedAt time.Time
	LastLoginAt       time.Time
}

// DashUserChange names the fields of an account to write. Fields left nil are not written,
// so two changes to different fields of one account (a sign-in recording its time while an
// admin disables the account) cannot undo each other.
type DashUserChange struct {
	Role     *string
	Disabled *bool
	// PasswordHash also sets PasswordChangedAt, which must be given with it.
	PasswordHash      *string
	PasswordChangedAt time.Time
	// TOTPSecret replaces the sealed two-factor secret; a pointer to nil removes it. Either
	// way the last used time step starts again, since it belonged to the old secret.
	TOTPSecret  *[]byte
	LastLoginAt *time.Time
}

// One-time link kinds.
const (
	InviteNew   = "invite"
	InviteReset = "reset"
)

// DashInvite is a one-time link: an invitation to create the account Name with Role, or a
// password reset for UserID. Only the hash of its token is stored.
type DashInvite struct {
	TokenHash string
	TenantID  string
	Kind      string
	Name      string
	Role      string
	UserID    int64
	CreatedBy string
	CreatedAt time.Time
	ExpiresAt time.Time
	UsedAt    time.Time
}

// Dashboard session kinds.
const (
	DashSessionFull  = "full"
	DashSessionCode  = "code"  // password accepted, two-factor code pending
	DashSessionEnrol = "enrol" // password accepted, the tenant requires two-factor and the user has none
)

// DashSession is one signed-in browser. UserID 0 is the shared demo login.
type DashSession struct {
	IDHash     string
	TenantID   string
	UserID     int64
	Kind       string
	CreatedAt  time.Time
	LastSeenAt time.Time
	ExpiresAt  time.Time
	IP         string
	UserAgent  string
	// ReauthAt is when this session last proved the password, and the second factor when
	// the account has one: at sign-in, and whenever the dashboard asked again. Zero for a
	// session that never did.
	ReauthAt time.Time
	// Challenge is the value the browser's authenticator has to sign next (a passkey
	// ceremony under way), or empty.
	Challenge string
}

// Passkey is one WebAuthn credential of an account. PublicKey checks its signatures; the
// private key never leaves the user's authenticator.
type Passkey struct {
	ID           int64
	TenantID     string
	UserID       int64
	CredentialID []byte
	PublicKey    []byte // PKIX, DER
	Alg          int    // COSE algorithm identifier
	// SignCount is the authenticator's use counter at its last use; 0 for one that keeps none.
	SignCount uint32
	// RPID is the host name the passkey was made for. It works under no other.
	RPID       string
	Name       string
	CreatedAt  time.Time
	LastUsedAt time.Time
}

type TenantSettings struct {
	// RequireTOTP: every account in the tenant must sign in with a second factor.
	RequireTOTP bool
}

// AuditEntry is one line of a tenant's dashboard audit log.
type AuditEntry struct {
	ID       int64
	TenantID string
	At       time.Time
	ActorID  int64  // 0 when nobody was signed in, or for the demo login
	Actor    string // the name as it was at the time
	IP       string
	Action   string
	Target   string
	Detail   string
	PrevHash string
	Hash     string
	// Seal is a keyed fingerprint of Hash (see SetAuditSeal). Empty for entries written
	// before sealing, or by a store that was given no key.
	Seal string
}

// AuditFloor says how much of a tenant's log was moved out of the database by retention:
// every entry up to ThroughID. Hash is that entry's hash, which the oldest entry still in
// the database chains onto. The zero value means nothing was moved out.
type AuditFloor struct {
	ThroughID int64
	Hash      string
	PrunedAt  time.Time
	Seal      string
}

// Why VerifyAudit stopped at an entry.
const (
	AuditBrokenChain = "chain" // the entry does not follow from its content and the entry before it
	AuditBrokenSeal  = "seal"  // the entry's seal was not made with this gateway's key, or is missing
	AuditBrokenFloor = "floor" // the record of what retention moved out was not made with this gateway's key
)

// AuditCheck is what VerifyAudit found.
type AuditCheck struct {
	// Entries is how many entries were read, the broken one included.
	Entries int
	// BrokenID is the first entry that fails, 0 when none does; Problem says how.
	BrokenID int64
	Problem  string
	// Sealed entries carry a valid seal. Unsealed ones were written before sealing began;
	// only the chain covers them.
	Sealed   int
	Unsealed int
	// Floor is what retention moved out of the database.
	Floor AuditFloor
}

type AuditFilter struct {
	// BeforeID, when above zero, returns entries older than that id (for paging).
	BeforeID int64
	// ActionPrefixes, when not empty, keeps entries whose action starts with one of them.
	ActionPrefixes []string
	Limit          int
}

// AuthStore persists dashboard accounts, sign-in sessions, invites and the audit log.
// Reads and writes take the tenant id wherever a row belongs to one.
type AuthStore interface {
	CountDashUsers(ctx context.Context, tenant string) (int, error)
	// CreateDashUser sets u.ID. ErrConflict when the tenant already has that name.
	CreateDashUser(ctx context.Context, u *DashUser) error
	GetDashUser(ctx context.Context, tenant string, id int64) (*DashUser, error)
	GetDashUserByName(ctx context.Context, tenant, name string) (*DashUser, error)
	ListDashUsers(ctx context.Context, tenant string) ([]DashUser, error)
	// UpdateDashUser writes the fields named in ch and leaves the others as they are.
	UpdateDashUser(ctx context.Context, tenant string, id int64, ch DashUserChange) error
	// AdvanceTOTPStep records step as used; false when that step or a later one already was.
	// The second-factor calls name the tenant as well as the user: an id from another
	// tenant matches nothing.
	AdvanceTOTPStep(ctx context.Context, tenant string, userID, step int64) (bool, error)
	SetRecoveryCodes(ctx context.Context, tenant string, userID int64, hashes []string) error
	// UseRecoveryCode removes the code; false when the user has no such code.
	UseRecoveryCode(ctx context.Context, tenant string, userID int64, hash string) (bool, error)
	CountRecoveryCodes(ctx context.Context, tenant string, userID int64) (int, error)

	// AddPasskey sets p.ID. ErrConflict when the credential is already registered, to
	// whomever.
	AddPasskey(ctx context.Context, p *Passkey) error
	ListPasskeys(ctx context.Context, tenant string, userID int64) ([]Passkey, error)
	// PasskeyCounts is how many passkeys each account of the tenant has, by user id.
	PasskeyCounts(ctx context.Context, tenant string) (map[int64]int, error)
	// UsePasskey records a use: the authenticator's counter and the time.
	UsePasskey(ctx context.Context, tenant string, userID, id int64, signCount uint32, at time.Time) error
	DeletePasskey(ctx context.Context, tenant string, userID, id int64) error
	// DeletePasskeys removes every passkey of the account and returns how many.
	DeletePasskeys(ctx context.Context, tenant string, userID int64) (int, error)

	CreateDashInvite(ctx context.Context, inv *DashInvite) error
	// GetDashInvite returns a link that is unused and not expired at now.
	GetDashInvite(ctx context.Context, tokenHash string, now time.Time) (*DashInvite, error)
	// RedeemDashInvite marks the link used and returns it; ErrNotFound when it is unknown,
	// already used or expired. Of two concurrent calls one succeeds.
	RedeemDashInvite(ctx context.Context, tokenHash string, now time.Time) (*DashInvite, error)
	ListDashInvites(ctx context.Context, tenant string, now time.Time) ([]DashInvite, error)
	RevokeDashInvite(ctx context.Context, tenant, tokenHash string) error
	// RevokeDashResets removes the user's unused password-reset links and returns how many.
	RevokeDashResets(ctx context.Context, tenant string, userID int64) (int, error)

	PutDashSession(ctx context.Context, s *DashSession) error
	GetDashSession(ctx context.Context, idHash string) (*DashSession, error)
	TouchDashSession(ctx context.Context, idHash string, at time.Time) error
	DeleteDashSession(ctx context.Context, idHash string) error
	// DeleteDashSessions removes a user's sessions except exceptHash and returns how many.
	DeleteDashSessions(ctx context.Context, tenant string, userID int64, exceptHash string) (int, error)
	ListDashSessions(ctx context.Context, tenant string, userID int64, now time.Time) ([]DashSession, error)
	// PruneDashSessions removes sessions that expired by now, and those not seen since
	// idleBefore (the zero time keeps idle ones).
	PruneDashSessions(ctx context.Context, now, idleBefore time.Time) error
	LoginLimitStore
	// ConfirmDashSession records that the session proved its password again at that time.
	ConfirmDashSession(ctx context.Context, idHash string, at time.Time) error
	// SetDashChallenge stores the session's pending passkey challenge, replacing any other.
	SetDashChallenge(ctx context.Context, idHash, challenge string) error
	// TakeDashChallenge clears the pending challenge if it is this one, and reports
	// whether it was. A challenge is therefore good for one attempt.
	TakeDashChallenge(ctx context.Context, idHash, challenge string) (bool, error)

	GetTenantSettings(ctx context.Context, tenant string) (TenantSettings, error)
	PutTenantSettings(ctx context.Context, tenant string, s TenantSettings) error

	// SetAuditSeal gives the store the keyed function that seals audit entries: every
	// entry appended from then on carries seal(hash), and VerifyAudit checks it. The key
	// stays with the caller, outside the database.
	SetAuditSeal(seal func(hash string) string)
	// AppendAudit sets e.ID, e.PrevHash, e.Hash and e.Seal. There is no update, and no
	// delete other than PruneAudit.
	AppendAudit(ctx context.Context, e *AuditEntry) error
	ListAudit(ctx context.Context, tenant string, f AuditFilter) ([]AuditEntry, error)
	// AuditAfter returns the tenant's entries with an id above afterID, oldest first.
	AuditAfter(ctx context.Context, tenant string, afterID int64, limit int) ([]AuditEntry, error)
	// VerifyAudit walks a tenant's log from the oldest entry in the database: each entry
	// must follow from its content and the one before it (the first from the floor, if
	// retention moved entries out) and, once sealing began, carry this gateway's seal.
	VerifyAudit(ctx context.Context, tenant string) (AuditCheck, error)
	// PruneAudit moves the tenant's entries older than before out of the database, but
	// none above maxID (the caller passes the last entry it holds a copy of elsewhere). It
	// records the new floor and returns how many entries went and the id of the last one.
	PruneAudit(ctx context.Context, tenant string, before time.Time, maxID int64, at time.Time) (removed int, throughID int64, err error)
}

// floorSealInput is what a floor's seal is made over.
func floorSealInput(tenant string, throughID int64, hash string) string {
	return "audit-floor\x00" + tenant + "\x00" + strconv.FormatInt(throughID, 10) + "\x00" + hash
}

// checkAudit is VerifyAudit over entries in ascending order, shared by the stores.
func checkAudit(tenant string, floor AuditFloor, seal func(string) string, next func() (*AuditEntry, error)) (AuditCheck, error) {
	c := AuditCheck{Floor: floor}
	if floor.ThroughID > 0 && seal != nil && floor.Seal != seal(floorSealInput(tenant, floor.ThroughID, floor.Hash)) {
		c.BrokenID, c.Problem = floor.ThroughID, AuditBrokenFloor
		return c, nil
	}
	prev := floor.Hash
	for {
		e, err := next()
		if err != nil {
			return c, err
		}
		if e == nil {
			return c, nil
		}
		c.Entries++
		if e.ID <= floor.ThroughID || e.PrevHash != prev || e.Hash != auditHash(prev, e) {
			c.BrokenID, c.Problem = e.ID, AuditBrokenChain
			return c, nil
		}
		switch {
		case seal == nil:
		case e.Seal == "" && c.Sealed == 0:
			c.Unsealed++
		case e.Seal != seal(e.Hash):
			// Also an entry without a seal after sealed ones: nothing this gateway wrote.
			c.BrokenID, c.Problem = e.ID, AuditBrokenSeal
			return c, nil
		default:
			c.Sealed++
		}
		prev = e.Hash
	}
}

// LoginLimit is one row of the sign-in limiter's state, kept so that a restart does not
// lift a lock. Kind says what Key is (the dashboard defines the kinds); the row is of no
// use after Expires.
type LoginLimit struct {
	Kind, Key   string
	N, Locks    int
	First, Last time.Time
	Until       time.Time
	Expires     time.Time
}

// LoginLimitStore keeps dashboard sign-in rate limits and lockouts across restarts.
// Extracted as a narrow interface so hot-state stores (such as Valkey) can back sign-in
// throttling without replacing the relational AuthStore.
type LoginLimitStore interface {
	// PutLoginLimit stores (or replaces) one sign-in limit, DeleteLoginLimit removes one,
	// and LoginLimits returns those that have not expired by now, removing the rest.
	PutLoginLimit(ctx context.Context, l LoginLimit) error
	DeleteLoginLimit(ctx context.Context, kind, key string) error
	LoginLimits(ctx context.Context, now time.Time) ([]LoginLimit, error)
}

// Fits reports whether e is the entry that follows the one whose hash is prev: its link
// names prev and its own hash covers its fields.
func (e *AuditEntry) Fits(prev string) bool {
	return e.PrevHash == prev && e.Hash == auditHash(prev, e)
}

// DashboardKeyFile is the file in the gateway's data directory that holds the dashboard
// key: it seals two-factor secrets and audit entries. It is not in the database, so a
// copy of the database, or someone who can only write to the database, does not have it.
const DashboardKeyFile = "dashboard-secret.key"

// ReadDashboardKey reads the dashboard key from a data directory; nil when there is none
// yet.
func ReadDashboardKey(dir string) ([]byte, error) {
	path := filepath.Join(dir, DashboardKeyFile)
	b, err := os.ReadFile(path) // #nosec G304 -- a fixed file name in the data directory the operator gave
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	key, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(key) < 32 {
		return nil, fmt.Errorf("%s: want at least 64 hex characters", path)
	}
	return key, nil
}

// AuditSealFromKey returns the function that seals audit entries under the dashboard key
// (SetAuditSeal): an HMAC under a key derived from it for this one purpose.
func AuditSealFromKey(key []byte) func(string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte("carthago dashboard audit seal v1"))
	sub := m.Sum(nil)
	return func(msg string) string {
		m := hmac.New(sha256.New, sub)
		m.Write([]byte(msg))
		return hex.EncodeToString(m.Sum(nil))
	}
}

// auditHash chains an entry to the one before it. Every field is length-prefixed, so two
// different entries cannot serialise to the same bytes.
func auditHash(prev string, e *AuditEntry) string {
	h := sha256.New()
	var n [8]byte
	put := func(s string) {
		binary.BigEndian.PutUint64(n[:], uint64(len(s)))
		h.Write(n[:])
		h.Write([]byte(s))
	}
	num := func(v int64) {
		binary.BigEndian.PutUint64(n[:], uint64(v)) // #nosec G115 -- the bit pattern of a number is fed to a hash
		h.Write(n[:])
	}
	put(prev)
	put(e.TenantID)
	num(e.At.UnixMilli())
	num(e.ActorID)
	put(e.Actor)
	put(e.IP)
	put(e.Action)
	put(e.Target)
	put(e.Detail)
	return hex.EncodeToString(h.Sum(nil))
}

func matchesAction(action string, prefixes []string) bool {
	if len(prefixes) == 0 {
		return true
	}
	for _, p := range prefixes {
		if len(action) >= len(p) && action[:len(p)] == p {
			return true
		}
	}
	return false
}

var (
	_ AuthStore = (*Postgres)(nil)
	_ AuthStore = (*Memory)(nil)
)
