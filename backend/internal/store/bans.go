package store

import (
	"context"
	"errors"
	"time"
)

// BanAutomatic is who banned when the gateway did it by itself.
const BanAutomatic = "automatic"

// Ban refuses one studio's sessions to a player account and to the device key that account
// was using. Either one matching is enough: a new account on the same device key is
// refused, and so is the same account on another machine.
type Ban struct {
	ID       int64
	TenantID string
	// Ref is what a banned player is shown and can quote to the studio. It says nothing
	// about why.
	Ref        string
	PlayerHash string
	// DeviceID is the device key of the session the ban was made from; empty for a ban
	// made without one. DeviceTPM: that key lives in the machine's TPM. A software key is
	// replaced by reinstalling, so only a TPM key ties the ban to the machine.
	DeviceID  string
	DeviceTPM bool
	Reason    string
	// Rule is the rule (automatic) or category the ban rests on; empty when a person
	// banned without naming one.
	Rule      string
	SessionID string
	BannedBy  string // a dashboard account's name, or BanAutomatic
	BannedAt  time.Time
	// EffectiveAt is later than BannedAt for an automatic ban made while the studio has a
	// delay set. Until then the ban is pending: listed, liftable, and refusing nobody.
	EffectiveAt time.Time
	LiftedBy    string
	LiftedAt    time.Time // zero while the ban stands
	LiftNote    string
	// Shadow: the ban was made while the studio's shadow period was on. Until EffectiveAt
	// the player is in the shadow pool: playing, told nothing, matched with the others in
	// it. LandedAt is when the gateway applied the ban, at the end of the period or on a
	// reviewer's "Ban now"; zero while the player is in the pool.
	Shadow   bool
	LandedAt time.Time
	// ShadowOf is empty for the player who was caught. For another account that connected
	// from that player's device key it is the reference of that player's ban.
	ShadowOf string
	// ExpiresAt is when the ban ends by itself; zero for a ban without an end. Every ban
	// the gateway makes by itself has one (AddBan refuses it otherwise): only a person
	// bans without an end.
	ExpiresAt time.Time
	// Tier is the tier the player's evidence had reached when the ban was made
	// (analyzer.Tier), and Decision the record of that decision as JSON: the policy in
	// force and the evidence that was counted, as it stood.
	Tier     int
	Decision string
	// ConfirmedBy is the reviewer who confirmed an automatic ban, empty until one does.
	ConfirmedBy string
	ConfirmedAt time.Time
	// OverrideReason is what an admin wrote to ban without an end on evidence that does
	// not carry it.
	OverrideReason string
}

func (b *Ban) Lifted() bool { return !b.LiftedAt.IsZero() }

// Temporary: the ban has an end.
func (b *Ban) Temporary() bool { return !b.ExpiresAt.IsZero() }

// Expired: the ban had an end and it has passed. An expired ban refuses nobody and is
// kept as history; it was not reversed, so what followed from it stays.
func (b *Ban) Expired(now time.Time) bool { return b.Temporary() && !b.ExpiresAt.After(now) }

// Pending: the ban stands but does not refuse anybody yet.
func (b *Ban) Pending(now time.Time) bool {
	return !b.Lifted() && !b.Expired(now) && b.EffectiveAt.After(now)
}

// Active: the ban refuses handshakes now.
func (b *Ban) Active(now time.Time) bool {
	return !b.Lifted() && !b.Expired(now) && !b.EffectiveAt.After(now)
}

// Automatic: the gateway made the ban by itself.
func (b *Ban) Automatic() bool { return b.BannedBy == BanAutomatic }

// ErrAutomaticWithoutEnd is what AddBan answers for a ban the gateway made by itself that
// has no end, or one further away than MaxAutomaticBan that no reviewer has confirmed. It
// is the last line of the rule that only a person bans without an end.
var ErrAutomaticWithoutEnd = errors.New("store: an automatic ban must have an end, at most 30 days after it takes effect")

// ErrNoReviewer is what ReviewBan answers when nobody, or the gateway itself, reviews.
var ErrNoReviewer = errors.New("store: a ban is reviewed by a person")

// endAllowed reports whether the ban may be stored with the end it has.
func (b *Ban) endAllowed() bool {
	if !b.Automatic() {
		return true
	}
	return b.Temporary() && (b.ConfirmedBy != "" || b.ExpiresAt.Sub(b.EffectiveAt) <= MaxAutomaticBan)
}

// MaxAutomaticBan bounds how long a ban the gateway makes by itself lasts, counted from
// the moment it takes effect.
const MaxAutomaticBan = 30 * 24 * time.Hour

// Proposal states.
const (
	ProposalOpen     = "open"
	ProposalApproved = "approved"
	ProposalRejected = "rejected"
)

// BanProposal is a ban the gateway proposes under the review policy. It refuses nobody.
type BanProposal struct {
	ID         int64
	TenantID   string
	PlayerHash string
	DeviceID   string
	SessionID  string
	Rule       string
	Reason     string
	Tier       int
	Decision   string
	CreatedAt  time.Time
	State      string
	DecidedBy  string
	DecidedAt  time.Time
	Note       string
	// BanRef is the reference of the ban an approval made.
	BanRef string
}

// Appeal states.
const (
	AppealOpen       = "open"
	AppealUpheld     = "upheld"
	AppealOverturned = "overturned"
)

// BanAppeal is what a banned player has to say about a ban, passed on by the studio.
type BanAppeal struct {
	ID         int64
	TenantID   string
	BanID      int64
	BanRef     string
	PlayerHash string
	Statement  string
	CreatedAt  time.Time
	State      string
	DecidedBy  string
	DecidedAt  time.Time
	Note       string
}

// InPool: the player of this ban is in the shadow pool now.
func (b *Ban) InPool(now time.Time) bool { return b.Shadow && b.LandedAt.IsZero() && b.Pending(now) }

// BanStore keeps bans. Everything is scoped to a tenant.
type BanStore interface {
	// AddBan stores a ban and sets b.ID.
	AddBan(ctx context.Context, b *Ban) error
	// LiftBan marks a standing ban as lifted and returns it; ErrNotFound when the tenant
	// has no standing ban with that id.
	LiftBan(ctx context.Context, tenant string, id int64, by, note string, at time.Time) (*Ban, error)
	// ListBans returns the tenant's bans, newest first.
	ListBans(ctx context.Context, tenant string, limit int) ([]Ban, error)
	// StandingBan returns a ban that is not lifted, has not ended at now, and names the
	// account or the device key: the one that takes effect first; pending ones are
	// included. ErrNotFound when there is none. An empty deviceID matches no ban by device.
	StandingBan(ctx context.Context, tenant, playerHash, deviceID string, now time.Time) (*Ban, error)
	// GetBan returns one ban of the tenant by id, GetBanByRef by its reference.
	GetBan(ctx context.Context, tenant string, id int64) (*Ban, error)
	GetBanByRef(ctx context.Context, tenant, ref string) (*Ban, error)
	// ReviewBan records a reviewer's confirmation of a standing ban. With expires set the
	// ban's end changes too (the zero time: no end), and override is kept as the reason
	// an admin gave for that. ErrNotFound when the tenant has no such ban that stands.
	ReviewBan(ctx context.Context, tenant string, id int64, by string, at time.Time, expires *time.Time, override string) (*Ban, error)

	// AddBanProposal stores a proposal and sets p.ID. created is false, and p is the one
	// that is open, when the player already has an open proposal.
	AddBanProposal(ctx context.Context, p *BanProposal) (created bool, err error)
	// ListBanProposals returns the tenant's proposals, newest first; an empty state lists
	// every state.
	ListBanProposals(ctx context.Context, tenant, state string, limit int) ([]BanProposal, error)
	// DecideBanProposal closes an open proposal. ErrNotFound when the tenant has no such
	// open proposal, so one caller decides it.
	DecideBanProposal(ctx context.Context, tenant string, id int64, state, by, note, banRef string, at time.Time) (*BanProposal, error)

	// AddBanAppeal stores an appeal and sets a.ID. created is false, and a is the one
	// that is open, when the ban already has an open appeal.
	AddBanAppeal(ctx context.Context, a *BanAppeal) (created bool, err error)
	// ListBanAppeals returns the tenant's appeals, newest first; an empty state lists
	// every state, and a ban id other than 0 only that ban's.
	ListBanAppeals(ctx context.Context, tenant, state string, banID int64, limit int) ([]BanAppeal, error)
	// DecideBanAppeal closes an open appeal; ErrNotFound when there is no such open one.
	DecideBanAppeal(ctx context.Context, tenant string, id int64, state, by, note string, at time.Time) (*BanAppeal, error)
	// BanDelay is how long the tenant's automatic bans wait before they take effect.
	BanDelay(ctx context.Context, tenant string) (time.Duration, error)
	SetBanDelay(ctx context.Context, tenant string, d time.Duration) error

	// ShadowPeriod is how long the tenant keeps a caught player in the shadow pool before
	// the ban takes effect. Zero is off.
	ShadowPeriod(ctx context.Context, tenant string) (time.Duration, error)
	SetShadowPeriod(ctx context.Context, tenant string, d time.Duration) error
	// ListShadowBans returns the bans of the shadow pool that stand and have not landed,
	// the one that ends first first. An empty tenant lists every tenant's.
	ListShadowBans(ctx context.Context, tenant string) ([]Ban, error)
	// LandShadowBan marks a ban of the shadow pool as applied at a time and, when that is
	// before the end of its period, makes it take effect then. ErrNotFound when the
	// tenant has no such ban that stands and has not landed, so one caller applies it.
	LandShadowBan(ctx context.Context, tenant string, id int64, at time.Time) (*Ban, error)
	// ListShadowMembers returns the bans, lifted or not, of the accounts that came into
	// the pool through the device key of the ban with reference of, newest first.
	ListShadowMembers(ctx context.Context, tenant, of string) ([]Ban, error)
}

// MaxBanDelay bounds the delay of automatic bans.
const MaxBanDelay = 7 * 24 * time.Hour

// MaxShadowPeriod bounds the shadow period.
const MaxShadowPeriod = 90 * 24 * time.Hour

func clampShadowPeriod(d time.Duration) time.Duration {
	return min(max(d, 0), MaxShadowPeriod).Truncate(time.Second)
}

var (
	_ BanStore = (*Postgres)(nil)
	_ BanStore = (*Memory)(nil)
)
