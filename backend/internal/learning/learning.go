// Package learning turns bans into what the product learns from. A ban that rests on
// corroborated evidence, or on strong evidence that a reviewer has looked at, labels the
// banned account's recent sessions as cheating for the Oracle's training data, and
// lifting the ban takes those labels away again. Files that only
// banned accounts load are proposed as known cheat files; a reviewer decides. Nothing
// here bans anybody, and nothing is added to the list of known cheats without a person.
package learning

import (
	"context"
	"errors"
	"log/slog"
	"math"
	"sort"
	"strings"
	"time"

	pb "carthago/backend/gen/carthago/v1"
	"carthago/backend/internal/analyzer"
	"carthago/backend/internal/store"
)

// LabelWindow is how far back from a ban the banned account's sessions are labelled.
const LabelWindow = 30 * 24 * time.Hour

// maxSessions bounds the sessions of one account a ban labels.
const maxSessions = 1000

// Store is what the labeler needs from the gateway's store.
type Store interface {
	SetSessionLabel(ctx context.Context, l *store.SessionLabel, action, remote string) error
	GetSessionLabel(ctx context.Context, tenant, sessionID string) (*store.SessionLabel, error)
	ListSessionLabels(ctx context.Context, tenant string, f store.OracleFilter) ([]store.SessionLabel, error)
	ListSessions(ctx context.Context, tenant string, f store.SessionFilter) ([]store.SessionRow, error)
	ListEvidence(ctx context.Context, tenant string, f store.EvidenceFilter) ([]store.Evidence, error)
}

// Labeler labels sessions from bans. It is a bans.Hook.
type Labeler struct {
	st  Store
	log *slog.Logger
	// Now is the clock; tests replace it.
	Now func() time.Time
}

func NewLabeler(st Store, log *slog.Logger) *Labeler {
	return &Labeler{st: st, log: log, Now: time.Now}
}

// Teaches reports whether a ban as it is on record may teach the training data: it has
// not been lifted, and a person made it, or the gateway made it on corroborated evidence,
// or a reviewer confirmed the gateway's ban on strong evidence. Both the labeler and the
// export go by this rule.
func Teaches(b *store.Ban) bool {
	if b == nil || b.Lifted() {
		return false
	}
	if !b.Automatic() {
		return true
	}
	return analyzer.Tier(b.Tier) >= analyzer.TierCorroborated || (b.ConfirmedBy != "" && analyzer.Tier(b.Tier) >= analyzer.TierStrong)
}

// certain reports whether a ban is something to learn from. A ban the gateway made by
// itself is, when its evidence was corroborated or better, or once a reviewer has
// confirmed it: a ban on one strong observation that nobody has looked at teaches
// nothing, so that one wrong finding cannot write "confirmed cheating" into the training
// data. A person's ban is, when the evidence on record for the player was strong when
// the ban was made, or the session it was made from holds strong evidence; a ban on a
// reviewer's judgement alone labels nothing, and the reviewer can label the session by
// hand.
func (l *Labeler) certain(ctx context.Context, b *store.Ban) bool {
	if b.Automatic() {
		return Teaches(b)
	}
	if analyzer.Tier(b.Tier) >= analyzer.TierStrong {
		return true
	}
	if b.SessionID == "" {
		return false
	}
	evidence, err := l.st.ListEvidence(ctx, b.TenantID, store.EvidenceFilter{SessionID: b.SessionID, MinSeverity: int(analyzer.SeverityHigh), Limit: 500})
	if err != nil {
		l.log.Warn("ban labels", "ban", b.Ref, "err", err)
		return false
	}
	for _, e := range evidence {
		if e.Integrity && analyzer.TierOf(e.Rule) == analyzer.TierStrong {
			return true
		}
	}
	return false
}

// Confirmed labels from a ban of the gateway's own that a reviewer has now confirmed
// (bans.ConfirmHook).
func (l *Labeler) Confirmed(b *store.Ban) { l.Banned(b) }

// cheatType is the cheat type of a ban's labels: the category a person banned under, and
// client tampering for the integrity findings that ban automatically.
func cheatType(b *store.Ban) string {
	switch {
	case b.BannedBy != store.BanAutomatic:
		return b.Rule
	case strings.HasPrefix(b.Rule, "economy_"), b.ShadowOf != "":
		return ""
	}
	return "client_tampering"
}

// origin is how a ban's labels name where they come from: the source, and the words the
// session page and the label history show.
func origin(b *store.Ban) (source, by string) {
	if b.Shadow {
		return store.LabelSourceShadow, "shadow pool " + b.Ref
	}
	return store.LabelSourceBan, "ban " + b.Ref
}

// Banned labels the session a ban was made from, and the account's other sessions of the
// last LabelWindow, as confirmed cheating with the ban as the source. A session that
// already has a label keeps it. A ban into the shadow pool labels the same way, from the
// moment the player enters. An account that is in the pool because it connected from a
// pooled player's device key is labelled from that session on, not back in time: nothing
// was found on the account itself.
func (l *Labeler) Banned(b *store.Ban) {
	ctx := context.Background()
	if !l.certain(ctx, b) {
		return
	}
	ids := []string{}
	if b.SessionID != "" {
		ids = append(ids, b.SessionID)
	}
	rows, err := l.st.ListSessions(ctx, b.TenantID, store.SessionFilter{PlayerHash: b.PlayerHash, Limit: maxSessions})
	if err != nil {
		l.log.Warn("ban labels", "ban", b.Ref, "err", err)
		return
	}
	// The account's own ban reaches back; an account that joined the pool through the
	// device key is labelled from its joining on, which matters when the ban is learned
	// from only later, on a reviewer's confirmation.
	since := b.BannedAt.Add(-LabelWindow)
	if b.ShadowOf != "" {
		since = b.BannedAt
	}
	for _, r := range rows {
		if r.SessionID != b.SessionID && !r.CreatedAt.Before(since) {
			ids = append(ids, r.SessionID)
		}
	}
	if n := l.label(ctx, b, ids); n > 0 {
		l.log.Info("sessions labelled from a ban", "ban", b.Ref, "tenant", b.TenantID, "player", b.PlayerHash, "sessions", n, "shadow_pool", b.Shadow)
	}
}

// PoolSession labels a session that a player in the shadow pool starts (bans.SessionHook):
// what the pool collects is every session until the ban takes effect.
func (l *Labeler) PoolSession(b *store.Ban, sess store.Session) {
	ctx := context.Background()
	if sess.TenantID != b.TenantID || sess.PlayerHash != b.PlayerHash || !l.certain(ctx, b) {
		return
	}
	l.label(ctx, b, []string{sess.SessionID})
}

func (l *Labeler) label(ctx context.Context, b *store.Ban, ids []string) int {
	source, by := origin(b)
	note := by
	switch {
	case b.ShadowOf != "":
		note += ": plays on the device key of " + b.ShadowOf
	case b.Rule != "":
		note += " on " + b.Rule
	}
	n := 0
	for _, id := range ids {
		if _, err := l.st.GetSessionLabel(ctx, b.TenantID, id); err == nil {
			continue
		} else if !errors.Is(err, store.ErrNotFound) {
			l.log.Warn("ban labels", "ban", b.Ref, "err", err)
			return n
		}
		label := &store.SessionLabel{TenantID: b.TenantID, SessionID: id, PlayerHash: b.PlayerHash, Label: store.LabelConfirmedCheat, CheatType: cheatType(b),
			Note: note, Reviewer: by, LabelledAt: l.Now(), Source: source, BanRef: b.Ref}
		if err := l.st.SetSessionLabel(ctx, label, store.LabelSet, ""); err != nil {
			l.log.Warn("ban labels", "ban", b.Ref, "err", err)
			return n
		}
		n++
	}
	return n
}

// Lifted removes the labels a ban put on sessions. Labels a reviewer set stay.
func (l *Labeler) Lifted(b *store.Ban) {
	ctx := context.Background()
	labels, err := l.st.ListSessionLabels(ctx, b.TenantID, store.OracleFilter{PlayerHash: b.PlayerHash, Limit: 4 * maxSessions})
	if err != nil {
		l.log.Warn("ban labels", "ban", b.Ref, "err", err)
		return
	}
	_, by := origin(b)
	n := 0
	for _, have := range labels {
		if !store.LabelFromBan(have.Source) || have.BanRef != b.Ref {
			continue
		}
		gone := &store.SessionLabel{TenantID: b.TenantID, SessionID: have.SessionID, PlayerHash: have.PlayerHash, Note: by + " lifted",
			Reviewer: by, LabelledAt: l.Now()}
		if err := l.st.SetSessionLabel(ctx, gone, store.LabelRemove, ""); err != nil {
			l.log.Warn("ban labels", "ban", b.Ref, "err", err)
			return
		}
		n++
	}
	if n > 0 {
		l.log.Info("labels of a lifted ban removed", "ban", b.Ref, "tenant", b.TenantID, "player", b.PlayerHash, "sessions", n)
	}
}

// ProposalStore is what Proposals reads.
type ProposalStore interface {
	store.CheatStore
	ListBans(ctx context.Context, tenant string, limit int) ([]store.Ban, error)
}

// Proposal is a file that banned accounts were seen to load far more than established
// clean accounts.
type Proposal struct {
	SHA256 string
	// Names the file was loaded under, most seen first.
	Names []string
	// Signature says how the file is not validly signed.
	Signature string
	// BannedAccounts loaded the file.
	BannedAccounts int
	// BannedSessions is how many sessions of banned accounts loaded the file.
	BannedSessions int
	// CleanAccounts is how many established clean accounts also loaded it (within the
	// allowed ratio; 0 when none did).
	CleanAccounts int
	// CleanPrevalence is CleanAccounts divided by the compared clean pool size (0..1).
	CleanPrevalence float64
	// BannedShare is BannedAccounts / (BannedAccounts + CleanAccounts) (0..1).
	BannedShare float64
	Sessions    int
	LastSeen    time.Time
}

// EstablishedCleanSessions is the fewest sessions an unbanned account must have played
// without high-severity or integrity findings to count as an established clean account
// when judging known-cheat proposals.
const EstablishedCleanSessions = 5

// ProposalMinBannedShare and ProposalMaxCleanPrevalence bound how many established clean
// accounts may have loaded a file that is still proposed as a known cheat: banned accounts
// must make up at least 80% of (banned + established clean) loaders, and at most 5% of all
// established clean accounts may have loaded it.
const (
	ProposalMinBannedShare     = 0.80
	ProposalMaxCleanPrevalence = 0.05
)

type playerLister interface {
	ListPlayers(ctx context.Context, tenant string, f store.PlayerFilter) ([]store.PlayerRow, error)
}

// Proposals is the studio's list of proposed known cheats with what it was judged by.
type Proposals struct {
	List []Proposal
	// MinAccounts is the studio's threshold of banned accounts.
	MinAccounts int
	// Compared is how many accounts that are not banned have reported the files they
	// load. With none, the game's own unsigned files cannot be told from a cheat's.
	Compared int
	// EstablishedClean is how many of those unbanned accounts are established clean
	// accounts (at least EstablishedCleanSessions sessions and no high/integrity findings).
	EstablishedClean int
}

const maxBans = 100000

var signatureWords = map[pb.ModuleSignature]string{
	pb.ModuleSignature_MODULE_SIGNATURE_NONE:       "not signed",
	pb.ModuleSignature_MODULE_SIGNATURE_BAD_DIGEST: "changed after signing",
	pb.ModuleSignature_MODULE_SIGNATURE_UNTRUSTED:  "untrusted signer",
	pb.ModuleSignature_MODULE_SIGNATURE_EXPIRED:    "expired certificate",
}

// FindProposals works out the proposals from the files the studio's sessions reported: a
// file that is not validly signed, sits outside the Windows folder, was loaded by at least
// the studio's threshold of distinct accounts with a standing ban, is not on the list of
// known cheats and was not dismissed, and stays within the clean-account ratio over
// established clean accounts (so one unbanned cheater or throwaway account cannot block a
// proposal).
func FindProposals(ctx context.Context, st ProposalStore, tenant string) (*Proposals, error) {
	out := &Proposals{}
	var err error
	if out.MinAccounts, err = st.CheatProposalAccounts(ctx, tenant); err != nil {
		return nil, err
	}
	sightings, err := st.ListModuleSightings(ctx, tenant)
	if err != nil {
		return nil, err
	}
	bans, err := st.ListBans(ctx, tenant, maxBans)
	if err != nil {
		return nil, err
	}
	banned := map[string]bool{}
	lifted := map[string]bool{}
	for i := range bans {
		if !bans[i].Lifted() {
			banned[bans[i].PlayerHash] = true
		} else {
			lifted[bans[i].PlayerHash] = true
		}
	}
	known, err := st.ListKnownCheats(ctx, tenant)
	if err != nil {
		return nil, err
	}
	skip, err := st.DismissedCheatProposals(ctx, tenant)
	if err != nil {
		return nil, err
	}
	for _, k := range known {
		skip[k.SHA256] = true
	}

	// Gather session counts and integrity/high-severity flags per account so we can tell
	// established clean accounts apart from fresh throwaways and unbanned cheaters.
	accountSessions := map[string]int{}
	accountSuspect := map[string]bool{}
	if pl, ok := st.(playerLister); ok {
		if rows, err := pl.ListPlayers(ctx, tenant, store.PlayerFilter{Limit: 1000}); err == nil {
			for i := range rows {
				r := &rows[i]
				if r.Sessions > accountSessions[r.PlayerHash] {
					accountSessions[r.PlayerHash] = r.Sessions
				}
				if !lifted[r.PlayerHash] && (r.Integrity > 0 || r.MaxSeverity >= int(analyzer.SeverityHigh)) {
					accountSuspect[r.PlayerHash] = true
				}
			}
		}
	}

	type file struct {
		banned         map[string]bool
		unbanned       map[string]bool
		names          map[string]int
		signature      string
		valid          bool
		sessions       int
		bannedSessions int
		last           time.Time
	}
	files := map[string]*file{}
	compared := map[string]bool{}
	for _, s := range sightings {
		if s.Sessions > accountSessions[s.PlayerHash] {
			accountSessions[s.PlayerHash] = s.Sessions
		}
		if !banned[s.PlayerHash] {
			compared[s.PlayerHash] = true
		}
		f := files[s.SHA256]
		if f == nil {
			f = &file{banned: map[string]bool{}, unbanned: map[string]bool{}, names: map[string]int{}}
			files[s.SHA256] = f
		}
		if banned[s.PlayerHash] {
			f.banned[s.PlayerHash] = true
			f.bannedSessions += s.Sessions
		} else {
			f.unbanned[s.PlayerHash] = true
		}
		f.names[s.Module] += s.Sessions
		f.sessions += s.Sessions
		if s.LastSeen.After(f.last) {
			f.last = s.LastSeen
		}
		if w, ok := signatureWords[pb.ModuleSignature(s.Signature)]; ok {
			f.signature = w
		} else if pb.ModuleSignature(s.Signature) == pb.ModuleSignature_MODULE_SIGNATURE_VALID {
			f.valid = true
		}
	}
	out.Compared = len(compared)

	// Established clean accounts among those that have reported module sightings.
	established := map[string]bool{}
	for p := range compared {
		if !accountSuspect[p] && accountSessions[p] >= EstablishedCleanSessions {
			established[p] = true
		}
	}
	out.EstablishedClean = len(established)
	// When the studio has established clean accounts, judge files only against them. On a
	// brand-new studio with none yet, fall back to all unbanned accounts conservatively so
	// the game's own unsigned files are never proposed.
	cleanPool := established
	if len(cleanPool) == 0 {
		cleanPool = compared
	}
	poolSize := len(cleanPool)

	for sum, f := range files {
		nb := len(f.banned)
		if skip[sum] || f.valid || f.signature == "" || nb < out.MinAccounts {
			continue
		}
		nc := 0
		for p := range f.unbanned {
			if cleanPool[p] {
				nc++
			}
		}
		bannedShare := float64(nb) / float64(max(1, nb+nc))
		cleanPrev := 0.0
		if poolSize > 0 {
			cleanPrev = float64(nc) / float64(poolSize)
		}
		if nc > 0 {
			if bannedShare < ProposalMinBannedShare || cleanPrev > ProposalMaxCleanPrevalence {
				continue
			}
		}
		p := Proposal{
			SHA256:          sum,
			Signature:       f.signature,
			BannedAccounts:  nb,
			BannedSessions:  f.bannedSessions,
			CleanAccounts:   nc,
			CleanPrevalence: math.Round(cleanPrev*10000) / 10000,
			BannedShare:     math.Round(bannedShare*10000) / 10000,
			Sessions:        f.sessions,
			LastSeen:        f.last,
		}
		for n := range f.names {
			p.Names = append(p.Names, n)
		}
		sort.Slice(p.Names, func(i, j int) bool {
			if f.names[p.Names[i]] != f.names[p.Names[j]] {
				return f.names[p.Names[i]] > f.names[p.Names[j]]
			}
			return p.Names[i] < p.Names[j]
		})
		out.List = append(out.List, p)
	}
	sort.Slice(out.List, func(i, j int) bool {
		a, b := out.List[i], out.List[j]
		if a.BannedAccounts != b.BannedAccounts {
			return a.BannedAccounts > b.BannedAccounts
		}
		if !a.LastSeen.Equal(b.LastSeen) {
			return a.LastSeen.After(b.LastSeen)
		}
		return a.SHA256 < b.SHA256
	})
	return out, nil
}

// Proposed returns the proposal for one file, nil when the file is not proposed.
func (p *Proposals) Proposed(sha256 string) *Proposal {
	for i := range p.List {
		if p.List[i].SHA256 == sha256 {
			return &p.List[i]
		}
	}
	return nil
}
