package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"unicode"

	"carthago/backend/internal/bans"
	"carthago/backend/internal/store"
)

// Appeals takes a banned player's appeal and says what became of it (bans.Service).
type Appeals interface {
	Appeal(ctx context.Context, tenant, ref, playerHash, statement string) (a *store.BanAppeal, created bool, err error)
	AppealOf(ctx context.Context, tenant, ref, playerHash string) (*store.BanAppeal, error)
}

const (
	maxAppealBody      = 8 << 10
	maxAppealStatement = 1000
)

type appealIn struct {
	BanRef     string `json:"ban_ref"`
	PlayerHash string `json:"player_id_hash"`
	Statement  string `json:"statement"`
}

// appealOut is what the studio's backend is told about an appeal: its state and when it
// was decided. What the reviewer wrote, and what was detected, stay on the server.
type appealOut struct {
	ID        int64  `json:"id"`
	BanRef    string `json:"ban_ref"`
	Status    string `json:"status"`
	CreatedMs int64  `json:"created_ms"`
	DecidedMs int64  `json:"decided_ms,omitempty"`
}

func appealView(a *store.BanAppeal) appealOut {
	out := appealOut{ID: a.ID, BanRef: a.BanRef, Status: a.State, CreatedMs: a.CreatedAt.UnixMilli()}
	if !a.DecidedAt.IsZero() {
		out.DecidedMs = a.DecidedAt.UnixMilli()
	}
	return out
}

// handleAppeal serves POST /v1/appeals: the studio's backend, with its server key, files
// a banned player's appeal against the ban whose reference the player was shown:
//
//	{"ban_ref", "player_id_hash", "statement"}
//
// The player has to be the one the ban is on. It answers 201 with the appeal, 200 when
// an appeal against that ban is open already, 404 when no standing ban of that player
// has the reference, and 429 when the last appeal against the ban was upheld less than
// bans.AppealCooldown ago. An appeal changes nothing by itself: a reviewer decides it on
// the dashboard's Bans page.
func (g *Gateway) handleAppeal(w http.ResponseWriter, r *http.Request) {
	tenant, ok := g.economyTenant(w, r)
	if !ok {
		return
	}
	var in appealIn
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAppealBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		economyError(w, http.StatusBadRequest, "body is not the JSON this call takes: "+err.Error())
		return
	}
	in.BanRef, in.PlayerHash = strings.TrimSpace(in.BanRef), strings.TrimSpace(in.PlayerHash)
	in.Statement = appealText(in.Statement)
	if in.BanRef == "" || in.PlayerHash == "" || len(in.BanRef) > 64 || len(in.PlayerHash) > 128 {
		economyError(w, http.StatusBadRequest, "ban_ref and player_id_hash are required")
		return
	}
	a, created, err := g.cfg.Appeals.Appeal(r.Context(), tenant, in.BanRef, in.PlayerHash, in.Statement)
	switch {
	case errors.Is(err, store.ErrNotFound):
		economyError(w, http.StatusNotFound, "no standing ban of that player has that reference")
	case errors.Is(err, bans.ErrAppealTooSoon):
		economyError(w, http.StatusTooManyRequests, "the last appeal against this ban was decided too recently")
	case err != nil:
		g.log.Warn("ban appeal", "tenant", tenant, "err", err)
		economyError(w, http.StatusInternalServerError, "the appeal could not be stored; send it again")
	case created:
		economyJSON(w, http.StatusCreated, appealView(a))
	default:
		economyJSON(w, http.StatusOK, appealView(a))
	}
}

// handleAppealState serves GET /v1/appeals?ban_ref=&player_id_hash=: the latest appeal
// against that player's ban.
func (g *Gateway) handleAppealState(w http.ResponseWriter, r *http.Request) {
	tenant, ok := g.economyTenant(w, r)
	if !ok {
		return
	}
	ref, player := strings.TrimSpace(r.URL.Query().Get("ban_ref")), strings.TrimSpace(r.URL.Query().Get("player_id_hash"))
	if ref == "" || player == "" {
		economyError(w, http.StatusBadRequest, "ban_ref and player_id_hash are required")
		return
	}
	a, err := g.cfg.Appeals.AppealOf(r.Context(), tenant, ref, player)
	switch {
	case errors.Is(err, store.ErrNotFound):
		economyError(w, http.StatusNotFound, "no appeal against a ban of that player with that reference")
	case err != nil:
		g.log.Warn("ban appeal", "tenant", tenant, "err", err)
		economyError(w, http.StatusInternalServerError, "the appeal could not be read")
	default:
		economyJSON(w, http.StatusOK, appealView(a))
	}
}

// appealText is a player's statement as it is kept: no control characters, bounded.
func appealText(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return ' '
		}
		if unicode.IsControl(r) || r == unicode.ReplacementChar {
			return -1
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if r := []rune(s); len(r) > maxAppealStatement {
		s = string(r[:maxAppealStatement])
	}
	return s
}
