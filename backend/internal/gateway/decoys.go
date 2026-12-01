package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"strings"

	"carthago/backend/internal/analyzer"
)

// DecoySink receives authenticated game-server phantom decoy interaction telemetry.
// Satisfied by *pipeline.Pipeline.
type DecoySink interface {
	DecoyInteractions(ctx context.Context, tenant, matchID, sessionID, playerHash string, events []analyzer.DecoyEvent) (recorded int, flagged bool, err error)
}

const (
	maxDecoyBody         = 64 << 10
	maxDecoyBatchItems   = 64
	maxDecoyIdentifierSz = 128
)

type decoyInteractionRequest struct {
	MatchID      string                `json:"match_id"`
	SessionID    string                `json:"session_id,omitempty"`
	Player       string                `json:"player,omitempty"`
	Interactions []analyzer.DecoyEvent `json:"interactions"`
}

type decoyInteractionResponse struct {
	Status   string `json:"status"`
	Recorded int    `json:"recorded"`
	Flagged  bool   `json:"flagged"`
}

// POST /v1/decoys/interactions accepts server-observed phantom decoy interactions
// exclusively from authenticated game servers (Authorization: Bearer <studio-server-key>).
// Untrusted clients (missing header, invalid key, or client PASETO session tokens) are
// rejected with 401 Unauthorized.
func (g *Gateway) handleDecoyInteractions(w http.ResponseWriter, r *http.Request) {
	tenant, ok := g.economyTenant(w, r)
	if !ok {
		return
	}
	sink, ok := g.cfg.Detections.(DecoySink)
	if !ok || sink == nil {
		economyError(w, http.StatusServiceUnavailable, "decoy interaction sink is not enabled")
		return
	}

	var req decoyInteractionRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxDecoyBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		economyError(w, http.StatusBadRequest, "body is not valid decoy interaction JSON: "+err.Error())
		return
	}
	if dec.More() {
		economyError(w, http.StatusBadRequest, "a request carries one JSON object")
		return
	}
	req.MatchID = strings.TrimSpace(req.MatchID)
	req.SessionID = strings.TrimSpace(req.SessionID)
	req.Player = strings.TrimSpace(req.Player)
	if req.MatchID == "" || len(req.MatchID) > maxDecoyIdentifierSz {
		economyError(w, http.StatusBadRequest, "match_id is required (1..128 bytes)")
		return
	}
	if req.Player == "" && req.SessionID == "" {
		economyError(w, http.StatusBadRequest, "player or session_id is required")
		return
	}
	if len(req.Player) > maxDecoyIdentifierSz || len(req.SessionID) > maxDecoyIdentifierSz {
		economyError(w, http.StatusBadRequest, "player or session_id exceeds 128 bytes")
		return
	}
	if len(req.Interactions) == 0 || len(req.Interactions) > maxDecoyBatchItems {
		economyError(w, http.StatusBadRequest, "interactions must contain 1..64 entries")
		return
	}
	for _, ev := range req.Interactions {
		if analyzer.SanitizeDecoyID(ev.DecoyID) == "" {
			economyError(w, http.StatusBadRequest, "each interaction requires a non-empty decoy_id")
			return
		}
		if _, valid := analyzer.ParseDecoyKind(ev.Kind); !valid {
			economyError(w, http.StatusBadRequest, "kind must be one of aim_track, aim_snap, or fire")
			return
		}
		if math.IsNaN(ev.AimErrorDeg) || math.IsInf(ev.AimErrorDeg, 0) || ev.AimErrorDeg < 0 || ev.AimErrorDeg > 180 {
			economyError(w, http.StatusBadRequest, "aim_error_deg must be within 0..180")
			return
		}
		if math.IsNaN(ev.DistanceM) || math.IsInf(ev.DistanceM, 0) || ev.DistanceM < 0 {
			economyError(w, http.StatusBadRequest, "distance_m must be finite and >= 0")
			return
		}
	}

	recorded, flagged, err := sink.DecoyInteractions(r.Context(), tenant, req.MatchID, req.SessionID, req.Player, req.Interactions)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			economyError(w, http.StatusServiceUnavailable, "decoy interaction pipeline timed out; retry")
			return
		}
		economyError(w, http.StatusBadRequest, err.Error())
		return
	}
	economyJSON(w, http.StatusAccepted, decoyInteractionResponse{
		Status:   "accepted",
		Recorded: recorded,
		Flagged:  flagged,
	})
}
