package gateway

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/coder/websocket"
	"google.golang.org/protobuf/proto"

	pb "carthago/backend/gen/carthago/v1"
	"carthago/backend/internal/analyzer"
	"carthago/backend/internal/pipeline"
)

// ingestTimeout bounds how long one batch may wait for the analysis queue before the game
// server is told to retry.
const ingestTimeout = 5 * time.Second

// handleIngest is the game server's gameplay stream (proto/README.md, "Gameplay ingest"):
// binary GameplayBatch frames in, one IngestAck per batch out, authenticated with the tenant's
// server key like /v1/gs.
func (g *Gateway) handleIngest(w http.ResponseWriter, r *http.Request) {
	tenant, ok := g.tenantForServerKey(r.Header.Get("Authorization"))
	if !ok {
		http.Error(w, "unknown server key", http.StatusUnauthorized)
		return
	}
	leave, ok := g.enter(connIngest)
	if !ok {
		refuseDraining(w)
		return
	}
	defer leave()
	ws, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer ws.CloseNow()
	defer g.closeOnDrain(ws)()
	// A match's first batch may carry the map's solid tree (knowledge.MaxTreeBytes).
	ws.SetReadLimit(4 << 20)
	ctx := r.Context()
	g.log.Info("gameplay stream connected", "tenant", tenant, "remote", r.RemoteAddr)
	for {
		typ, data, err := ws.Read(ctx)
		if err != nil {
			g.log.Info("gameplay stream closed", "tenant", tenant, "err", err)
			return
		}
		var b pb.GameplayBatch
		if typ != websocket.MessageBinary || proto.Unmarshal(data, &b) != nil {
			ws.Close(websocket.StatusUnsupportedData, "expected a binary GameplayBatch") // #nosec G104 -- the connection is being dropped for cause; an error of the closing handshake changes nothing
			return
		}
		ack := &pb.IngestAck{MatchId: b.MatchId, BatchSeq: b.BatchSeq}
		result := "accepted"
		if err := analyzer.CheckBatch(&b); err != nil {
			ack.Error, result = err.Error(), "invalid"
		} else {
			bctx, cancel := context.WithTimeout(ctx, ingestTimeout)
			accepted, warning, err := g.cfg.Detections.Gameplay(bctx, tenant, &b)
			cancel()
			ack.Accepted, ack.Warning = accepted, warning
			switch {
			case errors.Is(err, pipeline.ErrBusy) || errors.Is(err, context.DeadlineExceeded):
				ack.Error, result = err.Error(), "busy"
			case err != nil:
				ack.Error, result = err.Error(), "error"
			case !accepted:
				result = "duplicate"
			}
		}
		g.met.ingest.With(result).Inc()
		out, err := proto.Marshal(ack)
		if err != nil {
			return
		}
		if err := ws.Write(ctx, websocket.MessageBinary, out); err != nil {
			return
		}
	}
}
