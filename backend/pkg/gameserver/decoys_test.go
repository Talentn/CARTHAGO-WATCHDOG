package gameserver

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestDecoyClientSendsServerKeyAndParsesResponse(t *testing.T) {
	var gotAuth string
	var gotReq DecoyInteractionRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/decoys/interactions" {
			http.NotFound(w, r)
			return
		}
		gotAuth = r.Header.Get("Authorization")
		if err := json.NewDecoder(r.Body).Decode(&gotReq); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(DecoyInteractionResponse{Status: "accepted", Recorded: len(gotReq.Interactions), Flagged: true})
	}))
	defer srv.Close()

	client := NewDecoyClient(srv.URL, "secret-server-key", srv.Client())
	resp, err := client.ReportDecoyInteractions(context.Background(), DecoyInteractionRequest{
		MatchID: "match-42",
		Player:  "player-7",
		Interactions: []DecoyInteraction{
			{DecoyID: "phantom-1", Kind: DecoyKindAimSnap, Tick: 500, AimErrorDeg: 0.9, DistanceM: 21.5},
		},
	})
	if err != nil {
		t.Fatalf("ReportDecoyInteractions: %v", err)
	}
	if gotAuth != "Bearer secret-server-key" {
		t.Fatalf("Authorization = %q, want Bearer secret-server-key", gotAuth)
	}
	if resp.Status != "accepted" || resp.Recorded != 1 || !resp.Flagged {
		t.Fatalf("unexpected response: %+v", resp)
	}
}
