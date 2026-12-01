package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"carthago/backend/internal/analyzer"
	"carthago/backend/internal/pipeline"
	"carthago/backend/internal/store"
)

func TestDecoyInteractionsEndpointAuthAndCorroboration(t *testing.T) {
	st := store.NewMemory()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	pl := pipeline.New(pipeline.Config{Rules: analyzer.Defaults()}, st, st, nil, log)
	defer pl.Close()

	keys, err := LoadOrCreateKeys(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	gw := New(Config{
		Tenants:    map[string]string{"studio-a": "server-key-a", "studio-b": "server-key-b"},
		Detections: pl,
	}, keys, st, log)
	srv := httptest.NewServer(gw.Handler())
	defer srv.Close()

	// Seed a session belonging to studio-b so we can verify cross-tenant session rejection.
	if err := st.PutSession(context.Background(), &store.Session{
		SessionID:  "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		TenantID:   "studio-b",
		PlayerHash: "player-b",
		State:      store.SessionActive,
		Bound:      true,
	}); err != nil {
		t.Fatal(err)
	}

	post := func(auth string, body any) *http.Response {
		b, _ := json.Marshal(body)
		req, err := http.NewRequest(http.MethodPost, srv.URL+"/v1/decoys/interactions", bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	payload := decoyInteractionRequest{
		MatchID: "match-1",
		Player:  "player-a",
		Interactions: []analyzer.DecoyEvent{
			{DecoyID: "phantom-1", Kind: analyzer.DecoyKindAimSnap, Tick: 100, AimErrorDeg: 1.1, DistanceM: 18},
		},
	}

	// 1. Untrusted callers MUST be rejected with 401 Unauthorized.
	for name, auth := range map[string]string{
		"missing_auth":      "",
		"wrong_server_key":  "Bearer wrong-key",
		"client_paseto_tok": "Bearer cwt1.public.eyJzdWIiOiJwbGF5ZXItYSJ9",
		"non_bearer_scheme": "Basic dXNlcjpwYXNz",
	} {
		resp := post(auth, payload)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%s: status = %d, want 401", name, resp.StatusCode)
		}
	}

	// 2. Authenticated server cannot attach evidence to another tenant's session.
	cross := payload
	cross.SessionID = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	respCross := post("Bearer server-key-a", cross)
	_ = respCross.Body.Close()
	if respCross.StatusCode != http.StatusBadRequest {
		t.Fatalf("cross-tenant session status = %d, want 400", respCross.StatusCode)
	}

	// 3. Authenticated game server sends corroborated interactions concurrently (verified with -race).
	batches := []decoyInteractionRequest{
		{
			MatchID: "match-1",
			Player:  "player-a",
			Interactions: []analyzer.DecoyEvent{
				{DecoyID: "phantom-1", Kind: analyzer.DecoyKindAimSnap, Tick: 100, AimErrorDeg: 1.1, DistanceM: 18},
				{DecoyID: "phantom-1", Kind: analyzer.DecoyKindFire, Tick: 102, AimErrorDeg: 0.7, DistanceM: 18},
			},
		},
		{
			MatchID: "match-1",
			Player:  "player-a",
			Interactions: []analyzer.DecoyEvent{
				{DecoyID: "phantom-2", Kind: analyzer.DecoyKindAimTrack, Tick: 250, AimErrorDeg: 1.4, DistanceM: 22},
			},
		},
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	var sawFlagged bool
	for _, b := range batches {
		wg.Add(1)
		go func(req decoyInteractionRequest) {
			defer wg.Done()
			resp := post("Bearer server-key-a", req)
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusAccepted {
				t.Errorf("authenticated post status = %d, want 202", resp.StatusCode)
				return
			}
			var out decoyInteractionResponse
			if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
				t.Errorf("decode response: %v", err)
				return
			}
			if out.Flagged {
				mu.Lock()
				sawFlagged = true
				mu.Unlock()
			}
		}(b)
	}
	wg.Wait()
	if !sawFlagged {
		t.Fatal("expected corroborated decoy interactions across 2 distinct decoys to flag")
	}

	evs, err := st.ListEvidence(context.Background(), "studio-a", store.EvidenceFilter{PlayerHash: "player-a", Limit: 10})
	if err != nil || len(evs) != 1 {
		t.Fatalf("expected 1 evidence row, got %d (err=%v): %+v", len(evs), err, evs)
	}
	if evs[0].Rule != analyzer.RuleDecoyInteraction || evs[0].Observer != store.ObserverGameServer || evs[0].Class != store.ClassTrial || evs[0].Integrity {
		t.Fatalf("unexpected evidence row: %+v", evs[0])
	}
}
