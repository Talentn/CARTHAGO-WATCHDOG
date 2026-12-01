// Package gameserver provides authoritative game-server helpers for talking to the
// Carthago Gateway under a studio's server API key.
package gameserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Decoy interaction kinds accepted by POST /v1/decoys/interactions.
const (
	DecoyKindAimTrack = "aim_track"
	DecoyKindAimSnap  = "aim_snap"
	DecoyKindFire     = "fire"
)

// DecoyInteraction describes one server-observed interaction between a player and an
// invisible phantom decoy entity placed outside legitimate visibility.
type DecoyInteraction struct {
	DecoyID     string  `json:"decoy_id"`
	Kind        string  `json:"kind"`
	Tick        uint32  `json:"tick"`
	AimErrorDeg float64 `json:"aim_error_deg"`
	DistanceM   float64 `json:"distance_m"`
}

// DecoyInteractionRequest is the payload sent to POST /v1/decoys/interactions.
type DecoyInteractionRequest struct {
	MatchID      string             `json:"match_id"`
	SessionID    string             `json:"session_id,omitempty"`
	Player       string             `json:"player,omitempty"`
	Interactions []DecoyInteraction `json:"interactions"`
}

// DecoyInteractionResponse is returned by POST /v1/decoys/interactions on 202 Accepted.
type DecoyInteractionResponse struct {
	Status   string `json:"status"`
	Recorded int    `json:"recorded"`
	Flagged  bool   `json:"flagged"`
}

// DecoyClient reports server-observed phantom decoy entity interactions to the gateway
// authenticated with the studio's server API key (never shipped to game clients).
type DecoyClient struct {
	baseURL   string
	serverKey string
	http      *http.Client
}

// NewDecoyClient creates a DecoyClient targeting gatewayBaseURL (e.g. "https://gw.example.com").
func NewDecoyClient(gatewayBaseURL, serverKey string, httpClient *http.Client) *DecoyClient {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 5 * time.Second}
	}
	return &DecoyClient{
		baseURL:   strings.TrimRight(strings.TrimSpace(gatewayBaseURL), "/"),
		serverKey: strings.TrimSpace(serverKey),
		http:      httpClient,
	}
}

// ReportDecoyInteractions posts one batch of server-observed phantom decoy interactions
// to POST /v1/decoys/interactions.
func (c *DecoyClient) ReportDecoyInteractions(ctx context.Context, req DecoyInteractionRequest) (*DecoyInteractionResponse, error) {
	if c == nil || c.baseURL == "" || c.serverKey == "" {
		return nil, errors.New("decoy client requires gateway base URL and server key")
	}
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/v1/decoys/interactions", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Authorization", "Bearer "+c.serverKey)
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := c.http.Do(httpReq) // #nosec G704 -- caller-configured trusted Carthago gateway base URL
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusAccepted {
		return nil, fmt.Errorf("gateway returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	var out DecoyInteractionResponse
	if err := json.Unmarshal(respBody, &out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return &out, nil
}
