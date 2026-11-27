package store

import (
	"context"
	"errors"
	"time"
)

// SDKBuild is one SDK file a studio registered: the build's name and the code the gateway
// checks a client's answers against (internal/sdkref).
type SDKBuild struct {
	TenantID string
	CodeID   string // 64 lower-case hex digits
	Name     string
	AddedBy  string
	AddedAt  time.Time
	// Code is sdkref.Ref.Encode. ListSDKBuilds leaves it empty.
	Code []byte
}

// MaxSDKBuilds bounds the builds one studio keeps registered.
const MaxSDKBuilds = 64

// ErrLimit: the studio already has as many as it may keep.
var ErrLimit = errors.New("store: limit reached")

// SDKStore keeps the registered SDK builds.
type SDKStore interface {
	// PutSDKBuild registers a build. ErrDuplicate when the studio already has it,
	// ErrLimit when it has MaxSDKBuilds.
	PutSDKBuild(ctx context.Context, b *SDKBuild) error
	// SDKBuild returns one build with its code. ErrNotFound for none.
	SDKBuild(ctx context.Context, tenant, codeID string) (*SDKBuild, error)
	// ListSDKBuilds returns the studio's builds without their code, newest first.
	ListSDKBuilds(ctx context.Context, tenant string) ([]SDKBuild, error)
	// RemoveSDKBuild deletes one build. ErrNotFound for none.
	RemoveSDKBuild(ctx context.Context, tenant, codeID string) error
}
