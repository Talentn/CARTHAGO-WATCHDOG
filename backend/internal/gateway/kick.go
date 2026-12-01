package gateway

import "context"

// KickEvent describes a kick issued on one gateway node that peer nodes must apply to any
// matching live sessions they hold. Either SessionID is set (single-session kick) or
// TenantID + PlayerHash/DeviceID are set (account/device ban kick).
type KickEvent struct {
	SessionID  string
	TenantID   string
	PlayerHash string
	DeviceID   string
	Reason     string
}

// KickDispatcher fans out session and player kicks across gateway nodes (for example via
// Valkey Pub/Sub). Single-node deployments use LocalKickDispatcher, which is a no-op
// because Manager already terminates local sessions directly.
type KickDispatcher interface {
	DispatchSessionKick(ctx context.Context, sessionID, reason string) error
	DispatchPlayerKick(ctx context.Context, tenant, playerHash, deviceID, reason string) error
	Subscribe(ctx context.Context, fn func(KickEvent)) error
}

// LocalKickDispatcher is the default single-node KickDispatcher.
type LocalKickDispatcher struct{}

func (LocalKickDispatcher) DispatchSessionKick(context.Context, string, string) error { return nil }
func (LocalKickDispatcher) DispatchPlayerKick(context.Context, string, string, string, string) error {
	return nil
}
func (LocalKickDispatcher) Subscribe(ctx context.Context, _ func(KickEvent)) error {
	<-ctx.Done()
	return ctx.Err()
}
