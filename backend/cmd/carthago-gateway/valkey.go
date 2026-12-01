package main

import (
	"context"
	"flag"
	"log/slog"

	"carthago/backend/internal/gateway"
	"carthago/backend/internal/hotstate"
	"carthago/backend/internal/metrics"
)

type valkeyFlags struct {
	url           *string
	urlFile       *string
	allowEviction *bool
}

func addValkeyFlags(fs *flag.FlagSet) *valkeyFlags {
	return &valkeyFlags{
		url:           fs.String("valkey-url", "", "optional Valkey connection URL for shared multi-node hot state (prefer "+hotstate.EnvValkeyURL+" or -valkey-url-file so credentials stay off the host's process list); empty runs in single-node PostgreSQL mode"),
		urlFile:       fs.String("valkey-url-file", "", "optional file containing the Valkey connection URL (mode 0600)"),
		allowEviction: fs.Bool("valkey-allow-eviction", false, "allow starting even when Valkey maxmemory-policy is not noeviction (dangerous: spent handshake tickets can be evicted before expiry and replayed)"),
	}
}

func (f *valkeyFlags) commandLineWarning(listen string) string {
	if f == nil || *f.url == "" || !hotstate.URLHasPassword(*f.url) {
		return ""
	}
	if gateway.IsLoopbackListen(listen) {
		return ""
	}
	return "Valkey URL with an embedded password was passed on the command line (-valkey-url) and shows in the host's process list: move it to -valkey-url-file (mode 0600) or " + hotstate.EnvValkeyURL
}

func (f *valkeyFlags) open(ctx context.Context, reg *metrics.Registry, log *slog.Logger) (*hotstate.Client, error) {
	rawURL, _, err := hotstate.ResolveValkeyURL(*f.url, *f.urlFile)
	if err != nil {
		return nil, err
	}
	if rawURL == "" {
		return nil, nil
	}
	return hotstate.Open(ctx, hotstate.Config{
		URL:           rawURL,
		AllowEviction: *f.allowEviction,
		Logger:        log,
		Metrics:       reg,
	})
}
