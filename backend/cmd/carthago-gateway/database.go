package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"time"

	"carthago/backend/internal/gateway"
	"carthago/backend/internal/jobs"
	"carthago/backend/internal/store"
)

type dbFlags struct {
	url     *string
	urlFile *string
}

func addDatabaseFlags(fs *flag.FlagSet) *dbFlags {
	return &dbFlags{
		url:     fs.String("database-url", "", "PostgreSQL connection URL (prefer "+store.EnvDatabaseURL+" or -database-url-file so credentials stay off the host's process list)"),
		urlFile: fs.String("database-url-file", "", "file containing the PostgreSQL connection URL (mode 0600)"),
	}
}

func (f *dbFlags) resolve(allowDevDefault bool) (string, error) {
	dsn, _, err := store.ResolveDatabaseURL(*f.url, *f.urlFile)
	if err != nil {
		return "", err
	}
	if dsn == "" {
		if allowDevDefault {
			return store.DefaultDevDatabaseURL, nil
		}
		return "", fmt.Errorf("PostgreSQL connection URL required: set %s, -database-url-file, or -database-url", store.EnvDatabaseURL)
	}
	return dsn, nil
}

func (f *dbFlags) open(ctx context.Context, dataDir string) (*store.Postgres, error) {
	dsn, err := f.resolve(false)
	if err != nil {
		return nil, err
	}
	return store.OpenPostgres(ctx, dsn, store.WithKeyDir(dataDir))
}

func (f *dbFlags) commandLineWarning(listen string) string {
	if f == nil || *f.url == "" || !store.DSNHasPassword(*f.url) {
		return ""
	}
	if gateway.IsLoopbackListen(listen) {
		return ""
	}
	return "PostgreSQL URL with an embedded password was passed on the command line (-database-url) and shows in the host's process list: move it to -database-url-file (mode 0600) or " + store.EnvDatabaseURL
}

func newBanWebhookHandler(rawURL, tokenFile string) (jobs.BanWebhookFunc, error) {
	if rawURL == "" {
		return nil, nil
	}
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("-ban-webhook-url %q: want an http:// or https:// URL", rawURL)
	}
	var token string
	if tokenFile != "" {
		if runtime.GOOS != "windows" {
			fi, err := os.Stat(tokenFile) // #nosec G703 -- operator-configured secret file path
			if err != nil {
				return nil, fmt.Errorf("-ban-webhook-token-file: %w", err)
			}
			if fi.Mode().Perm()&0o077 != 0 {
				return nil, fmt.Errorf("-ban-webhook-token-file %s: file permissions %04o are too broad (want 0600)", tokenFile, fi.Mode().Perm())
			}
		}
		b, err := os.ReadFile(tokenFile) // #nosec G304 G703 -- operator-configured secret file path
		if err != nil {
			return nil, fmt.Errorf("-ban-webhook-token-file: %w", err)
		}
		token = strings.TrimSpace(string(b))
	}
	client := &http.Client{Timeout: 10 * time.Second}
	return func(ctx context.Context, ev jobs.BanWebhookArgs) error {
		body, err := json.Marshal(ev)
		if err != nil {
			return err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, rawURL, bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := client.Do(req) // #nosec G107 G704 -- operator-configured webhook URL validated above
		if err != nil {
			return err
		}
		defer func() {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
		}()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return fmt.Errorf("ban webhook returned HTTP %d", resp.StatusCode)
		}
		return nil
	}, nil
}
