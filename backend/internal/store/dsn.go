package store

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// EnvDatabaseURL and EnvDatabaseURLFile are the environment variables holding the
// PostgreSQL connection URL or the path to a mode-0600 file containing it.
const (
	EnvDatabaseURL     = "CARTHAGO_DATABASE_URL"
	EnvDatabaseURLFile = "CARTHAGO_DATABASE_URL_FILE"
)

// DefaultDevDatabaseURL is the local development PostgreSQL URL matching docker-compose.yml.
const DefaultDevDatabaseURL = "postgres://carthago:carthago@127.0.0.1:5432/carthago?sslmode=disable" // #nosec G101 -- local loopback development default matching docker-compose.yml; refused off loopback

// ResolveDatabaseURL resolves the PostgreSQL connection URL from CLI flags and environment
// variables, enforcing mode 0600 on secret files so credentials stay off argv.
// Precedence: -database-url-file / -database-url > CARTHAGO_DATABASE_URL_FILE > CARTHAGO_DATABASE_URL.
func ResolveDatabaseURL(flagURL, flagFile string) (dsn string, fromCLI bool, err error) {
	flagURL = strings.TrimSpace(flagURL)
	flagFile = strings.TrimSpace(flagFile)
	if flagURL != "" && flagFile != "" {
		return "", false, errors.New("set only one of -database-url or -database-url-file")
	}
	if flagFile != "" {
		u, err := readSecretURLFile(flagFile)
		return u, false, err
	}
	if flagURL != "" {
		return flagURL, true, nil
	}
	if envFile := strings.TrimSpace(os.Getenv("CARTHAGO_DATABASE_URL_FILE")); envFile != "" {
		u, err := readSecretURLFile(envFile)
		return u, false, err
	}
	if envURL := strings.TrimSpace(os.Getenv("CARTHAGO_DATABASE_URL")); envURL != "" {
		return envURL, false, nil
	}
	return "", false, nil
}

func readSecretURLFile(path string) (string, error) {
	info, err := os.Stat(path) // #nosec G703 -- operator-configured secret file path
	if err != nil {
		return "", fmt.Errorf("database url file: %w", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("database url file %s has permissions %04o; require 0600 (no group/other access)", path, info.Mode().Perm())
	}
	b, err := os.ReadFile(path) // #nosec G304 G703 -- operator-configured secret file path
	if err != nil {
		return "", fmt.Errorf("database url file: %w", err)
	}
	u := strings.TrimSpace(string(b))
	if u == "" {
		return "", fmt.Errorf("database url file %s is empty", path)
	}
	return u, nil
}

// DSNHasPassword reports whether the PostgreSQL connection string embeds a password.
func DSNHasPassword(dsn string) bool {
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		return strings.Contains(dsn, "@")
	}
	return cfg.Password != ""
}

// RedactDSN returns a log-safe representation of dsn with any password removed.
func RedactDSN(dsn string) string {
	u, err := url.Parse(dsn)
	if err == nil && (u.Scheme == "postgres" || u.Scheme == "postgresql") {
		if u.User != nil {
			if _, has := u.User.Password(); has {
				u.User = url.UserPassword(u.User.Username(), "REDACTED")
			}
		}
		return u.String()
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		return "<invalid-database-url>"
	}
	return fmt.Sprintf("postgres://%s@%s:%d/%s", cfg.User, cfg.Host, cfg.Port, cfg.Database)
}

// WithSchema returns a copy of a PostgreSQL URL with search_path pinned to schema.
func WithSchema(dsn, schema string) (string, error) {
	if !validIdent(schema) {
		return "", fmt.Errorf("invalid schema name %q", schema)
	}
	u, err := url.Parse(dsn)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
		return "", fmt.Errorf("database url must be a postgres:// or postgresql:// URI")
	}
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// CreateTempSchema creates a uniquely named PostgreSQL schema in baseDSN and returns a
// connection URL pinned to that schema along with a drop function that removes it with
// CASCADE. Used by tests and ephemeral demo runs to isolate PostgreSQL state.
func CreateTempSchema(ctx context.Context, baseDSN, prefix string) (schemaDSN, schema string, drop func() error, err error) {
	if strings.TrimSpace(baseDSN) == "" {
		baseDSN = DefaultDevDatabaseURL
	}
	if prefix == "" {
		prefix = "tmp_"
	}
	var rnd [6]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return "", "", nil, err
	}
	schema = strings.ToLower(prefix) + hex.EncodeToString(rnd[:])
	if !validIdent(schema) {
		return "", "", nil, fmt.Errorf("invalid schema prefix %q", prefix)
	}
	schemaDSN, err = WithSchema(baseDSN, schema)
	if err != nil {
		return "", "", nil, err
	}
	conn, err := pgx.Connect(ctx, baseDSN)
	if err != nil {
		return "", "", nil, fmt.Errorf("connect postgres: %w", err)
	}
	defer func() { _ = conn.Close(ctx) }()
	if _, err := conn.Exec(ctx, `CREATE SCHEMA `+schema); err != nil { // #nosec G202 -- schema is validated by validIdent (lowercase alphanumeric + underscore)
		return "", "", nil, fmt.Errorf("create schema %s: %w", schema, err)
	}
	drop = func() error {
		dctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		c, err := pgx.Connect(dctx, baseDSN)
		if err != nil {
			return err
		}
		defer func() { _ = c.Close(dctx) }()
		_, err = c.Exec(dctx, `DROP SCHEMA IF EXISTS `+schema+` CASCADE`) // #nosec G202 -- schema is validated by validIdent
		return err
	}
	return schemaDSN, schema, drop, nil
}
