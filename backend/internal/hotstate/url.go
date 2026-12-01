package hotstate

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"runtime"
	"strings"
)

// EnvValkeyURL and EnvValkeyURLFile are the environment variables holding the Valkey
// connection URL or the path to a mode-0600 file containing it.
const (
	EnvValkeyURL     = "CARTHAGO_VALKEY_URL"
	EnvValkeyURLFile = "CARTHAGO_VALKEY_URL_FILE"
)

// DefaultDevValkeyURL is the local development Valkey URL matching docker-compose.yml.
const DefaultDevValkeyURL = "valkey://127.0.0.1:6379/0"

// ResolveValkeyURL resolves the Valkey connection URL from CLI flags and environment
// variables, enforcing mode 0600 on secret files so credentials stay off argv.
// Precedence: -valkey-url-file / -valkey-url > CARTHAGO_VALKEY_URL_FILE > CARTHAGO_VALKEY_URL.
// Returning an empty URL with nil error means Valkey is not configured (single-node mode).
func ResolveValkeyURL(flagURL, flagFile string) (rawURL string, fromCLI bool, err error) {
	flagURL = strings.TrimSpace(flagURL)
	flagFile = strings.TrimSpace(flagFile)
	if flagURL != "" && flagFile != "" {
		return "", false, errors.New("set only one of -valkey-url or -valkey-url-file")
	}
	if flagFile != "" {
		u, err := readSecretURLFile(flagFile)
		return u, false, err
	}
	if flagURL != "" {
		return flagURL, true, nil
	}
	if envFile := strings.TrimSpace(os.Getenv(EnvValkeyURLFile)); envFile != "" {
		u, err := readSecretURLFile(envFile)
		return u, false, err
	}
	if envURL := strings.TrimSpace(os.Getenv(EnvValkeyURL)); envURL != "" {
		return envURL, false, nil
	}
	return "", false, nil
}

func readSecretURLFile(path string) (string, error) {
	info, err := os.Stat(path) // #nosec G703 -- operator-configured secret file path
	if err != nil {
		return "", fmt.Errorf("valkey url file: %w", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("valkey url file %s has permissions %04o; require 0600 (no group/other access)", path, info.Mode().Perm())
	}
	b, err := os.ReadFile(path) // #nosec G304 G703 -- operator-configured secret file path
	if err != nil {
		return "", fmt.Errorf("valkey url file: %w", err)
	}
	u := strings.TrimSpace(string(b))
	if u == "" {
		return "", fmt.Errorf("valkey url file %s is empty", path)
	}
	return u, nil
}

// URLHasPassword reports whether the Valkey connection URL embeds a password.
func URLHasPassword(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return strings.Contains(rawURL, "@")
	}
	if u.User == nil {
		return false
	}
	if pw, ok := u.User.Password(); ok && pw != "" {
		return true
	}
	return false
}

// RedactURL returns a log-safe representation of rawURL with any password removed.
func RedactURL(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme == "" {
		return "<invalid-valkey-url>"
	}
	if u.User != nil {
		if _, has := u.User.Password(); has {
			u.User = url.UserPassword(u.User.Username(), "REDACTED")
		}
	}
	return u.String()
}
