package main

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"runtime"
	"sort"
	"strings"

	"carthago/backend/internal/gateway"
)

// A studio's server key is what its game servers present to the gateway, and what its
// player tickets are made under. It is a secret, so it does not belong on a command
// line, where every user of the host reads it with ps. The gateway takes the keys from
// a file only its own user can read (-tenant-keys), or from the environment
// (CARTHAGO_TENANT_KEYS). -tenant on the command line is kept for the demo and is
// warned about anywhere else.
//
// A studio may have more than one key: every one of them is accepted. That is how a key
// is replaced without an outage (docs/operations.md, "Server keys").

// envTenantKeys holds studio=KEY entries separated by commas or white space.
const envTenantKeys = "CARTHAGO_TENANT_KEYS"

type tenantKeys struct {
	// keys are every studio's keys in the order they were read: the file, the
	// environment, then the command line.
	keys map[string][]string
	// onCommandLine are the studios with a key from -tenant.
	onCommandLine []string
}

// loadTenantKeys reads the server keys from the three places they can be given. An
// error never quotes a key.
func loadTenantKeys(flags tenantFlag, file, env string) (*tenantKeys, error) {
	t := &tenantKeys{keys: map[string][]string{}}
	add := func(studio, key string) {
		for _, k := range t.keys[studio] {
			if k == key {
				return
			}
		}
		t.keys[studio] = append(t.keys[studio], key)
	}
	if file != "" {
		entries, err := readTenantFile(file)
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			add(e[0], e[1])
		}
	}
	entries, err := readTenantEnv(env)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		add(e[0], e[1])
	}
	for studio, key := range flags {
		add(studio, key)
		t.onCommandLine = append(t.onCommandLine, studio)
	}
	sort.Strings(t.onCommandLine)
	return t, nil
}

func parseTenantEntry(s string) ([2]string, bool) {
	studio, key, ok := strings.Cut(s, "=")
	studio, key = strings.TrimSpace(studio), strings.TrimSpace(key)
	return [2]string{studio, key}, ok && studio != "" && key != ""
}

// readTenantFile reads one studio=KEY per line; empty lines and lines that start with #
// are skipped. A file that others can read is refused: it would be no better than the
// command line.
func readTenantFile(path string) ([][2]string, error) {
	f, err := os.Open(path) // #nosec G304 -- the operator's own -tenant-keys file
	if err != nil {
		return nil, fmt.Errorf("-tenant-keys: %w", err)
	}
	defer f.Close() // #nosec G104 -- read only
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("-tenant-keys: %w", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("-tenant-keys %s: the file can be read by others (mode %04o); it holds secrets, give it mode 0600", path, info.Mode().Perm())
	}
	var out [][2]string
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		e, ok := parseTenantEntry(line)
		if !ok {
			return nil, fmt.Errorf("-tenant-keys %s: line %d is not studio=KEY", path, n)
		}
		out = append(out, e)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("-tenant-keys %s: %w", path, err)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("-tenant-keys %s: no studio=KEY line in the file", path)
	}
	return out, nil
}

func readTenantEnv(v string) ([][2]string, error) {
	var out [][2]string
	for i, s := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' || r == '\r' }) {
		e, ok := parseTenantEntry(s)
		if !ok {
			return nil, fmt.Errorf("%s: entry %d is not studio=KEY", envTenantKeys, i+1)
		}
		out = append(out, e)
	}
	return out, nil
}

func (t *tenantKeys) empty() bool { return len(t.keys) == 0 }

// primary is every studio's first key (gateway.Config.Tenants).
func (t *tenantKeys) primary() map[string]string {
	out := make(map[string]string, len(t.keys))
	for studio, keys := range t.keys {
		out[studio] = keys[0]
	}
	return out
}

// more are the further keys of the studios that have several
// (gateway.Config.MoreServerKeys).
func (t *tenantKeys) more() map[string][]string {
	out := map[string][]string{}
	for studio, keys := range t.keys {
		if len(keys) > 1 {
			out[studio] = keys[1:]
		}
	}
	return out
}

// check refuses what is only acceptable on a developer machine: two studios with the
// same key (the key is what selects the studio), and, on a listener that is not
// loopback, the demo key or a short one.
func (t *tenantKeys) check(listen string) error {
	owner := map[string]string{}
	for studio, keys := range t.keys {
		for _, k := range keys {
			if other, dup := owner[k]; dup && other != studio {
				a, b := other, studio
				if a > b {
					a, b = b, a
				}
				return fmt.Errorf("tenants %q and %q share a server key; each tenant needs its own", a, b)
			}
			owner[k] = studio
		}
	}
	if gateway.IsLoopbackListen(listen) {
		return nil
	}
	for studio, keys := range t.keys {
		for _, k := range keys {
			if k == demoServerKey || len(k) < minExposedKeyLen {
				return fmt.Errorf("refusing to listen on %s with the demo or a short server key for tenant %q; give it at least %d random characters in the -tenant-keys file or in %s", listen, studio, minExposedKeyLen, envTenantKeys)
			}
		}
	}
	return nil
}

// commandLineWarning is what the log says when a key came from -tenant on a gateway that
// is not a demo on loopback; empty when there is nothing to say.
func (t *tenantKeys) commandLineWarning(listen string) string {
	if len(t.onCommandLine) == 0 || gateway.IsLoopbackListen(listen) {
		return ""
	}
	return "a server key was given with -tenant: it shows in the host's process list to every user; put the keys in a file of mode 0600 (-tenant-keys) or in " + envTenantKeys
}

var errNoTenantKeys = errors.New("no server keys")
