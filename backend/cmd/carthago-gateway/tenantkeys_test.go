package main

import (
	"context"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"carthago/backend/internal/store"
	"carthago/backend/internal/store/pgtest"
)

func TestTenantKeysFromFileAndEnvironment(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "keys.txt")
	body := "# comment\n\nstudio-a = secret-key-old-123456\nstudio-a = secret-key-new-789012\nstudio-b=secret-key-b-123456\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	tk, err := loadTenantKeys(tenantFlag{"studio-c": "secret-key-c-123456"}, path, "studio-b=secret-key-b2-123456, studio-a=secret-key-old-123456")
	if err != nil {
		t.Fatal(err)
	}
	prim, more := tk.primary(), tk.more()
	if prim["studio-a"] != "secret-key-old-123456" || prim["studio-b"] != "secret-key-b-123456" || prim["studio-c"] != "secret-key-c-123456" {
		t.Fatalf("primary: %+v", prim)
	}
	if len(more["studio-a"]) != 1 || more["studio-a"][0] != "secret-key-new-789012" {
		t.Fatalf("more[studio-a]: %+v", more["studio-a"])
	}
	if len(more["studio-b"]) != 1 || more["studio-b"][0] != "secret-key-b2-123456" {
		t.Fatalf("more[studio-b]: %+v", more["studio-b"])
	}
	if len(tk.onCommandLine) != 1 || tk.onCommandLine[0] != "studio-c" {
		t.Fatalf("onCommandLine: %+v", tk.onCommandLine)
	}
}

func TestTenantKeyFileIsRefused(t *testing.T) {
	dir := t.TempDir()
	if runtime.GOOS != "windows" {
		open := filepath.Join(dir, "world.txt")
		if err := os.WriteFile(open, []byte("s=very-secret-key-123456\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := loadTenantKeys(nil, open, ""); err == nil || strings.Contains(err.Error(), "very-secret-key") {
			t.Fatalf("world-readable file: %v", err)
		}
	}
	bad := filepath.Join(dir, "bad.txt")
	if err := os.WriteFile(bad, []byte("not-a-pair-secret-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadTenantKeys(nil, bad, ""); err == nil || strings.Contains(err.Error(), "not-a-pair") {
		t.Fatalf("malformed line should fail without echoing it: %v", err)
	}
	empty := filepath.Join(dir, "empty.txt")
	if err := os.WriteFile(empty, []byte("# only comments\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadTenantKeys(nil, empty, ""); err == nil {
		t.Fatal("empty file should be refused")
	}
	if _, err := loadTenantKeys(nil, "", "studio=ok-key-12345678,bad-secret-value"); err == nil || strings.Contains(err.Error(), "bad-secret-value") {
		t.Fatalf("bad env entry should fail without echoing it: %v", err)
	}
}

func TestTenantKeysCheck(t *testing.T) {
	dup := &tenantKeys{keys: map[string][]string{"a": {"key-a-1234567890", "shared-key-123456"}, "b": {"shared-key-123456"}}}
	if err := dup.check("127.0.0.1:8750"); err == nil {
		t.Fatal("shared key across studios should be refused even on loopback")
	}
	short := &tenantKeys{keys: map[string][]string{"a": {"good-long-key-123456", "short"}}}
	if err := short.check(":8750"); err == nil {
		t.Fatal("short secondary key off loopback should be refused")
	}
	if err := short.check("127.0.0.1:8750"); err != nil {
		t.Fatalf("on loopback: %v", err)
	}
}

func TestCommandLineKeyWarning(t *testing.T) {
	tk := &tenantKeys{keys: map[string][]string{"a": {"good-long-key-123456"}}, onCommandLine: []string{"a"}}
	if w := tk.commandLineWarning("127.0.0.1:8750"); w != "" {
		t.Fatalf("unexpected warning on loopback: %s", w)
	}
	if w := tk.commandLineWarning(":8750"); w == "" {
		t.Fatal("expected warning off loopback when -tenant was used")
	}
	tk.onCommandLine = nil
	if w := tk.commandLineWarning(":8750"); w != "" {
		t.Fatalf("unexpected warning without -tenant: %s", w)
	}
}

func TestGatewayReadsServerKeysFromAFile(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs the gateway binary")
	}
	bin := filepath.Join(t.TempDir(), "carthago-gateway")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	dir := t.TempDir()
	t.Setenv(store.EnvDatabaseURL, pgtest.Schema(t))
	key1, key2 := "file-server-key-alpha-0123456789", "file-server-key-beta-0123456789"
	keyFile := filepath.Join(dir, "tenants.keys")
	if err := os.WriteFile(keyFile, []byte("studio="+key1+"\nstudio="+key2+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	gw := startGatewayProcess(t, bin, filepath.Join(dir, "data"), "-tenant-keys", keyFile)
	// Both keys work on /v1/gs, and neither key appears in the process's cmdline or logs.
	for _, key := range []string{key1, key2} {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		ws, _, err := websocket.Dial(ctx, "ws://"+gw.addr+"/v1/gs", &websocket.DialOptions{HTTPHeader: http.Header{"Authorization": {"Bearer " + key}}})
		cancel()
		if err != nil {
			t.Fatalf("gs dial with file key failed: %v", err)
		}
		ws.CloseNow()
	}
	if runtime.GOOS == "linux" {
		raw, err := os.ReadFile("/proc/" + itoa(gw.cmd.Process.Pid) + "/cmdline")
		if err == nil {
			for _, key := range []string{key1, key2} {
				if strings.Contains(string(raw), key) {
					t.Fatal("server key appeared in /proc/<pid>/cmdline")
				}
			}
		}
	}
	logs := gw.log.String()
	for _, key := range []string{key1, key2} {
		if strings.Contains(logs, key) {
			t.Fatal("server key appeared in gateway logs")
		}
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
