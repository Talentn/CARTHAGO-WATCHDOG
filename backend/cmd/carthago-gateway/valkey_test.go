package main

import (
	"bytes"
	"context"
	"flag"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"carthago/backend/internal/gateway"
	"carthago/backend/internal/hotstate"
	"carthago/backend/internal/metrics"
	"carthago/backend/internal/store"
)

func TestValkeyFlagsAndReadyzMetrics(t *testing.T) {
	t.Setenv(hotstate.EnvValkeyURL, "")
	t.Setenv(hotstate.EnvValkeyURLFile, "")

	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	vf := addValkeyFlags(fs)
	if err := fs.Parse([]string{"-valkey-url", "valkey://:pw@10.0.0.5:6379/0"}); err != nil {
		t.Fatal(err)
	}
	if w := vf.commandLineWarning("0.0.0.0:8750"); w == "" {
		t.Fatal("expected command-line password warning off loopback")
	}
	if w := vf.commandLineWarning("127.0.0.1:8750"); w != "" {
		t.Fatalf("unexpected command-line warning on loopback: %q", w)
	}

	// Secret file with 0644 refused on Unix.
	dir := t.TempDir()
	badFile := filepath.Join(dir, "valkey.url")
	if err := os.WriteFile(badFile, []byte(hotstate.DefaultDevValkeyURL+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		fs2 := flag.NewFlagSet("test2", flag.ContinueOnError)
		vf2 := addValkeyFlags(fs2)
		if err := fs2.Parse([]string{"-valkey-url-file", badFile}); err != nil {
			t.Fatal(err)
		}
		if _, err := vf2.open(context.Background(), metrics.New(), slog.New(slog.NewTextHandler(io.Discard, nil))); err == nil {
			t.Fatal("expected 0644 -valkey-url-file to be refused")
		}
	}

	// Valid mode-0600 file opens Valkey, passes /readyz, exports metrics, and fails /readyz after close.
	goodFile := filepath.Join(dir, "valkey-good.url")
	valkeyURL := strings.TrimSpace(os.Getenv("CARTHAGO_TEST_VALKEY_URL"))
	if valkeyURL == "" {
		valkeyURL = hotstate.DefaultDevValkeyURL
	}
	if err := os.WriteFile(goodFile, []byte(valkeyURL+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fs3 := flag.NewFlagSet("test3", flag.ContinueOnError)
	vf3 := addValkeyFlags(fs3)
	if err := fs3.Parse([]string{"-valkey-url-file", goodFile}); err != nil {
		t.Fatal(err)
	}
	reg := metrics.New()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	vk, err := vf3.open(context.Background(), reg, log)
	if err != nil {
		t.Fatalf("open valkey via file: %v", err)
	}
	defer vk.Close()

	keys, err := gateway.LoadOrCreateKeys(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	gw := gateway.New(gateway.Config{
		Tenants:     map[string]string{"demo": demoServerKey},
		Tickets:     vk,
		Metrics:     reg,
		ReadyChecks: []gateway.ReadyCheck{{Name: "valkey", Check: vk.Ping}},
	}, keys, store.NewMemory(), log)

	rec := httptest.NewRecorder()
	gw.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("/readyz with Valkey up = %d (%s), want 200", rec.Code, rec.Body.String())
	}

	var met bytes.Buffer
	if err := reg.WriteText(&met); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(met.String(), `carthago_valkey_ops_total{op="ping",result="ok"}`) {
		t.Fatalf("expected carthago_valkey_ops_total ping metric:\n%s", met.String())
	}

	// Closing Valkey causes /readyz to return 503 naming "valkey".
	vk.Close()
	rec2 := httptest.NewRecorder()
	gw.Handler().ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec2.Code != http.StatusServiceUnavailable || !strings.Contains(rec2.Body.String(), "valkey") {
		t.Fatalf("/readyz after Valkey close = %d (%s), want 503 mentioning valkey", rec2.Code, rec2.Body.String())
	}
}
