package app

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Viper-Boss/nknguard/internal/config"
	"github.com/Viper-Boss/nknguard/internal/state"
	"github.com/Viper-Boss/nknguard/pkg/mesh"
)

func TestDashboardDiagnosticsDownload(t *testing.T) {
	cfg := config.Default()
	cfg.Paths.StateDir = t.TempDir()
	node, err := OpenNode(cfg)
	if err != nil {
		t.Fatal(err)
	}
	d := &Daemon{Config: cfg, Node: node, Controller: mesh.New(), WireGuard: stubWG{}, Started: time.Now(), Logs: NewLogRing(10)}
	_, _ = d.Logs.Write([]byte("timeout 203.0.113.9 private-host\n"))
	r := httptest.NewRequest("GET", "/api/diagnostics", nil)
	w := httptest.NewRecorder()
	d.diagnosticsDownload(w, r)
	if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-NKNGuard-Diagnostics") != "summary-v1" || !strings.Contains(w.Header().Get("Content-Disposition"), "attachment") {
		t.Fatalf("wrong download headers: %d %v", w.Code, w.Header())
	}
	gz, err := gzip.NewReader(w.Body)
	if err != nil {
		t.Fatal(err)
	}
	defer gz.Close()
	body, err := io.ReadAll(gz)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(body, []byte("private-host")) || bytes.Contains(body, []byte("203.0.113.9")) || bytes.Contains(body, []byte(node.Device.DeviceID())) || !bytes.Contains(body, []byte("timeout=1")) {
		t.Fatal("dashboard download did not sanitize the report")
	}
}

type legacyBundleTransport struct{}

func (legacyBundleTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("old unredacted diagnostic content"))}, nil
}

func TestLegacyBundleNeverForwarded(t *testing.T) {
	client := &Client{http: &http.Client{Transport: legacyBundleTransport{}}}
	var out bytes.Buffer
	if err := client.Diagnostics(&out); !errors.Is(err, errLegacyDiagnostics) || out.Len() != 0 {
		t.Fatalf("legacy diagnostic forwarded: %v, %d bytes", err, out.Len())
	}
}

func TestOfflineExportDoesNotReadPrivateState(t *testing.T) {
	cfg := config.Default()
	cfg.Paths.StateDir = t.TempDir()
	cfg.Paths.Socket = filepath.Join(cfg.Paths.StateDir, "missing.sock")
	private := "do-not-export-private-identity"
	if err := os.WriteFile(filepath.Join(cfg.Paths.StateDir, "identity.key"), []byte(private), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := state.New(cfg.Paths.StateDir).SaveShutdown(state.Shutdown{Error: "password=do-not-export-password", Completed: true}); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := ExportDiagnostics(cfg, &out); err != nil {
		t.Fatal(err)
	}
	gz, err := gzip.NewReader(&out)
	if err != nil {
		t.Fatal(err)
	}
	defer gz.Close()
	archive := tar.NewReader(gz)
	count := 0
	foundFailure := false
	for {
		header, err := archive.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(archive)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), private) || strings.Contains(string(raw), "do-not-export-password") {
			t.Fatal("private state leaked")
		}
		if header.Name == "nknguard/doctor.json" && strings.Contains(string(raw), "last shutdown") {
			foundFailure = true
		}
		count++
	}
	if count != 4 || !foundFailure {
		t.Fatalf("incomplete offline diagnostics: files=%d cleanup=%v", count, foundFailure)
	}
}
