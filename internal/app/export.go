package app

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/Viper-Boss/nknguard/internal/config"
	"github.com/Viper-Boss/nknguard/pkg/diagnostics"
	"github.com/Viper-Boss/nknguard/pkg/wireguard"
)

var errLegacyDiagnostics = errors.New("daemon lacks summary diagnostics")

func localChecks(status diagnostics.Status) diagnostics.Report {
	report := diagnostics.Report{GeneratedAt: time.Now()}
	report.Add("daemon", diagnostics.LevelOK, "")
	for _, check := range []struct {
		name string
		ok   bool
	}{{"WireGuard", status.WireGuard.State == wireguard.StateUp}, {"NKN", status.NKNConnected}} {
		level := diagnostics.LevelOK
		if !check.ok {
			level = diagnostics.LevelWarn
		}
		report.Add(check.name, level, "")
	}
	return report
}

func (d *Daemon) diagnosticsDownload(w http.ResponseWriter, r *http.Request) {
	status := d.Status(r.Context())
	input := diagnostics.BundleInput{Status: status, Report: localChecks(status)}
	if d.Logs != nil {
		input.Logs = d.Logs.Lines()
	}
	var buffer bytes.Buffer
	if err := diagnostics.WriteBundle(&buffer, input); err != nil {
		http.Error(w, "unable to create diagnostic summary", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", `attachment; filename="nknguard-diagnostics.tar.gz"`)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-NKNGuard-Diagnostics", "summary-v1")
	_, _ = w.Write(buffer.Bytes())
}

// ExportDiagnostics also works before connection and after a failed shutdown.
// Never walk the state directory: it contains private keys and pairing secrets.
func ExportDiagnostics(cfg config.Config, out io.Writer) error {
	var live bytes.Buffer
	client := NewClient(cfg.Paths.Socket)
	if err := client.Diagnostics(&live); err == nil {
		_, err = io.Copy(out, &live)
		return err
	} else if errors.Is(err, errLegacyDiagnostics) {
		if status, statusErr := client.Status(); statusErr == nil {
			status.Connections = make(map[string]diagnostics.Connection, len(status.Peers))
			for _, p := range status.Peers {
				status.Connections[p.DeviceID] = status.ConnectionFor(p, true)
			}
			return diagnostics.WriteBundle(out, diagnostics.BundleInput{Status: status, Report: localChecks(status)})
		}
	}
	report := diagnostics.Report{GeneratedAt: time.Now()}
	report.Add("daemon", diagnostics.LevelWarn, "Offline export; live network checks were not run")
	if err := CheckShutdown(cfg.Paths.StateDir); err != nil {
		report.Add("last shutdown", diagnostics.LevelFail, err.Error())
	}
	return diagnostics.WriteBundle(out, diagnostics.BundleInput{
		Status: diagnostics.Status{Version: Version},
		Report: report,
	})
}
