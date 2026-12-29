package diagnostics

import (
	"archive/tar"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"time"
)

// secretPatterns are the shapes a secret takes in this program. The redactor
// runs over every byte that enters a bundle, including log lines it did not
// generate, because the expensive failure here is silent.
var secretPatterns = []*regexp.Regexp{
	// WireGuard keys: 44 characters of base64 ending in '='.
	regexp.MustCompile(`[A-Za-z0-9+/]{43}=`),
	// Anything that announces itself.
	regexp.MustCompile(`(?i)\b(private[_-]?key|join[_-]?secret|wallet[_-]?seed|seed|secret|password|passphrase|token|authorization)\b["']?\s*[:=]\s*((bearer|basic)\s+)?("(\\.|[^"\\])*"|'[^']*'|\S+)`),
	// Hex blobs long enough to be key material.
	regexp.MustCompile(`\b[0-9a-fA-F]{64,}\b`),
}

// Redact replaces anything that looks like key material.
func Redact(text string) string {
	for _, pattern := range secretPatterns {
		text = pattern.ReplaceAllString(text, "[redacted]")
	}
	return text
}

// BundleInput is what goes into an export.
type BundleInput struct {
	Status Status
	Report Report
	// Deprecated: raw config is ignored. Kept for source compatibility.
	Config string
	// Logs are recent log lines, newest last.
	Logs []string
}

// WriteBundle writes a gzipped tar of the diagnostics.
//
// Build an allowlisted summary before applying a second redaction pass. The
// authenticated status response, rendered config and log lines stay local.
func WriteBundle(out io.Writer, input BundleInput) error {
	gz := gzip.NewWriter(out)
	defer func() { _ = gz.Close() }()
	archive := tar.NewWriter(gz)
	defer func() { _ = archive.Close() }()

	now := time.Now()
	status, err := json.MarshalIndent(summaryStatus(input.Status), "", "  ")
	if err != nil {
		return fmt.Errorf("diagnostics: encode status: %w", err)
	}
	report, err := json.MarshalIndent(summaryReport(input.Report), "", "  ")
	if err != nil {
		return fmt.Errorf("diagnostics: encode report: %w", err)
	}
	members := []struct {
		name string
		body string
	}{
		{"nknguard/status.json", string(status)},
		{"nknguard/doctor.json", string(report)},
		{"nknguard/config.yaml", fmt.Sprintf("dht_enabled: %t\n", input.Status.DHTEnabled)},
		{"nknguard/log.txt", summaryLogs(input.Logs)},
	}
	for _, member := range members {
		body := Redact(member.body)
		header := &tar.Header{
			Name:    member.name,
			Mode:    0o600,
			Size:    int64(len(body)),
			ModTime: now,
		}
		if err := archive.WriteHeader(header); err != nil {
			return fmt.Errorf("diagnostics: write header %s: %w", member.name, err)
		}
		if _, err := io.WriteString(archive, body); err != nil {
			return fmt.Errorf("diagnostics: write %s: %w", member.name, err)
		}
	}
	if err := archive.Close(); err != nil {
		return fmt.Errorf("diagnostics: close archive: %w", err)
	}
	return gz.Close()
}
