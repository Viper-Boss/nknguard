package releaseupdate

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Opt-in, offline. Exercise the actual updater against locally signed artifacts,
// without invoking systemd or an fnOS installation task.
func TestLocalUpgradeMatrix(t *testing.T) {
	dir := os.Getenv("NKG_TEST_RELEASE_DIR")
	if dir == "" {
		t.Skip("supply a local signed release directory")
	}
	raw, err := os.ReadFile(filepath.Join(dir, "release.json"))
	if err != nil {
		t.Fatal(err)
	}
	sig, err := os.ReadFile(filepath.Join(dir, "release.json.sig"))
	if err != nil {
		t.Fatal(err)
	}
	m, err := VerifyManifest(raw, sig)
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"linux", "fnos"} {
		for _, arch := range []string{"arm64", "amd64"} {
			name := fmt.Sprintf("NKNGuard-NAS-Update-%s-%s-%s.zip", kind, arch, strings.TrimPrefix(m.Version, "v"))
			bundle := filepath.Join(dir, name)
			for _, prev := range []string{"0.2.22", "0.2.23", "0.2.25", "0.2.26", "0.2.27-rc.1", "0.2.27-rc.2"} {
				if !Newer(m.Version, prev) {
					continue
				}
				t.Run(kind+"/"+arch+"/"+prev, func(t *testing.T) {
					a, v, e := StageBundle(bundle, t.TempDir(), prev, kind, arch)
					if e != nil || a.Kind != kind || a.Arch != arch || v != m.Version {
						t.Fatalf("stage %s: %v", name, e)
					}
				})
			}
			for _, bad := range []struct{ version, platform, cpu string }{{m.Version, kind, arch}, {"v99.0.0", kind, arch}, {"0.2.22", kind, map[string]string{"amd64": "arm64", "arm64": "amd64"}[arch]}, {"0.2.22", map[string]string{"linux": "fnos", "fnos": "linux"}[kind], arch}} {
				target := t.TempDir()
				if _, _, e := StageBundle(bundle, target, bad.version, bad.platform, bad.cpu); e == nil {
					t.Fatalf("accepted %s as %+v", name, bad)
				}
				if _, e := os.Stat(filepath.Join(target, "payload")); !os.IsNotExist(e) {
					t.Fatal("rejected package left staged executable")
				}
			}
		}
	}
}
