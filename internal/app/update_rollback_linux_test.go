package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"github.com/Viper-Boss/nknguard/pkg/releaseupdate"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// Use real signed package bytes in an isolated directory. No service manager
// invocation, credentials, device state, or external network are needed.
func TestLocalSignedRollback(t *testing.T) {
	base := os.Getenv("NKG_TEST_RELEASE_DIR")
	if base == "" {
		t.Skip("requires local release fixtures")
	}
	read := func(name string) []byte {
		b, e := os.ReadFile(name)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	hash := func(name string) string { h := sha256.Sum256(read(name)); return hex.EncodeToString(h[:]) }
	catalogue := func(dir string) releaseupdate.Manifest {
		m, e := releaseupdate.VerifyManifest(read(filepath.Join(dir, "release.json")), read(filepath.Join(dir, "release.json.sig")))
		if e != nil {
			t.Fatal(e)
		}
		return m
	}
	next := catalogue(base).Version
	for _, prev := range []string{"v0.2.22", "v0.2.23", "v0.2.26"} {
		t.Run(prev, func(t *testing.T) {
			dir := filepath.Join(filepath.Dir(base), prev)
			if _, err := os.Stat(filepath.Join(dir, "release.json")); os.IsNotExist(err) {
				t.Skip("old release missing")
			}
			m := catalogue(dir)
			var old releaseupdate.Asset
			for _, a := range m.Assets {
				if a.Kind == "linux" && a.Arch == runtime.GOARCH {
					old = a
				}
			}
			if m.Version != prev || old.Name == "" {
				t.Fatal("wrong old release")
			}
			stage := t.TempDir()
			exe := filepath.Join(stage, "nknguard")
			if err := copyUpdateFile(filepath.Join(dir, old.Name), exe); err != nil || hash(exe) != old.SHA256 {
				t.Fatal("old artifact mismatch", err)
			}
			bundle := filepath.Join(base, "NKNGuard-NAS-Update-linux-"+runtime.GOARCH+"-"+strings.TrimPrefix(next, "v")+".zip")
			a, v, err := releaseupdate.StageBundle(bundle, stage, prev, "linux", runtime.GOARCH)
			if err != nil || v != next {
				t.Fatal(err)
			}
			var started []string
			control := func(ctx context.Context, action string) error {
				if action == "start" {
					started = append(started, hash(exe))
				}
				return ctx.Err()
			}
			err = replaceService(t.Context(), exe, filepath.Join(stage, "payload"), control, func() bool { return false }, time.Millisecond, func() {})
			if err == nil || len(started) != 2 || started[0] != a.SHA256 || started[1] != old.SHA256 || hash(exe) != old.SHA256 {
				t.Fatalf("failed to restore previous signed program: %v", err)
			}
		})
	}
}

func TestServiceUpgradeKeepsStateAndRestartsPrevious(t *testing.T) {
	for _, mode := range []string{"ok", "stop timeout", "start timeout", "wrong version", "restart failed", "missing payload"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			file := func(s string) string { return filepath.Join(dir, s) }
			for name, content := range map[string]string{"daemon": "old", "payload": "candidate", "membership": "existing approval", "config": "original routes"} {
				if name == "payload" && mode == "missing payload" {
					continue
				}
				if err := os.WriteFile(file(name), []byte(content), 0600); err != nil {
					t.Fatal(err)
				}
			}
			read := func(s string) string {
				b, e := os.ReadFile(file(s))
				if e != nil {
					t.Fatal(e)
				}
				return string(b)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var actions []string
			control := func(c context.Context, action string) error {
				if c.Err() != nil {
					t.Fatal("reused expired context during recovery")
				}
				v := read("daemon")
				actions = append(actions, action+" "+v)
				if mode == "stop timeout" && len(actions) == 1 || mode == "start timeout" && v == "candidate" && action == "start" {
					cancel()
					return context.DeadlineExceeded
				}
				if mode == "restart failed" && action == "start" {
					return errors.New("restart failure")
				}
				return nil
			}
			err := replaceService(ctx, file("daemon"), file("payload"), control, func() bool { return mode == "ok" }, time.Millisecond, func() {})
			if (err == nil) != (mode == "ok") {
				t.Fatalf("unexpected result %v", err)
			}
			if read("membership") != "existing approval" || read("config") != "original routes" {
				t.Fatal("state changed")
			}
			if mode == "ok" {
				if read("daemon") != "candidate" || read("daemon.previous") != "old" {
					t.Fatal("invalid installed version")
				}
			} else if read("daemon") != "old" || mode == "missing payload" && len(actions) > 0 || mode != "missing payload" && actions[len(actions)-1] != "start old" {
				t.Fatalf("rollback failed: %v", actions)
			}
			if mode == "restart failed" && !strings.Contains(err.Error(), "restart failed") {
				t.Fatal("restart failure hidden")
			}
			for _, suffix := range []string{".update", ".previous.new"} {
				if _, e := os.Stat(file("daemon" + suffix)); !os.IsNotExist(e) {
					t.Fatal("stage left behind")
				}
			}
		})
	}
}
