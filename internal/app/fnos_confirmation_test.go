package app

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFnosOwnerDecision(t *testing.T) {
	for _, test := range []string{"approve", "cancel", "expire"} {
		t.Run(test, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Mkdir(filepath.Join(dir, "updates"), 0700); err != nil {
				t.Fatal(err)
			}
			timeout := 4 * time.Second
			if test == "expire" {
				timeout = 75 * time.Millisecond
			}
			done := make(chan error, 1)
			go func() {
				done <- waitFnosConfirmation(t.Context(), dir, "v0.2.27-rc.3", strings.Repeat("3a", 32), timeout)
			}()
			if test == "expire" {
				if err := <-done; err == nil || !strings.Contains(err.Error(), "超时") {
					t.Fatal(err)
				}
				return
			}
			var p fnosPrompt
			for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); {
				raw, _ := os.ReadFile(filepath.Join(dir, "update-result.json"))
				if json.Unmarshal(raw, &p) == nil && p.ID != "" {
					break
				}
				time.Sleep(time.Millisecond * 10)
			}
			if p.State != "confirming" {
				t.Fatal("missing confirmation")
			}
			approve := test == "approve"
			valid := fnosDecision{p.ID, p.Version, p.Fingerprint, &approve}
			send := func(d fnosDecision, origin string, want int) {
				t.Helper()
				body, _ := json.Marshal(d)
				r := httptest.NewRequest("POST", "http://localhost/api/updates/confirm", bytes.NewReader(body))
				r.Header.Set("Origin", origin)
				r.Header.Set("X-NKNGuard-UI", "1")
				w := httptest.NewRecorder()
				handleFnosDecision(w, r, dir)
				if w.Code != want {
					t.Fatalf("got %d want %d: %s", w.Code, want, w.Body.String())
				}
			}
			send(valid, "http://other", http.StatusForbidden)
			bad := valid
			bad.ID += "1"
			send(bad, "http://localhost", 409)
			bad = valid
			bad.Version = "v1.0.0"
			send(bad, "http://localhost", 409)
			bad = valid
			bad.Fingerprint = "old"
			send(bad, "http://localhost", 409)
			bad = valid
			bad.Approve = nil
			send(bad, "http://localhost", 400)
			send(valid, "http://localhost", 200)
			err := <-done
			if approve && err != nil || !approve && !errors.Is(err, errFnosCancelled) {
				t.Fatal("wrong decision", err)
			}
			send(valid, "http://localhost", 409)
			if _, err = os.Stat(filepath.Join(dir, "updates", p.ID)); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("leftover confirmation")
			}
		})
	}
}
