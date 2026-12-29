package mobile

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"
)

func TestRecoveryTimeoutPublishesStoppedStatusBeforeCancel(t *testing.T) {
	var output bytes.Buffer
	a := &Agent{StateDir: t.TempDir(), out: json.NewEncoder(&output)}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &session{agent: a, phase: PhaseWaiting, started: time.Now(), done: make(chan struct{}), cancel: cancel}
	a.session = s
	stale := Status{Connected: true, Phase: "reconnecting", ConnectionPhase: "reconnecting", RecoveryRemaining: 1}
	sampled := time.Now()
	a.decorateStatus(s, sampled, time.Time{}, &stale)
	s.stopAfterRecoveryTimeout()
	s.stopAfterRecoveryTimeout() // racing terminal notifications must not repeat
	s.finishConnectionHistory()  // sampler defer
	if ctx.Err() == nil {
		t.Fatal("timeout did not cancel the session")
	}
	var event struct {
		Event string `json:"event"`
		Data  Status `json:"data"`
	}
	if err := json.Unmarshal(output.Bytes(), &event); err != nil {
		t.Fatal(err)
	}
	if event.Event != "status" || event.Data.Connected || event.Data.Phase != PhaseError || event.Data.ConnectionPhase != "disconnected" || event.Data.RecoveryRemaining != 0 {
		t.Fatalf("stopped status missing: %+v", event)
	}
	events := event.Data.ConnectionEvents
	if event.Data.ConnectionStep != "error" || len(events) != 4 || events[1].Step != "reconnecting" ||
		events[2].Label != "连接超时" || events[3].Step != "stopped" {
		t.Fatalf("terminal history missing: %+v", events)
	}
	// An in-flight UI poll that began before expiry must not reintroduce
	// the countdown after the terminal observation.
	a.decorateStatus(s, sampled, time.Time{}, &stale)
	if stale.Connected || stale.ConnectionStep != "error" || stale.RecoveryRemaining != 0 || len(stale.ConnectionEvents) != len(events) {
		t.Fatalf("stale poll revived countdown: %+v", stale)
	}
}
