package mesh

import (
	"testing"
	"time"
)

func TestRelayFailureBudgetAndRecovery(t *testing.T) {
	p := New().peerFor("remote")
	start := time.Now()
	now := start
	p.relayLost(start)
	for i := 0; i < 200; i++ {
		if !p.beginRelay(now) || p.beginRelay(now) {
			t.Fatal("in-flight limit")
		}
		p.relayFailed(now)
		p.endRelay()
		delay := p.relayRetryAt.Sub(now)
		minimum := 5 * time.Second << min(i, 2)
		if delay < minimum || delay >= minimum+time.Second || p.beginRelay(now.Add(delay-time.Millisecond)) {
			t.Fatalf("retry %d: %s", i, delay)
		}
		now = now.Add(delay)
	}
	if elapsed, ok := p.relayAttached(now); !ok || elapsed != now.Sub(start) {
		t.Fatal("recovery time")
	}
	if _, ok := p.relayAttached(now); ok || p.relayFailures != 0 {
		t.Fatal("duplicate recovery")
	}
	if !p.beginRelay(now) {
		t.Fatal("reconnect blocked")
	}
	p.relayFailed(now.Add(30 * time.Second))
	if p.relayRetryAt.Sub(now) != 31*time.Second {
		t.Fatal("long dial charged twice")
	}
}
