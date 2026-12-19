package mesh

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/Viper-Boss/nknguard/pkg/nat"
)

type probeFunc func() (nat.PortMapping, error)

func (f probeFunc) Gather(context.Context) ([]nat.EndpointCandidate, nat.PortMapping, error) {
	m, err := f()
	return nil, m, err
}

func TestMappingHintExpiresWithoutExtendingOnMiss(t *testing.T) {
	c := New()
	ip := netip.MustParseAddr("203.0.113.2")
	m := nat.PortMapping{Behaviour: nat.BehaviourEndpointIndependent, PublicIP: ip, PortPreserving: true}
	var err error
	c.Candidates = probeFunc(func() (nat.PortMapping, error) { return m, err })
	c.RefreshCandidates(t.Context())
	first, stamp, cached := c.MappingStatus()
	if cached || stamp == 0 || first != m.Behaviour {
		t.Fatal("first measurement missing")
	}
	measured := c.natHistory.measured
	m = nat.PortMapping{Behaviour: nat.BehaviourUnknown, PublicIP: ip}
	for _, err = range []error{nil, errors.New("probe timeout")} {
		c.RefreshCandidates(t.Context())
		b, when, stale := c.MappingStatus()
		if b != first || !stale || when != stamp || c.natHistory.measured != measured {
			t.Fatal("a failed measurement must preserve but not renew the hint")
		}
		if raw := c.PortMapping(); raw.Behaviour != nat.BehaviourUnknown || raw.PortPreserving {
			t.Fatal("old socket information leaked into current mapping")
		}
	}
	if b, when, stale := c.natHistory.status(m.Behaviour, measured.Add(mappingHintLifetime)); b != nat.BehaviourUnknown || when != 0 || stale {
		t.Fatal("expired hint visible")
	}
	err = nil
	m.PublicIP = netip.MustParseAddr("203.0.113.3")
	c.RefreshCandidates(t.Context())
	if b, _, _ := c.MappingStatus(); b != nat.BehaviourUnknown {
		t.Fatal("carried hint across public IP change")
	}
	m.Behaviour = nat.BehaviourAddressDependent
	c.RefreshCandidates(t.Context())
	if b, _, stale := c.MappingStatus(); b != m.Behaviour || stale {
		t.Fatal("valid new observation should replace old hint immediately")
	}
}

func TestMappingHintRejectsLateProbe(t *testing.T) {
	c := New()
	started, done, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
	c.Candidates = probeFunc(func() (nat.PortMapping, error) {
		close(started)
		<-release
		return nat.PortMapping{Behaviour: nat.BehaviourOpen}, nil
	})
	go func() { defer close(done); c.RefreshCandidates(t.Context()) }()
	<-started
	c.mu.Lock()
	c.invalidateCandidatesLocked()
	c.mu.Unlock()
	close(release)
	<-done
	if b, stamp, _ := c.MappingStatus(); b != nat.BehaviourUnknown || stamp != 0 {
		t.Fatal("late measurement restored previous network")
	}
}

func TestClockRefreshCoalescesWithoutExtendingConnections(t *testing.T) {
	now := time.Now()
	if clockCorrection(now, now.Add(3*time.Hour)) != 0 || significantCorrection(-time.Second) != 0 {
		t.Fatal("elapsed time or a small NTP adjustment triggered a refresh")
	}
	c := New()
	c.Candidates = StaticCandidates{}
	c.RefreshCandidates(t.Context())
	c.publications[""] = recordPublication{content: "previous"}
	c.publications["offline"] = recordPublication{attempts: 4}
	w := connectionWindow{closed: true, until: now}
	c.connections["offline"] = w
	for _, d := range []time.Duration{-2 * time.Hour, 24 * time.Hour} {
		if significantCorrection(d) != d {
			t.Fatal("missed clock jump")
		}
		c.onClockCorrection(d)
	}
	if len(c.clockRefresh) != 1 || c.publications[""].content != "" || c.connections["offline"] != w || c.publications["offline"].attempts != 4 {
		t.Fatal("clock adjustment affected offline lease, backoff or refresh count")
	}
	if _, stamp, _ := c.MappingStatus(); stamp != 0 {
		t.Fatal("pre-correction measurement was retained")
	}
}

func TestClockRefreshKeepsDirectPathAndRenewsRecord(t *testing.T) {
	e := newEnv(t)
	a := e.startWith(t, "a", "203.0.113.1:51820", e.key, func(c *Controller) {
		c.Config.Timing.RepublishInterval = time.Hour
	})
	b := e.start(t, "b", "203.0.113.2:51820", e.key)
	waitPath(t, 10*time.Second, a, b, PathDirectWG, StateDirect)
	id := b.ctrl.Device.DeviceID()
	before, _ := a.peer(id)
	peer, ok := b.ctrl.lookupPeer(a.ctrl.Device.DeviceID())
	if !ok {
		t.Fatal("missing counterpart")
	}
	seq := peer.Record().Sequence
	a.ctrl.onClockCorrection(-time.Hour)
	waitFor(t, 5*time.Second, "newly signed record", func() bool {
		return peer.Record().Sequence > seq
	})
	after, _ := a.peer(id)
	if after.Path != PathDirectWG || after.PathSwitches != before.PathSwitches {
		t.Fatal("clock refresh disrupted the tunnel")
	}
}
