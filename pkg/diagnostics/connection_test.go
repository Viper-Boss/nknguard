package diagnostics

import (
	"strings"
	"testing"
	"time"

	"github.com/Viper-Boss/nknguard/pkg/mesh"
	"github.com/Viper-Boss/nknguard/pkg/relay"
	"github.com/Viper-Boss/nknguard/pkg/wireguard"
)

func TestConnectionStages(t *testing.T) {
	now := time.Now()
	start := now.Add(-5 * time.Second)
	p := mesh.Snapshot{DeviceID: "owner", State: mesh.StateDiscovered, WireGuardPublicKey: "key", LastError: "private"}
	s := Status{WireGuard: wireguard.Status{State: wireguard.StateUp}}
	stat := wireguard.PeerStats{}
	o := mesh.ConnectionObservation{Phase: "connecting", ObservedAt: start}
	check := func(step, issue string) {
		t.Helper()
		got := s.describeConnection(p, stat, o, true, now)
		if got.Step != step || got.Issue != issue || got.Label == "" || got.Hint == "" || strings.Contains(got.Hint, "private") {
			t.Fatalf("want %s/%s, got %+v", step, issue, got)
		}
	}
	check("nkn", "nkn_unconfirmed")
	s.NKNConnected = true
	p.State, p.VirtualIP = mesh.StateUnknown, "10.0.0.1"
	check("nas", "no_peer")
	p.State = mesh.StateDiscovered
	check("endpoint", "no_endpoint")
	p.DirectAttempting = true
	check("direct_probe", "")
	p.DirectAttempting = false
	p.State, p.LastError = mesh.StateDegraded, "relay: context deadline exceeded"
	check("endpoint", "relay_timeout")
	s.WireGuard.State, s.WireGuard.Error = wireguard.StateError, "Access is denied"
	check("error", "permission")
	s.WireGuard.State, s.WireGuard.Error = wireguard.StateUp, ""
	p.State, p.LastError = mesh.StateDiscovered, ""
	p.Relay = &relay.Stats{Open: true}
	check("relay_handshake", "")
	p.Relay.Standby = true
	stat.Endpoint, stat.TransferTxBytes = "127.0.0.1:55555", 128
	p.Path = mesh.PathNKNRelay
	check("handshake", "no_reply")
	stat.Current, stat.LastHandshake = true, now.Unix()
	check("relay", "")
	p.Path = mesh.PathDirectWG
	check("direct", "")
	s.NKNConnected = false
	check("direct", "nkn_unconfirmed")
	o.Phase, o.ConfirmedAt, o.Remaining = "reconnecting", start.Add(220*time.Millisecond), 42
	check("reconnecting", "path_lost")
	o.Phase, o.TimedOut, o.EndedAt, o.Remaining = "disconnected", true, now.Add(-time.Second), 0
	check("error", "recovery_timeout")
	got := s.describeConnection(p, stat, o, false, now.Add(time.Hour))
	if got.ElapsedMS == nil || *got.ElapsedMS != 4000 || got.FirstHandshakeMS == nil || *got.FirstHandshakeMS != 220 {
		t.Fatalf("ended session did not freeze: %+v", got)
	}
	o.ConfirmedAt = time.Time{}
	check("error", "timeout")
	o.TimedOut = false
	check("idle", "")
}

func TestConnectionMatchesOnlyOwnerKey(t *testing.T) {
	c := mesh.New()
	c.Config.ClientDevice = true
	c.CredentialOwner = "owner"
	s := Status{NKNConnected: true, WireGuard: wireguard.Status{State: wireguard.StateUp, Peers: []wireguard.PeerStats{
		{PublicKey: "other", LastHandshake: 10, Current: true},
	}}}
	s.ObserveConnections(c, time.Now())
	if got := s.ConnectionFor(mesh.Snapshot{DeviceID: "owner"}, true); got.Step != "nas" {
		t.Fatalf("missing owner: %+v", got)
	}
	s.Peers = []mesh.Snapshot{{DeviceID: "owner", WireGuardPublicKey: "owner-key", State: mesh.StateDirect, Path: mesh.PathDirectWG}}
	s.ObserveConnections(c, time.Now())
	if got := s.Connections["owner"]; got.Step == "direct" {
		t.Fatalf("unrelated handshake promoted: %+v", got)
	}
	s.WireGuard.Peers[0].PublicKey = "owner-key"
	s.ObserveConnections(c, time.Now())
	if got := s.Connections["owner"]; got.Step != "direct" {
		t.Fatalf("fresh known path hidden: %+v", got)
	}
}
