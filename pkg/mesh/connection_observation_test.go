package mesh

import (
	"testing"
	"time"

	"github.com/Viper-Boss/nknguard/pkg/protocol"
)

func TestConnectionObservationTracksLocalSession(t *testing.T) {
	c := New()
	c.Config.OwnerDevice = true
	req := protocol.PeerInfo{ConnectionID: "one", ConnectUntil: time.Now().Add(70 * time.Second).Unix()}
	if !c.acceptConnectionRequest("client", req, 1) {
		t.Fatal("request was rejected")
	}
	start := c.ConnectionObservation("client", time.Now()).ObservedAt
	if start.IsZero() || start.Unix() == 1 {
		t.Fatal("remote timestamp must not determine local elapsed time")
	}
	first := start.Add(2500 * time.Millisecond)
	c.updateConnection("client", true, first)
	c.updateConnection("client", true, first.Add(time.Second))
	c.acceptConnectionRequest("client", req, 2)
	c.updateConnection("client", false, first.Add(2*time.Second))
	o := c.ConnectionObservation("client", first.Add(4*time.Second))
	if o.Phase != "reconnecting" || o.Remaining != 88 || !o.ObservedAt.Equal(start) || !o.ConfirmedAt.Equal(first) {
		t.Fatalf("retry reset observations: %+v", o)
	}
	c.updateConnection("client", true, first.Add(10*time.Second))
	c.updateConnection("client", false, first.Add(20*time.Second))
	deadline := first.Add(20*time.Second + connectionRecoveryWindow)
	c.updateConnection("client", false, deadline.Add(time.Second))
	o = c.ConnectionObservation("client", deadline.Add(time.Hour))
	if o.Phase != "disconnected" || !o.TimedOut || !o.EndedAt.Equal(deadline) || !o.ConfirmedAt.Equal(first) {
		t.Fatalf("lost recovery outcome: %+v", o)
	}
	req.ConnectionID = "two"
	if !c.acceptConnectionRequest("client", req, 3) {
		t.Fatal("fresh session was rejected")
	}
	c.stopOwnerConnection("client", "two", "client left")
	o = c.ConnectionObservation("client", deadline.Add(time.Hour))
	if o.TimedOut || !o.ConfirmedAt.IsZero() || o.EndedAt.IsZero() || o.Phase != "disconnected" {
		t.Fatalf("previous session bled into new session: %+v", o)
	}
}

func TestConnectionObservationWhenNoRecordOrRequest(t *testing.T) {
	c := New()
	c.Config.ClientDevice = true
	now := time.Now()
	c.clientConnectUntil = now.Add(connectionRecoveryWindow)
	o := c.ConnectionObservation("nas", now.Add(5*time.Second))
	if o.Phase != "connecting" || o.Remaining != 85 || !o.ObservedAt.Equal(now) {
		t.Fatalf("missing initial client countdown: %+v", o)
	}
	o = c.ConnectionObservation("nas", now.Add(2*time.Minute))
	if !o.TimedOut || !o.EndedAt.Equal(c.clientConnectUntil) || len(c.connections) != 0 {
		t.Fatalf("observation touched client lease: %+v", o)
	}
	c = New()
	c.Config.OwnerDevice = true
	c.updateConnection("phone", true, now)
	o = c.ConnectionObservation("phone", now.Add(time.Minute))
	if o.Phase != "connected" || !o.ObservedAt.IsZero() || !o.ConfirmedAt.IsZero() {
		t.Fatalf("invented passive handshake timing: %+v", o)
	}
}
