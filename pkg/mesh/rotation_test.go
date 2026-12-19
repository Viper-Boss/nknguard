package mesh

import (
	"context"
	"github.com/Viper-Boss/nknguard/pkg/discovery"
	"github.com/Viper-Boss/nknguard/pkg/identity"
	"github.com/Viper-Boss/nknguard/pkg/membership"
	"github.com/Viper-Boss/nknguard/pkg/protocol"
	"github.com/Viper-Boss/nknguard/pkg/signaling"
	"strings"
	"testing"
	"time"
)

func TestCredentialRecoveryRequiresPairedSession(t *testing.T) {
	owner, _ := identity.Generate()
	client, _ := identity.Generate()
	network, _ := membership.NewNetworkID()
	old, _ := membership.NewJoinSecret()
	secret, _ := membership.NewJoinSecret()
	previous, _ := membership.Derive(network, old)
	active, _ := membership.Derive(network, secret)
	nas := New()
	nas.Config = Config{NetworkID: network, Members: []string{client.DeviceID()}, RequireApproval: true, OwnerDevice: true}
	nas.Device = owner
	nas.Membership = active
	session := strings.Repeat("a", 32)
	cli := New()
	cli.Device = client
	cli.Config = Config{NetworkID: network, Members: []string{owner.DeviceID()}, ClientDevice: true, RequireApproval: true}
	cli.Membership = previous
	cli.clientConnectionID = session
	cli.clientConnectUntil = time.Now().Add(time.Minute)
	cli.CredentialAddress = "owner"
	cli.CredentialOwner = owner.DeviceID()
	saved := 0
	cli.AcceptCredential = func(value string) error {
		if value != secret {
			t.Fatal("unexpected credential")
		}
		saved++
		return nil
	}
	clientDispatcher := cli.newDispatcher()
	send := func(addr, id string) error {
		envelope, _ := protocol.Seal(owner, network, client.DeviceID(), protocol.TypeRekey, protocol.CredentialUpdate{Secret: secret, ConnectionID: id})
		return clientDispatcher.Dispatch(t.Context(), signaling.Inbound{Envelope: envelope, Source: addr})
	}
	if send("other", session) == nil || send("owner", strings.Repeat("b", 32)) == nil || saved != 0 {
		t.Fatal("accepted stale or foreign refresh")
	}
	nas.RefreshCredential = func(_ context.Context, id, address, nonce string) error {
		if id != client.DeviceID() || address != "phone" {
			t.Fatal("unpaired identity")
		}
		return send("owner", nonce)
	}
	r, _ := discovery.Sign(client, discovery.PeerRecord{NetworkID: network, NKNAddress: "phone", MembershipProof: previous.Proof(client.DeviceID(), client.PublicKey())}, 1, time.Minute, time.Now())
	if nas.admit(r) {
		t.Fatal("old proof admitted")
	}
	raw, _ := r.Marshal()
	e, _ := protocol.Seal(client, network, owner.DeviceID(), protocol.TypePeerInfo, protocol.PeerInfo{Record: raw, WantReply: true, ConnectionID: session})
	if err := nas.newDispatcher().Dispatch(t.Context(), signaling.Inbound{Envelope: e, Source: "phone"}); err != nil {
		t.Fatal(err)
	}
	if saved != 1 || send("owner", session) == nil || saved != 1 {
		t.Fatal("credential not consumed once")
	}
}
