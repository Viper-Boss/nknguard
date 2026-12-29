package mesh

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Viper-Boss/nknguard/pkg/identity"
	"github.com/Viper-Boss/nknguard/pkg/protocol"
	"github.com/Viper-Boss/nknguard/pkg/signaling"
)

func TestOffersBoundToCurrentApprovedConnection(t *testing.T) {
	e := newEnv(t)
	phone, owner := New(), New()
	for _, c := range []*Controller{phone, owner} {
		device, err := identity.Generate()
		if err != nil {
			t.Fatal(err)
		}
		c.Device = device
		c.Membership = e.key
		c.Config.NetworkID = e.networkID
		c.Config.RequireApproval = true
		c.Signaling = e.switchNet.Attach(device.DeviceID())
	}
	phone.Config.ClientDevice = true
	phone.CredentialOwner = owner.Device.DeviceID()
	phone.CredentialAddress = owner.Signaling.LocalAddress()
	phone.ApproveDevice(phone.CredentialOwner)
	phone.RequestSubnetRoutes = true
	phone.clientConnectionID = strings.Repeat("a", 32)
	phone.clientConnectUntil = time.Now().Add(60 * time.Second)
	dispatch := phone.newDispatcher()
	deliver := func(source, session string, secondary bool, offer *protocol.SubnetOffer) {
		t.Helper()
		record, err := owner.buildRecord(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		data, err := record.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		msg, err := protocol.Seal(owner.Device, e.networkID, phone.Device.DeviceID(), protocol.TypePeerInfo,
			protocol.PeerInfo{Record: data, ConnectionID: session, ConnectUntil: phone.clientConnectUntil.Unix(), SubnetOffer: offer})
		if err != nil {
			t.Fatal(err)
		}
		if err := dispatch.Dispatch(t.Context(), signaling.Inbound{Envelope: msg, Source: source, ViaSecondary: secondary}); err != nil {
			t.Fatal(err)
		}
	}
	good := &protocol.SubnetOffer{Routes: []string{"192.168.1.0/24"}}
	src, id := phone.CredentialAddress, phone.clientConnectionID
	deliver(src, id, false, nil)
	deliver("different", id, false, good)
	deliver(src, id, true, good)
	deliver(src, strings.Repeat("b", 32), false, good)
	deliver(src, id, false, &protocol.SubnetOffer{Routes: []string{"0.0.0.0/0"}})
	if _, ok := phone.SubnetOffer(); ok {
		t.Fatal("unexpected offer")
	}
	deliver(src, id, false, good)
	got, ok := phone.SubnetOffer()
	if !ok || !slices.Equal(got, good.Routes) {
		t.Fatal("missing verified suggestion")
	}
	got[0] = "mutated"
	if routes, _ := phone.SubnetOffer(); !slices.Equal(routes, good.Routes) {
		t.Fatal("offer was not copied")
	}
	deliver(src, id, false, &protocol.SubnetOffer{Routes: []string{}})
	if routes, ok := phone.SubnetOffer(); !ok || len(routes) != 0 {
		t.Fatal("empty grant lost")
	}
	phone.clientConnectionID = strings.Repeat("c", 32)
	if _, ok := phone.SubnetOffer(); ok {
		t.Fatal("offer carried over to the next session")
	}
}
