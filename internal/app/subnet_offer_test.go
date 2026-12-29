package app

import (
	"slices"
	"testing"

	"github.com/Viper-Boss/nknguard/internal/config"
	"github.com/Viper-Boss/nknguard/pkg/mesh"
	"github.com/Viper-Boss/nknguard/pkg/wireguard"
)

func TestOfferUsesPairedAddressAndCurrentGrant(t *testing.T) {
	cfg := config.Default()
	cfg.Paths.StateDir = t.TempDir()
	n, err := OpenNode(cfg)
	if err != nil {
		t.Fatal(err)
	}
	network, _, err := n.CreateNetwork()
	if err != nil {
		t.Fatal(err)
	}
	m, err := n.State.LoadMembership()
	if err != nil {
		t.Fatal(err)
	}
	m.Members = []string{"phone"}
	m.MemberAddresses = map[string]string{"phone": "pinned"}
	if err := n.State.SaveMembership(m); err != nil {
		t.Fatal(err)
	}
	controller := mesh.New()
	controller.Config.NetworkID = network
	controller.ApproveDevice("phone")
	controller.RememberApprovedAddress("phone", "discovered")
	p := NewPairing(n, controller, nil)
	target := []string{"192.168.10.0/24"}
	p.gateway = &subnetGateway{active: true, overlay: cfg.OverlayPrefix(), routes: []string{target[0], "192.168.20.0/24"}, grants: []wireguard.SubnetGrant{
		{DeviceID: "phone", IP: "10.88.1.2", Key: "key", Routes: target},
		{DeviceID: "guest", IP: "10.88.1.3", Key: "other", Routes: []string{"192.168.20.0/24"}},
	}}
	for _, address := range []string{"", "discovered", "someone-else"} {
		if _, ok := p.provideSubnetRoutes("phone", address, "10.88.1.2", "key"); ok {
			t.Fatal("a discovery hint cannot replace a paired address")
		}
	}
	if got, ok := p.provideSubnetRoutes("phone", "pinned", "10.88.1.2", "key"); !ok || !slices.Equal(got, target) {
		t.Fatal("paired phone did not receive only its own route")
	}
	if got, _ := p.provideSubnetRoutes("phone", "pinned", "10.88.1.2", "other"); len(got) != 0 {
		t.Fatal("mismatched WireGuard identity")
	}
	m.Members = nil
	if err := n.State.SaveMembership(m); err != nil {
		t.Fatal(err)
	}
	if _, ok := p.provideSubnetRoutes("phone", "pinned", "10.88.1.2", "key"); ok {
		t.Fatal("member removed")
	}
}
