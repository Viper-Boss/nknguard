package mesh

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/Viper-Boss/nknguard/pkg/wireguard"
)

func TestClientSubnetsBelongOnlyToThePairedGateway(t *testing.T) {
	c := New()
	wg := &fakeWG{peers: make(map[string]wireguard.PeerConfig)}
	c.WireGuard = wg
	c.Config.OverlayCIDR = netip.MustParsePrefix("10.88.0.0/16")
	c.Config.ClientDevice = true
	c.Config.SubnetGateway = "gateway"
	c.Config.SubnetRoutes = []string{"192.168.120.0/24"}
	gateway := c.peerFor("gateway")
	gateway.record.WireGuardPublicKey = "key-a"
	gateway.record.VirtualIPs = []string{"10.88.1.1"}
	other := c.peerFor("other")
	other.record.WireGuardPublicKey = "key-b"
	other.record.VirtualIPs = []string{"10.88.1.2", "192.168.120.2"}
	c.ensureWireGuardPeer(t.Context(), gateway)
	c.ensureWireGuardPeer(t.Context(), other)
	if !slices.Equal(wg.peers["key-a"].AllowedIPs, []string{"10.88.1.1/32", "192.168.120.0/24"}) {
		t.Fatal("gateway did not receive confirmed routes")
	}
	if !slices.Equal(wg.peers["key-b"].AllowedIPs, []string{"10.88.1.2/32"}) {
		t.Fatal("ordinary peer received LAN routes")
	}
}
