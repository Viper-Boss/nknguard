package wireguard

import "testing"

func TestSubnetSourcePinnedToDeviceAndKey(t *testing.T) {
	pins := []SubnetGrant{{DeviceID: "a", Key: "one", IP: "10.88.0.2"}}
	p := PeerConfig{DeviceID: "a", PublicKey: "one", AllowedIPs: []string{"10.88.0.2/32"}}
	if err := checkSubnetPeer(p, pins); err != nil {
		t.Fatal(err)
	}
	for _, other := range []PeerConfig{
		{DeviceID: "b", PublicKey: "two", AllowedIPs: p.AllowedIPs},
		{DeviceID: "b", PublicKey: "one", AllowedIPs: p.AllowedIPs},
		{DeviceID: "a", PublicKey: "two", AllowedIPs: p.AllowedIPs},
		{DeviceID: "b", PublicKey: "two", AllowedIPs: []string{"10.88.0.0/16"}},
		{DeviceID: "a", PublicKey: "one", AllowedIPs: []string{"10.88.0.3/32"}},
	} {
		if checkSubnetPeer(other, pins) == nil {
			t.Fatalf("accepted %v", other)
		}
	}
}
