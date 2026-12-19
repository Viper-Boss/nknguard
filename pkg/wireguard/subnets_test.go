package wireguard

import (
	"net/netip"
	"testing"
)

func TestSubnetValidationRejectsUnauthorizedRanges(t *testing.T) {
	overlay := netip.MustParsePrefix("10.88.0.0/16")
	for _, input := range []string{
		"0.0.0.0/0", "8.8.8.8/32", "fd00::/64", "192.168.1.2/24",
		"172.0.0.0/8", "10.88.12.0/24", "10.0.0.0/8", "192.168.0.0/16 192.168.1.1/32",
	} {
		if _, err := ValidateSubnets(SubnetFields(input), overlay); err == nil {
			t.Errorf("accepted %s", input)
		}
	}
	routes, err := ValidateSubnets(SubnetFields("192.168.120.0/24，172.16.1.15/32"), overlay)
	if err != nil || len(routes) != 2 || routes[0] != "172.16.1.15/32" {
		t.Fatalf("private routes: %v, %v", routes, err)
	}
}
