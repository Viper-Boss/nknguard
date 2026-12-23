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

func TestSharedSubnetsMayBeNested(t *testing.T) {
	overlay := netip.MustParsePrefix("10.88.0.0/16")
	if _, err := ValidateSharedSubnets([]string{"192.168.1.0/24", "192.168.1.15/32"}, overlay); err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]string{{"192.168.1.0/24", "192.168.1.0/24"}, {"10.88.1.0/24"}, {"8.8.8.8/32"}} {
		if _, err := ValidateSharedSubnets(bad, overlay); err == nil {
			t.Fatalf("accepted %v", bad)
		}
	}
}

func TestGrantsNeedAnExplicitSharedRoute(t *testing.T) {
	shared := []string{"192.168.1.0/24"}
	for _, routes := range [][]string{nil, {"192.168.2.0/24"}, {"192.168.1.0/24", "192.168.1.0/24"}} {
		if checkGrantRoutes([]SubnetGrant{{DeviceID: "a", Routes: routes}}, shared) == nil {
			t.Fatalf("accepted %v", routes)
		}
	}
	if err := checkGrantRoutes([]SubnetGrant{{DeviceID: "a", Routes: shared}}, shared); err != nil {
		t.Fatal(err)
	}
}

func TestSubnetConflicts(t *testing.T) {
	local := []netip.Prefix{netip.MustParsePrefix("192.168.1.50/24")}
	for route, want := range map[string]int{
		"192.168.1.0/24":  1,
		"192.168.0.0/16":  1,
		"192.168.1.64/26": 1,
		"192.168.2.0/24":  0,
		"192.168.1.15/32": 0, // the recommended way around an overlap
		"192.168.1.50/32": 1, // but not for our own address
	} {
		if got := SubnetConflicts([]string{route}, local); len(got) != want {
			t.Errorf("%s: %v", route, got)
		}
	}
}
