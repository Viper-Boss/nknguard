package mobile

import (
	"testing"

	"github.com/Viper-Boss/nknguard/pkg/wireguard"
)

func TestReportedPrefixesRevealOverlaps(t *testing.T) {
	a := &Agent{}
	a.applyNetwork(networkArgs{LocalPrefixes: []string{"192.168.1.20/24", "10.88.3.4/32", "fd00::1/64", "garbage"}})
	if len(a.localPrefixes) != 1 || len(wireguard.SubnetConflicts([]string{"192.168.1.0/24"}, a.localPrefixes)) != 1 {
		t.Fatal(a.localPrefixes)
	}
	a.applyNetwork(networkArgs{}) // an older app does not report them
	if len(a.localPrefixes) != 1 {
		t.Fatal("absent list cleared the last report")
	}
	a.applyNetwork(networkArgs{LocalPrefixes: []string{}})
	if len(a.localPrefixes) != 0 {
		t.Fatal("no network, but prefixes kept")
	}
}
