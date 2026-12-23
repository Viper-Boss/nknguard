package wireguard

import (
	"net/netip"
	"os"
	"strings"
	"testing"
)

// The integration test orchestrator enters an isolated network namespace
// with a WireGuard client and a separate LAN host before running this test.
func TestLiveSubnetGatewayPolicy(t *testing.T) {
	mode := os.Getenv("NKG_SUBNET_TEST_POLICY")
	if mode == "" {
		t.Skip("requires an isolated network test")
	}
	production := os.Getenv("NKG_SUBNET_TEST_HOST_NET")
	here, err := os.Readlink("/proc/self/ns/net")
	if err != nil || production == "" || here == production {
		t.Fatal("requires its own network namespace")
	}
	manager := NewLinuxManager(nil, "nkgtest")
	switch mode {
	case "enable", "widen":
		if mode == "enable" {
			if err := manager.SetNASOnlyPolicy(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		manager.isolated = true
		lan, host := "192.168.177.0/24", "192.168.177.2/32"
		mine := []string{host}
		if mode == "widen" {
			mine = []string{lan}
		}
		// Another device holds the whole network throughout.
		grants := []SubnetGrant{
			{DeviceID: "lab", IP: "10.88.1.2", Key: os.Getenv("NKG_TEST_CLIENT_KEY"), Routes: mine},
			{DeviceID: "other", IP: "10.88.1.3", Key: strings.Repeat("A", 43) + "=", Routes: []string{lan}},
		}
		if err := manager.SetSubnetPolicy(t.Context(), netip.MustParsePrefix("10.88.0.0/16"), []string{lan, host}, grants); err != nil {
			t.Fatal(err)
		}
	case "count":
		manager.grants = []SubnetGrant{{DeviceID: "lab", IP: "10.88.1.2"}}
		counts, err := manager.SubnetCounters(t.Context())
		if err != nil || counts["lab 192.168.177.2"] == 0 {
			t.Fatalf("access counters %v, %v", counts, err)
		}
	case "disable":
		if err := manager.SetNASOnlyPolicy(t.Context()); err != nil {
			t.Fatal(err)
		}
	case "cleanup":
		if err := manager.Down(t.Context()); err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatal("unknown test action")
	}
}
