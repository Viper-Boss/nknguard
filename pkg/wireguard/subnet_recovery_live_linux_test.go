package wireguard

import (
	"context"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// These tests change real firewall rules and routes. scripts/test-subnets.sh
// runs each of them in a network namespace of its own.
func requireIsolatedNet(t *testing.T) {
	t.Helper()
	host := os.Getenv("NKG_SUBNET_TEST_HOST_NET")
	if host == "" {
		t.Skip("run scripts/test-subnets.sh")
	}
	if here, err := os.Readlink("/proc/self/ns/net"); err != nil || here == host {
		t.Fatal("requires its own network namespace")
	}
}

func shell(t *testing.T, script string) string {
	t.Helper()
	out, err := exec.Command("sh", "-ec", script).CombinedOutput()
	if err != nil {
		t.Fatalf("%s: %v: %s", script, err, out)
	}
	return string(out)
}

// noTunnelRunner answers for the wg tool, so a veth pair can stand in for the
// tunnel. iptables, ip and sysctl are real.
type noTunnelRunner struct{ ExecRunner }

func (r noTunnelRunner) Run(ctx context.Context, name string, args ...string) (string, error) {
	if name == "wg" {
		return "", nil
	}
	return r.ExecRunner.Run(ctx, name, args...)
}

func TestLiveForwardingRepair(t *testing.T) {
	requireIsolatedNet(t)
	shell(t, `sysctl -qw net.ipv4.ip_forward=1
		ip link add nkgfix type veth peer name nkgpeer
		ip link add lan0 type veth peer name lanpeer
		ip link add lan1 type veth peer name lan1peer
		for i in nkgfix nkgpeer lan0 lanpeer lan1 lan1peer; do ip link set $i up; done
		ip addr add 192.168.120.10/24 dev lan0`)
	m := NewLinuxManagerWithRunner(nil, "nkgfix", noTunnelRunner{})
	ctx := t.Context()
	if err := m.SetNASOnlyPolicy(ctx); err != nil {
		t.Fatal(err)
	}
	grants := []SubnetGrant{{DeviceID: "a", IP: "10.88.1.2", Key: strings.Repeat("A", 43) + "=", Routes: []string{"192.168.120.0/24"}}}
	open := func() {
		t.Helper()
		if err := m.SetSubnetPolicy(ctx, netip.MustParsePrefix("10.88.0.0/16"), []string{"192.168.120.0/24"}, grants); err != nil {
			t.Fatal(err)
		}
	}
	snapshot := func() string {
		return shell(t, "iptables -S; iptables -t nat -S; ip6tables -S")
	}
	open()
	want := snapshot()
	maintain := func(expectRepair bool) {
		t.Helper()
		repaired, err := m.MaintainForwarding(ctx)
		if err != nil || repaired != expectRepair {
			t.Fatalf("repaired=%v, want %v; err=%v\n%s", repaired, expectRepair, err, snapshot())
		}
	}
	maintain(false)
	filter, nat := m.subnetChains()
	for name, damage := range map[string]string{
		"flush forward":     "iptables -F FORWARD",
		"flush everything":  "iptables -F; iptables -X; iptables -t nat -F; iptables -t nat -X; ip6tables -F",
		"flush our chain":   "iptables -F " + filter,
		"flush nat chain":   "iptables -t nat -F " + nat,
		"drop one jump":     "iptables -D FORWARD -i nkgfix -j " + filter,
		"drop nat jump":     "iptables -t nat -D POSTROUTING -j " + nat,
		"drop v6 isolation": "ip6tables -F FORWARD",
		"extra accept":      "iptables -I " + filter + " 1 -j ACCEPT",
	} {
		t.Run(name, func(t *testing.T) {
			shell(t, damage)
			maintain(true)
			if got := snapshot(); got != want {
				t.Fatalf("got\n%s\nwant\n%s", got, want)
			}
			maintain(false)
		})
	}
	t.Run("save after flush", func(t *testing.T) {
		shell(t, "iptables -F FORWARD; iptables -t nat -F POSTROUTING")
		open()
		maintain(false)
	})
	t.Run("close after flush", func(t *testing.T) {
		shell(t, "iptables -F FORWARD")
		if err := m.SetSubnetPolicy(ctx, netip.MustParsePrefix("10.88.0.0/16"), nil, nil); err != nil {
			t.Fatal(err)
		}
		if rules := shell(t, "iptables -S"); strings.Count(rules, "nas-only") != 2 || strings.Contains(rules, filter) {
			t.Fatal("closing left forwarding open", rules)
		}
		open()
	})
	t.Run("unrelated rules are left alone", func(t *testing.T) {
		shell(t, "iptables -I FORWARD 1 -i other0 -j ACCEPT")
		maintain(false)
	})
	t.Run("LAN moves to another interface", func(t *testing.T) {
		shell(t, "ip addr del 192.168.120.10/24 dev lan0")
		if _, err := m.MaintainForwarding(ctx); err == nil {
			t.Fatal("missing LAN not reported")
		}
		shell(t, "ip addr add 192.168.120.10/24 dev lan1")
		maintain(true)
		if rules := snapshot(); !strings.Contains(rules, "-o lan1 ") || strings.Contains(rules, "-o lan0 ") {
			t.Fatal(rules)
		}
	})
}

func TestLiveClientRoutesYieldToTheLAN(t *testing.T) {
	requireIsolatedNet(t)
	shell(t, `ip link add nkgfix type veth peer name nkgpeer
		ip link add lan0 type veth peer name lanpeer
		for i in nkgfix nkgpeer lan0 lanpeer; do ip link set $i up; done
		ip addr add 10.88.1.2/16 dev nkgfix
		ip addr add 192.168.120.50/24 dev lan0
		ip route add 192.168.99.0/24 dev nkgfix`) // left by an older version
	m := NewLinuxManagerWithRunner(nil, "nkgfix", noTunnelRunner{})
	via := func(address, device string) {
		t.Helper()
		if out := shell(t, "ip route get "+address); !strings.Contains(out, "dev "+device+" ") {
			t.Fatalf("%s should use %s: %s", address, device, out)
		}
	}
	// Twice: the interface may have survived a killed daemon.
	for range 2 {
		if err := m.SetClientSubnets(t.Context(), []string{"192.168.120.0/24", "192.168.120.15/32", "192.168.121.0/24"}); err != nil {
			t.Fatal(err)
		}
	}
	via("192.168.120.7", "lan0")
	via("192.168.120.15", "nkgfix")
	via("192.168.121.7", "nkgfix")
	via("10.88.1.1", "nkgfix")
	if routes := shell(t, "ip route"); strings.Contains(routes, "192.168.99.0") {
		t.Fatal("stale route kept", routes)
	}
	shell(t, "ip addr del 192.168.120.50/24 dev lan0") // leaving home
	via("192.168.120.7", "nkgfix")
	shell(t, "ip addr add 192.168.120.50/24 dev lan0") // and back
	via("192.168.120.7", "lan0")
	if err := m.SetClientSubnets(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	if routes := shell(t, "ip route show dev nkgfix"); strings.Contains(routes, "192.168.") {
		t.Fatal("routes not cleared", routes)
	}
}
