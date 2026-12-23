//go:build windows

package wireguard

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Viper-Boss/nknguard/pkg/identity"
)

func TestWindowsDownMustConfirmServiceRemoval(t *testing.T) {
	for _, denied := range []bool{false, true} {
		runner := &windowsRunner{installed: true}
		manager := &WindowsManager{runner: runner, name: "nknguard", dir: t.TempDir(), serviceExists: func(string) (bool, error) {
			if denied {
				return false, errors.New("access denied")
			}
			return true, nil
		}}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		err := manager.Down(ctx)
		cancel()
		if err == nil {
			t.Fatal("uninstall exit code accepted without service removal")
		}
	}
}

type windowsSubnetRunner struct {
	windowsRunner
	calls []string
}

func (r *windowsSubnetRunner) Run(ctx context.Context, name string, args ...string) (string, error) {
	if name != "netsh.exe" {
		return r.windowsRunner.Run(ctx, name, args...)
	}
	r.calls = append(r.calls, strings.Join(args, " "))
	return "", nil
}

func TestWindowsClientSubnetsPreferLANAndReconcileLeftovers(t *testing.T) {
	runner := &windowsSubnetRunner{}
	m := &WindowsManager{runner: runner, name: "nknguard", current: InterfaceConfig{Address: "10.88.12.2/16"}}
	overlay := netip.MustParsePrefix("10.88.0.0/16")
	home := netip.MustParsePrefix("192.168.120.0/24")
	other := netip.MustParsePrefix("192.168.122.0/24")
	device := netip.MustParsePrefix("192.168.120.15/32")
	desired := []string{home.String(), other.String(), device.String()}
	rows := []windowsSubnetRoute{
		{prefix: overlay, ifIndex: 17, direct: true, metric: 256},
		{prefix: home, ifIndex: 9, direct: true, metric: 256},
		{prefix: home, ifIndex: 17, direct: true, manual: true, metric: 0},
		{prefix: netip.MustParsePrefix("192.168.121.0/24"), ifIndex: 17, direct: true, manual: true, metric: 0},
		{prefix: netip.MustParsePrefix("192.168.121.255/32"), ifIndex: 17, direct: true, metric: 256},
		{prefix: other, ifIndex: 17, direct: true, manual: true, metric: 100},
		{prefix: other, ifIndex: 9, manual: true, metric: 0}, // via a gateway
	}
	check := func(wanted ...string) {
		t.Helper()
		if err := m.reconcileClientSubnets(t.Context(), overlay, desired, 17, rows); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(runner.calls, wanted) {
			t.Fatalf("route changes = %q, want %q", runner.calls, wanted)
		}
		runner.calls = nil
	}
	check(
		"interface ipv4 delete route prefix=192.168.120.0/24 interface=nknguard store=active",
		"interface ipv4 delete route prefix=192.168.121.0/24 interface=nknguard store=active",
		"interface ipv4 set route prefix=192.168.122.0/24 interface=nknguard metric=20880 store=active",
		"interface ipv4 add route prefix=192.168.120.15/32 interface=nknguard metric=20880 store=active",
	)
	rows = []windowsSubnetRoute{
		{prefix: device, ifIndex: 17, direct: true, manual: true, metric: 20880},
		{prefix: other, ifIndex: 17, direct: true, manual: true, metric: 20880},
	}
	check("interface ipv4 add route prefix=192.168.120.0/24 interface=nknguard metric=20880 store=active")
	rows = append(rows,
		windowsSubnetRoute{prefix: home, ifIndex: 17, direct: true, manual: true, metric: 20880},
		windowsSubnetRoute{prefix: home, ifIndex: 9, direct: true, metric: 256},
	)
	check("interface ipv4 delete route prefix=192.168.120.0/24 interface=nknguard store=active")
}

func TestWindowsDownWithoutToolsRequiresVerifiedAbsence(t *testing.T) {
	// No runner: any attempt to invoke tools would panic. Service absence
	// must still remove our private tunnel configuration.
	dir := t.TempDir()
	manager := &WindowsManager{name: "nknguard", dir: dir, serviceExists: func(string) (bool, error) { return false, nil }}
	if err := os.WriteFile(manager.confPath(), []byte("PrivateKey = sensitive"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := manager.Down(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(manager.confPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("private tunnel config remains: %v", err)
	}
}

type windowsRunner struct {
	installed    bool
	secured      bool
	confPath     string
	unreadyDumps int
}

func (r *windowsRunner) Look(name string) (string, error) { return name, nil }
func (r *windowsRunner) RunStdin(context.Context, string, string, ...string) (string, error) {
	return "", errors.New("unexpected stdin command")
}
func (r *windowsRunner) Run(_ context.Context, name string, args ...string) (string, error) {
	switch {
	case name == "sc.exe" && len(args) == 4 && args[0] == "config":
		return "", nil
	case name == "icacls":
		r.secured = true
		return "", nil
	case name == "wireguard" && len(args) == 2 && args[0] == "/installtunnelservice":
		if !r.secured {
			return "", errors.New("configuration written before ACL")
		}
		r.confPath = args[1]
		r.installed = true
		return "", nil
	case name == "wireguard" && len(args) == 2 && args[0] == "/uninstalltunnelservice":
		r.installed = false
		return "", nil
	case name == "wg" && len(args) == 3 && args[0] == "show" && args[2] == "dump":
		if !r.installed {
			return "", errors.New("not running")
		}
		if r.unreadyDumps > 0 {
			r.unreadyDumps--
			return "private\tpublic\t0\toff\n", nil
		}
		return "private\tpublic\t51820\toff\n", nil
	case name == "wg" && len(args) >= 2 && args[0] == "set":
		return "", nil
	}
	return "", errors.New("unexpected command")
}

func TestWindowsInterfaceWaitsForBoundUDPPort(t *testing.T) {
	dir := t.TempDir()
	runner := &windowsRunner{unreadyDumps: 2}
	manager := &WindowsManager{store: identity.NewKeystore(filepath.Join(dir, "keys")), runner: runner, name: "nknguard", dir: filepath.Join(dir, "tunnels")}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := manager.EnsureInterface(ctx, InterfaceConfig{Address: "10.88.12.2/16"}); err != nil {
		t.Fatal(err)
	}
	if runner.unreadyDumps != 0 {
		t.Fatal("interface was declared ready before its UDP socket was bound")
	}
	if got := manager.Status(ctx).ListenPort; got == 0 {
		t.Fatal("ready interface has no listen port")
	}
}

func TestWindowsManagerTunnelLifecycle(t *testing.T) {
	dir := t.TempDir()
	store := identity.NewKeystore(filepath.Join(dir, "keys"))
	runner := &windowsRunner{}
	manager := &WindowsManager{store: store, runner: runner, name: "nknguard", dir: filepath.Join(dir, "tunnels"), serviceExists: func(string) (bool, error) { return runner.installed, nil }}
	ctx := context.Background()
	if !validTunnelName("nknguard") || validTunnelName("../other") {
		t.Fatal("tunnel name validation failed")
	}
	if err := manager.EnsureInterface(ctx, InterfaceConfig{Name: "nknguard", Address: "10.88.12.2/16"}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(runner.confPath)
	if err != nil || !strings.Contains(string(raw), "Address = 10.88.12.2/16") ||
		!strings.Contains(string(raw), "PrivateKey = ") {
		t.Fatalf("tunnel configuration: %v", err)
	}
	if err := manager.AddPeer(ctx, PeerConfig{PublicKey: "peer", AllowedIPs: []string{"10.88.12.1/32"}}); err != nil {
		t.Fatal(err)
	}
	if err := manager.UpdateEndpoint(ctx, "peer", "127.0.0.1:4567"); err != nil {
		t.Fatal(err)
	}
	if err := manager.RemovePeer(ctx, "peer"); err != nil {
		t.Fatal(err)
	}
	if err := manager.Down(ctx); err != nil {
		t.Fatal(err)
	}
	if runner.installed {
		t.Fatal("tunnel service still installed")
	}
	if _, err := os.Stat(runner.confPath); !os.IsNotExist(err) {
		t.Fatal("private tunnel configuration was retained")
	}
}
