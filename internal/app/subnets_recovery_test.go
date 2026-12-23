package app

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"slices"
	"testing"

	"github.com/Viper-Boss/nknguard/internal/state"
	"github.com/Viper-Boss/nknguard/pkg/mesh"
	"github.com/Viper-Boss/nknguard/pkg/wireguard"
)

// flakyPolicy refuses to open while the LAN is down and always allows closing.
type flakyPolicy struct {
	down     bool
	stuck    bool
	open     []wireguard.SubnetGrant
	checkErr error
	repaired bool
}

func (p *flakyPolicy) SetSubnetPolicy(_ context.Context, _ netip.Prefix, routes []string, grants []wireguard.SubnetGrant) error {
	if p.stuck {
		return errors.New("firewall busy")
	}
	if len(routes) > 0 && p.down {
		return errors.New("no LAN")
	}
	p.open = grants
	return nil
}

func (p *flakyPolicy) MaintainForwarding(context.Context) (bool, error) {
	return p.repaired, p.checkErr
}

func newRecoveryGateway(t *testing.T, policy *flakyPolicy) *subnetGateway {
	t.Helper()
	store := state.New(t.TempDir())
	members := []string{"a", "b"}
	if err := store.SaveMembership(state.Membership{NetworkID: "n", DeviceID: "o", IsOwner: true, Members: members}); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveGateway(state.Subnets{NetworkID: "n", DeviceID: "o", Routes: []string{"192.168.120.0/24"}, Grants: []wireguard.SubnetGrant{
		{DeviceID: "a", IP: "10.88.1.2", Key: "one", Routes: []string{"192.168.120.0/24"}}, {DeviceID: "b", IP: "10.88.1.3", Key: "two", Routes: []string{"192.168.120.0/24"}},
	}}); err != nil {
		t.Fatal(err)
	}
	controller := mesh.New()
	controller.Config.Members = members
	logger, _ := NewLogger(io.Discard, "info")
	return &subnetGateway{policy: policy, network: "n", device: "o", store: store, logger: logger,
		controller: controller, overlay: netip.MustParsePrefix("10.88.0.0/16")}
}

func TestSubnetSharingOpensOnceTheLANAppears(t *testing.T) {
	p := &flakyPolicy{down: true}
	g := newRecoveryGateway(t, p)
	g.restore(t.Context())
	g.maintain(t.Context())
	if g.active || g.lastError == "" || g.failures != 2 {
		t.Fatalf("active=%v error=%q failures=%d", g.active, g.lastError, g.failures)
	}
	p.down = false
	g.maintain(t.Context())
	if !g.active || g.lastError != "" || g.failures != 0 || len(p.open) != 2 {
		t.Fatalf("not reopened: active=%v error=%q", g.active, g.lastError)
	}
}

func TestSubnetSharingClosesWhenItCannotBeVerified(t *testing.T) {
	p := &flakyPolicy{}
	g := newRecoveryGateway(t, p)
	g.restore(t.Context())
	p.checkErr, p.down = errors.New("LAN interface gone"), true
	g.maintain(t.Context())
	if g.active || g.lastError == "" {
		t.Fatal("still reported as active")
	}
	p.checkErr = nil
	g.maintain(t.Context())
	if g.active || len(p.open) != 0 {
		t.Fatal("forwarding stayed open while reported as off")
	}
	p.down = false
	g.maintain(t.Context())
	if !g.active || len(p.open) != 2 {
		t.Fatal("did not recover")
	}
}

func TestRevokingOneDeviceKeepsTheOthersWhileInactive(t *testing.T) {
	for _, wasActive := range []bool{false, true} {
		p := &flakyPolicy{down: !wasActive}
		g := newRecoveryGateway(t, p)
		g.restore(t.Context())
		p.down = true
		if err := g.remove(t.Context(), "b"); err != nil {
			t.Fatal(err)
		}
		saved, err := g.store.LoadGateway("n", "o")
		if err != nil || len(saved.Routes) != 1 || len(saved.Grants) != 1 || saved.Grants[0].DeviceID != "a" {
			t.Fatalf("wasActive=%v saved %+v, %v", wasActive, saved, err)
		}
		if g.active || len(p.open) != 0 {
			t.Fatal("revoked device may still be forwarded")
		}
		p.down = false
		g.maintain(t.Context())
		if !g.active || len(p.open) != 1 || p.open[0].DeviceID != "a" {
			t.Fatalf("reopened for %+v", p.open)
		}
		if err := g.remove(t.Context(), "a"); err != nil {
			t.Fatal(err)
		}
		if saved, _ := g.store.LoadGateway("n", "o"); g.active || len(saved.Routes) != 0 {
			t.Fatal("sharing survived its last device")
		}
	}
}

func TestRevocationFailsWhenForwardingCannotBeClosed(t *testing.T) {
	p := &flakyPolicy{}
	g := newRecoveryGateway(t, p)
	g.restore(t.Context())
	p.stuck = true
	if g.remove(t.Context(), "b") == nil {
		t.Fatal("claimed success with forwarding possibly open")
	}
}

func TestDisabledSharingIsNotRetried(t *testing.T) {
	p := &flakyPolicy{}
	g := newRecoveryGateway(t, p)
	g.restore(t.Context())
	if err := g.save(t.Context(), nil, nil); err != nil {
		t.Fatal(err)
	}
	g.maintain(t.Context())
	if g.active || g.failures != 0 || len(p.open) != 0 {
		t.Fatal("disabled sharing came back")
	}
}

func TestDevicesReceiveTheirOwnRoutes(t *testing.T) {
	p := &flakyPolicy{}
	g := newRecoveryGateway(t, p)
	g.restore(t.Context())
	lan, printer := "192.168.120.0/24", "192.168.120.15/32"
	pick := func(routes ...string) *[]string { return &routes }
	shared := []string{lan, printer}
	for name, access := range map[string][]subnetAccess{
		"nothing chosen": {{Device: "a", Routes: pick()}},
		"not shared":     {{Device: "a", Routes: pick("192.168.1.0/24")}},
	} {
		if g.save(t.Context(), shared, access) == nil {
			t.Fatal("accepted", name)
		}
	}
	if err := g.save(t.Context(), shared, []subnetAccess{{Device: "a", Routes: pick(printer, printer)}, {Device: "b"}}); err != nil {
		t.Fatal(err)
	}
	check := func(id string, want ...string) {
		t.Helper()
		for _, grant := range p.open {
			if grant.DeviceID == id && slices.Equal(grant.Routes, want) {
				return
			}
		}
		t.Fatalf("%s should have %v: %+v", id, want, p.open)
	}
	check("a", printer)
	check("b", lan, printer)
	// The choice survives a restart, and removing b leaves a's alone.
	g.restore(t.Context())
	check("a", printer)
	if err := g.remove(t.Context(), "b"); err != nil {
		t.Fatal(err)
	}
	if len(p.open) != 1 {
		t.Fatal(p.open)
	}
	check("a", printer)
}
