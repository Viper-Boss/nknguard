package app

import (
	"context"
	"github.com/Viper-Boss/nknguard/internal/config"
	"github.com/Viper-Boss/nknguard/internal/state"
	"github.com/Viper-Boss/nknguard/pkg/mesh"
	"github.com/Viper-Boss/nknguard/pkg/protocol"
	"github.com/Viper-Boss/nknguard/pkg/signaling"
	"github.com/Viper-Boss/nknguard/pkg/wireguard"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestOwnerCredentialRotationAndRevocation(t *testing.T) {
	cfg := config.Default()
	cfg.Paths.StateDir = t.TempDir()
	n, err := OpenNode(cfg)
	if err != nil {
		t.Fatal(err)
	}
	network, old, err := n.CreateNetwork()
	if err != nil {
		t.Fatal(err)
	}
	m, _ := n.State.LoadMembership()
	m.Members = []string{"client"}
	m.MemberAddresses = map[string]string{"client": "client"}
	if err = n.State.SaveMembership(m); err != nil {
		t.Fatal(err)
	}
	c := mesh.New()
	c.Config = mesh.Config{OwnerDevice: true, NetworkID: network, RequireApproval: true, Members: m.Members}
	c.Device = n.Device
	bus := signaling.NewSwitch()
	wire := bus.Attach("nas")
	client := bus.Attach("client")
	p := NewPairing(n, c, wire)
	if _, err := p.NewInvite(); err != nil {
		t.Fatal(err)
	}
	if err = n.SetDashboardPassword("sample-local-password"); err != nil {
		t.Fatal(err)
	}
	logger, _ := NewLogger(io.Discard, "info")
	stopped := false
	d := &Daemon{Node: n, Pairing: p, Logger: logger, down: func() { stopped = true }}
	handler := d.rotateHandler(newLoginThrottle())
	preview, _, err := p.rotationSnapshotLocked()
	if err != nil || preview.Revision == "" {
		t.Fatal("missing rotation preview")
	}
	rotate := func(origin, password string) int {
		r := httptest.NewRequest(http.MethodPost, "http://localhost/api/admin/rotate", strings.NewReader(`{"current":"`+password+`","revision":"`+preview.Revision+`"}`))
		r.Header.Set("Origin", origin)
		r.Header.Set("X-NKNGuard-UI", "1")
		w := httptest.NewRecorder()
		handler(w, r)
		return w.Code
	}
	if rotate("http://other", "sample-local-password") != 403 || rotate("http://localhost", "bad") != 403 || stopped {
		t.Fatal("rotation without authorization")
	}
	if rotate("http://localhost", "sample-local-password") != 204 || !stopped || !d.reload.Load() {
		t.Fatal("missing reload")
	}
	if id, _ := p.InviteState(); id != "" {
		t.Fatal("invite survived")
	}
	secret, _ := n.JoinSecret()
	if secret == old || secret == "" {
		t.Fatal("unchanged secret")
	}
	p = NewPairing(n, c, wire)
	nonce := strings.Repeat("c", 32)
	if p.refreshCredential(t.Context(), "client", "other", nonce) == nil {
		t.Fatal("unpinned address")
	}
	if err = p.refreshCredential(t.Context(), "client", "client", nonce); err != nil {
		t.Fatal(err)
	}
	select {
	case msg := <-client.Receive():
		var update protocol.CredentialUpdate
		if msg.Envelope.DecodePayload(&update) != nil || update.Secret != secret || update.ConnectionID != nonce {
			t.Fatal("wrong response")
		}
	case <-time.After(time.Second):
		t.Fatal("no response")
	}
	if err = p.Revoke(t.Context(), "client"); err != nil {
		t.Fatal(err)
	}
	if p.refreshCredential(t.Context(), "client", "client", nonce) == nil {
		t.Fatal("revoked client refreshed")
	}
}

type grantPolicy struct{ grants []wireguard.SubnetGrant }

func (p *grantPolicy) SetSubnetPolicy(_ context.Context, _ netip.Prefix, _ []string, g []wireguard.SubnetGrant) error {
	p.grants = g
	return nil
}
func TestSubnetGrantLifecycle(t *testing.T) {
	st := state.New(t.TempDir())
	m := state.Membership{NetworkID: "network", DeviceID: "owner", IsOwner: true, Members: []string{"client", "other"}}
	if err := st.SaveMembership(m); err != nil {
		t.Fatal(err)
	}
	routes := []string{"192.168.100.0/24"}
	if err := st.SaveSubnets("network", "owner", routes); err != nil {
		t.Fatal(err)
	}
	logger, _ := NewLogger(io.Discard, "info")
	p := &grantPolicy{}
	c := mesh.New()
	c.Config.Members = m.Members
	g := &subnetGateway{policy: p, network: "network", device: "owner", store: st, logger: logger, controller: c, overlay: netip.MustParsePrefix("10.88.0.0/16")}
	g.restore(t.Context())
	if g.active || g.lastError == "" {
		t.Fatal("legacy policy opened")
	}
	g.grants = []wireguard.SubnetGrant{{DeviceID: "client", IP: "10.88.1.2", Key: "key"}}
	all := func(ids ...string) (out []subnetAccess) {
		for _, id := range ids {
			out = append(out, subnetAccess{Device: id})
		}
		return out
	}
	for _, v := range [][]subnetAccess{nil, all("other"), all("unknown"), all("client", "client")} {
		if g.save(t.Context(), routes, v) == nil {
			t.Fatal("unapproved grant")
		}
	}
	if err := g.save(t.Context(), routes, all("client")); err != nil {
		t.Fatal(err)
	}
	if !g.active || len(p.grants) != 1 {
		t.Fatal("no grant")
	}
	if err := g.remove(t.Context(), "client"); err != nil {
		t.Fatal(err)
	}
	g.restore(t.Context())
	if g.active || len(p.grants) != 0 {
		t.Fatal("revoked grant survived")
	}
}
