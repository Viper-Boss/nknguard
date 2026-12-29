package mesh

import (
	"testing"

	"github.com/Viper-Boss/nknguard/pkg/protocol"
)

func TestCredentialUpdateCapabilityRequiresPinnedApprovalClient(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*Controller)
		want   bool
	}{
		{"bound", func(*Controller) {}, true},
		{"not client", func(c *Controller) { c.Config.ClientDevice = false }, false},
		{"no approval", func(c *Controller) { c.Config.RequireApproval = false }, false},
		{"no recipient", func(c *Controller) { c.AcceptCredential = nil }, false},
		{"no owner", func(c *Controller) { c.CredentialOwner = "" }, false},
		{"no address", func(c *Controller) { c.CredentialAddress = "" }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := New()
			c.Config.ClientDevice, c.Config.RequireApproval = true, true
			c.AcceptCredential = func(string) error { return nil }
			c.CredentialOwner, c.CredentialAddress = "nas", "pinned"
			tc.change(c)
			if protocol.HasCapability(c.capabilities(), CapCredentialUpdateV1) != tc.want {
				t.Error("incorrect credential-update capability")
			}
		})
	}
}
