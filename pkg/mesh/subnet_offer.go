package mesh

import (
	"context"
	"slices"
	"time"

	"github.com/Viper-Boss/nknguard/pkg/discovery"
	"github.com/Viper-Boss/nknguard/pkg/protocol"
	"github.com/Viper-Boss/nknguard/pkg/signaling"
	"github.com/Viper-Boss/nknguard/pkg/wireguard"
)

type routeSuggestion struct {
	id       string
	sequence uint64
	routes   []string
}

// replyPeerInfo is called only after signature, proof, approval, ACL and
// connection-window verification. Never publish grants in a discovery record
// or pass them to a transport which may fall back to DHT signaling.
func (c *Controller) replyPeerInfo(ctx context.Context, env protocol.Envelope, peer discovery.PeerRecord, request, reply protocol.PeerInfo) error {
	source := signaling.Source(ctx)
	if c.ProvideSubnetRoutes != nil && c.Config.OwnerDevice && c.Config.RequireApproval && c.Membership != nil &&
		env.ToDeviceID == c.Device.DeviceID() && request.WantReply && request.WantSubnetRoutes &&
		len(request.ConnectionID) == 32 && request.ConnectUntil > time.Now().Unix() &&
		source != "" && source == peer.NKNAddress && len(peer.VirtualIPs) == 1 && peer.WireGuardPublicKey != "" {
		if routes, ok := c.ProvideSubnetRoutes(peer.DeviceID, source, peer.VirtualIPs[0], peer.WireGuardPublicKey); ok {
			if checked, err := wireguard.ValidateSubnets(routes, c.Config.OverlayCIDR); err == nil {
				c.mu.RLock()
				w := c.connections[peer.DeviceID]
				active := c.authorizedLocked(peer.DeviceID) && !w.closed && w.id == request.ConnectionID && time.Now().Before(w.until)
				c.mu.RUnlock()
				if !active {
					return nil
				}
				reply.SubnetOffer = &protocol.SubnetOffer{Routes: append([]string{}, checked...)}
				sealed, err := protocol.Seal(c.Device, c.Config.NetworkID, peer.DeviceID, protocol.TypePeerInfo, reply)
				if err != nil {
					return err
				}
				return c.Signaling.SendAddress(ctx, source, sealed)
			}
		}
	}
	return c.send(ctx, peer.DeviceID, protocol.TypePeerInfo, reply)
}

// receiveSubnetOffer only sees verified, admitted peer records. Recheck both
// identities and the current request: a valid answer from an older connection
// cannot populate the dialog of a different session.
func (c *Controller) receiveSubnetOffer(ctx context.Context, env protocol.Envelope, peer discovery.PeerRecord, info protocol.PeerInfo) {
	if !c.RequestSubnetRoutes || !c.Config.ClientDevice || !c.Config.RequireApproval || c.Membership == nil ||
		info.WantReply || info.SubnetOffer == nil || info.SubnetOffer.Routes == nil || len(info.ConnectionID) != 32 ||
		c.CredentialAddress == "" || env.ToDeviceID != c.Device.DeviceID() || env.FromDeviceID != c.CredentialOwner ||
		signaling.Source(ctx) != c.CredentialAddress || peer.NKNAddress != c.CredentialAddress {
		return
	}
	routes, err := wireguard.ValidateSubnets(info.SubnetOffer.Routes, c.Config.OverlayCIDR)
	if err != nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.clientConnectionID != info.ConnectionID || info.ConnectUntil != c.clientConnectUntil.Unix() || !time.Now().Before(c.clientConnectUntil) {
		return
	}
	if old := c.subnetOffer; old != nil && old.id == info.ConnectionID && old.sequence >= peer.Sequence {
		return
	}
	c.subnetOffer = &routeSuggestion{id: info.ConnectionID, sequence: peer.Sequence, routes: routes}
}

// SubnetOffer returns a copy of what the paired NAS reported at connection
// time. No routes change until explicitly saved and the VPN reconnects.
func (c *Controller) SubnetOffer() ([]string, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	current := c.subnetOffer
	if current == nil || current.id != c.clientConnectionID || c.connections[c.CredentialOwner].closed {
		return nil, false
	}
	return slices.Clone(current.routes), true
}
