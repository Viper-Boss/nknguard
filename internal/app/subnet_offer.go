package app

import "slices"

// Use the persistent pairing pin, not a more recent discovery hint. If the
// gateway is busy, omit the optional payload without delaying the handshake.
func (p *Pairing) provideSubnetRoutes(id, source, virtualIP, wireguardKey string) ([]string, bool) {
	if source == "" || !p.mu.TryLock() {
		return nil, false
	}
	defer p.mu.Unlock()
	if p.gateway == nil || p.rotating {
		return nil, false
	}
	m, err := p.node.State.LoadMembership()
	if err != nil || !m.IsOwner || m.NetworkID != p.mesh.Config.NetworkID ||
		m.MemberAddresses[id] != source || !slices.Contains(m.Members, id) {
		return nil, false
	}
	return p.gateway.clientRoutes(id, virtualIP, wireguardKey)
}
