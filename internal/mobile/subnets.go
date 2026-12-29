package mobile

import (
	"errors"
	"net/netip"
	"slices"

	"github.com/Viper-Boss/nknguard/pkg/wireguard"
)

// RoutePlan describes the routes actually installed by VpnService, not a
// change to the user's saved routes or the NAS's access policy.
type RoutePlan struct {
	TunnelSubnets []string `json:"tunnel_subnets"`
	LocalSubnets  []string `json:"local_subnets,omitempty"`
}

// Only an equal on-link network wins. A deliberately narrower route (such as
// a single remote printer) still uses the tunnel, except for the phone itself.
func planRoutes(routes []string, local []netip.Prefix) RoutePlan {
	plan := RoutePlan{TunnelSubnets: make([]string, 0, len(routes))}
next:
	for _, route := range routes {
		p, err := netip.ParsePrefix(route)
		if err != nil {
			continue
		}
		for _, link := range local {
			if p == link.Masked() || (p.IsSingleIP() && p.Addr() == link.Addr()) {
				plan.LocalSubnets = append(plan.LocalSubnets, route)
				continue next
			}
		}
		plan.TunnelSubnets = append(plan.TunnelSubnets, route)
	}
	return plan
}

func subnetResponse(routes []string, local []netip.Prefix) map[string][]string {
	plan := planRoutes(routes, local)
	return map[string][]string{
		"routes": routes, "local_subnets": plan.LocalSubnets,
		"conflicts": wireguard.SubnetConflicts(plan.TunnelSubnets, local),
	}
}

func (a *Agent) loadSubnets(profile Profile) ([]string, error) {
	routes, err := a.store().LoadSubnets(profile.NetworkID, profile.NASID)
	if err != nil {
		return nil, err
	}
	return wireguard.ValidateSubnets(routes, OverlayCIDR)
}

type saveOfferArgs struct {
	NASID    string   `json:"nas_id"`
	Offered  []string `json:"offered"`
	Previous []string `json:"previous"`
	Selected []string `json:"selected"`
}

// Save the reviewed selection for the *next* connection. Never change an
// active peer's AllowedIPs or the installed VPN routes under a running app.
func (a *Agent) saveSubnetOffer(args saveOfferArgs) (any, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.session
	stale := errors.New("连接或 NAS 授权已变化，请重新查看")
	if s == nil || s.ctx.Err() != nil || args.NASID != s.profile.NASID || args.Offered == nil || args.Selected == nil {
		return nil, stale
	}
	profile, err := a.pairedProfile()
	if err != nil || profile.NASID != s.profile.NASID || profile.NetworkID != s.profile.NetworkID {
		return nil, stale
	}
	s.mu.Lock()
	controller, revoked := s.controller, s.revoked
	s.mu.Unlock()
	if controller == nil || revoked {
		return nil, stale
	}
	current, err := a.loadSubnets(profile)
	if err != nil || !slices.Equal(current, args.Previous) {
		return nil, stale
	}
	offered, ok := controller.SubnetOffer()
	if !ok || !slices.Equal(offered, args.Offered) {
		return nil, stale
	}
	selected, err := wireguard.ValidateSubnets(args.Selected, OverlayCIDR)
	if err != nil {
		return nil, err
	}
	for _, network := range selected {
		if !slices.Contains(offered, network) {
			return nil, errors.New("请选择 NAS 提供的网段")
		}
	}
	if err := a.store().SaveSubnets(profile.NetworkID, profile.NASID, selected); err != nil {
		return nil, err
	}
	return subnetResponse(selected, a.localPrefixes), nil
}

func (a *Agent) subnetSettings(input *string) (any, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	profile, err := a.pairedProfile()
	if err != nil {
		return nil, err
	}
	if input == nil {
		routes, err := a.loadSubnets(profile)
		return subnetResponse(routes, a.localPrefixes), err
	}
	if a.session != nil {
		return nil, errors.New("请先断开 VPN，再修改子网范围")
	}
	routes, err := wireguard.ValidateSubnets(wireguard.SubnetFields(*input), OverlayCIDR)
	if err != nil {
		return nil, err
	}
	if err := a.store().SaveSubnets(profile.NetworkID, profile.NASID, routes); err != nil {
		return nil, err
	}
	return subnetResponse(routes, a.localPrefixes), nil
}
