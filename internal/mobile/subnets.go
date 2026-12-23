package mobile

import (
	"errors"

	"github.com/Viper-Boss/nknguard/pkg/wireguard"
)

func (a *Agent) loadSubnets(profile Profile) ([]string, error) {
	routes, err := a.store().LoadSubnets(profile.NetworkID, profile.NASID)
	if err != nil {
		return nil, err
	}
	return wireguard.ValidateSubnets(routes, OverlayCIDR)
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
		return map[string][]string{"routes": routes, "conflicts": wireguard.SubnetConflicts(routes, a.localPrefixes)}, err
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
	return map[string][]string{"routes": routes, "conflicts": wireguard.SubnetConflicts(routes, a.localPrefixes)}, nil
}
