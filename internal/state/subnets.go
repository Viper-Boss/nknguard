package state

import (
	"errors"
	"github.com/Viper-Boss/nknguard/pkg/wireguard"
	"io/fs"
	"slices"
)

// Bind each saved policy to the paired network and its local identity.
type Subnets struct {
	Grants    []wireguard.SubnetGrant `json:"grants,omitempty"`
	NetworkID string                  `json:"network_id"`
	DeviceID  string                  `json:"device_id"`
	Routes    []string                `json:"routes"`
	// DeviceGrants replaces Grants on disk when devices have different routes.
	// Releases before 0.2.25 would open every route to each entry of Grants;
	// finding none there, they pause the sharing instead.
	DeviceGrants []wireguard.SubnetGrant `json:"device_grants,omitempty"`
}

func (s *Store) LoadSubnets(networkID, deviceID string) ([]string, error) {
	var policy Subnets
	err := s.readJSON("subnets.json", &policy)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if policy.NetworkID != networkID || policy.DeviceID != deviceID {
		return nil, nil
	}
	return policy.Routes, nil
}

func (s *Store) SaveSubnets(networkID, deviceID string, routes []string) error {
	return s.writeJSON("subnets.json", Subnets{NetworkID: networkID, DeviceID: deviceID, Routes: routes})
}

func (s *Store) LoadGateway(network, device string) (Subnets, error) {
	var v Subnets
	err := s.readJSON("subnets.json", &v)
	if errors.Is(err, fs.ErrNotExist) {
		return Subnets{}, nil
	}
	if err != nil {
		return Subnets{}, err
	}
	if v.NetworkID != network || v.DeviceID != device {
		return Subnets{}, nil
	}
	if len(v.DeviceGrants) > 0 {
		v.Grants, v.DeviceGrants = v.DeviceGrants, nil
		return v, nil
	}
	// The older form: every device may reach every route.
	for i := range v.Grants {
		v.Grants[i].Routes = slices.Clone(v.Routes)
	}
	return v, nil
}

// SaveGateway keeps the older form while it expresses the policy exactly.
func (s *Store) SaveGateway(v Subnets) error {
	grants := slices.Clone(v.Grants)
	v.DeviceGrants = nil
	for _, grant := range grants {
		if len(grant.Routes) != len(v.Routes) {
			v.Grants, v.DeviceGrants = nil, grants
			return s.writeJSON("subnets.json", v)
		}
	}
	for i := range grants {
		grants[i].Routes = nil
	}
	v.Grants = grants
	return s.writeJSON("subnets.json", v)
}
