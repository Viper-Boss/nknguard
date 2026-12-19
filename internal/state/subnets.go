package state

import (
	"errors"
	"github.com/Viper-Boss/nknguard/pkg/wireguard"
	"io/fs"
)

// Bind each saved policy to the paired network and its local identity.
type Subnets struct {
	Grants    []wireguard.SubnetGrant `json:"grants,omitempty"`
	NetworkID string                  `json:"network_id"`
	DeviceID  string                  `json:"device_id"`
	Routes    []string                `json:"routes"`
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
	return v, nil
}
func (s *Store) SaveGateway(v Subnets) error { return s.writeJSON("subnets.json", v) }
