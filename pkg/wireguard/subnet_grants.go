package wireguard

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// WireGuard enforces each packet's source using the AllowedIPs of its key.
// Keep each permitted /32 exclusive, including across a daemon restart.
type SubnetGrant struct {
	DeviceID string `json:"device_id"`
	IP       string `json:"ip"`
	Key      string `json:"key"`
	// Routes are the shared networks this device may reach.
	Routes []string `json:"routes,omitempty"`
}

func checkSubnetPeer(p PeerConfig, grants []SubnetGrant) error {
	for _, g := range grants {
		pinned := g.Key == p.PublicKey
		if p.DeviceID != "" && pinned != (p.DeviceID == g.DeviceID) {
			return errors.New("设备密钥变更，请先撤销原有子网权限")
		}
		if pinned && (len(p.AllowedIPs) != 1 || p.AllowedIPs[0] != g.IP+"/32") {
			return errors.New("设备隧道地址已变化，请重新授权")
		}
		for _, value := range p.AllowedIPs {
			prefix, err := netip.ParsePrefix(value)
			if err != nil || (!pinned && prefix.Contains(netip.MustParseAddr(g.IP))) {
				return errors.New("子网授权地址冲突")
			}
		}
	}
	return nil
}

// checkGrantRoutes requires an explicit choice for every device: an empty list
// must never be read as "everything".
func checkGrantRoutes(grants []SubnetGrant, routes []string) error {
	for _, g := range grants {
		if len(g.Routes) == 0 {
			return errors.New("请为每台获准的设备选择网段")
		}
		for i, route := range g.Routes {
			if !slices.Contains(routes, route) || slices.Contains(g.Routes[:i], route) {
				return fmt.Errorf("设备授权的网段 %s 不在共享范围内或重复", route)
			}
		}
	}
	return nil
}

func (m *LinuxManager) verifySubnetGrants(ctx context.Context, overlay netip.Prefix, grants []SubnetGrant) error {
	for i, g := range grants {
		ip, err := netip.ParseAddr(g.IP)
		key, e := base64.StdEncoding.DecodeString(g.Key)
		if err != nil || !ip.Is4() || !overlay.Contains(ip) || ip.String() != g.IP || e != nil || len(key) != 32 || base64.StdEncoding.EncodeToString(key) != g.Key || g.DeviceID == "" {
			return errors.New("无效的子网授权")
		}
		for _, other := range grants[:i] {
			if g.DeviceID == other.DeviceID || g.IP == other.IP || g.Key == other.Key {
				return errors.New("设备、隧道地址或密钥重复")
			}
		}
	}
	for _, p := range m.current.Peers {
		if err := checkSubnetPeer(p, grants); err != nil {
			return err
		}
	}
	raw, err := m.runner.Run(ctx, "wg", "show", m.ifaceName, "allowed-ips")
	if err != nil {
		return err
	}
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if len(fields) < 2 {
			return errors.New("无法核对隧道地址")
		}
		if fields[1] == "(none)" {
			continue
		}
		if err := checkSubnetPeer(PeerConfig{PublicKey: fields[0], AllowedIPs: fields[1:]}, grants); err != nil {
			return err
		}
	}
	return nil
}

// SubnetCounters reports outbound accepted packets without logging contents.
func (m *LinuxManager) SubnetCounters(ctx context.Context) (map[string]uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	filter, _ := m.subnetChains()
	out, err := m.runner.Run(ctx, "iptables", "-w", "3", "-t", "filter", "-L", filter, "-v", "-x", "-n")
	if err != nil {
		return nil, err
	}
	totals := map[string]uint64{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 9 || f[2] != "ACCEPT" || f[5] != m.ifaceName {
			continue
		}
		n, e := strconv.ParseUint(f[0], 10, 64)
		if e != nil {
			continue
		}
		for _, g := range m.grants {
			if strings.TrimSuffix(f[7], "/32") == g.IP {
				totals[g.DeviceID+" "+f[8]] += n
			}
		}
	}
	return totals, nil
}
