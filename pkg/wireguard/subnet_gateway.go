package wireguard

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

var interfaceToken = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,15}$`)

func (m *LinuxManager) subnetChains() (string, string) {
	digest := sha256.Sum256([]byte(m.ifaceName))
	return fmt.Sprintf("NKG_F_%x", digest[:8]), fmt.Sprintf("NKG_N_%x", digest[:8])
}

type linkedRoute struct {
	Destination string `json:"dst"`
	Device      string `json:"dev"`
}

func (m *LinuxManager) subnetEgress(ctx context.Context, routes []string) ([]string, error) {
	out, err := m.runner.Run(ctx, "ip", "-j", "-4", "route", "show", "scope", "link")
	if err != nil {
		return nil, err
	}
	var links []linkedRoute
	if err := json.Unmarshal([]byte(out), &links); err != nil {
		return nil, err
	}
	devices := make([]string, 0, len(routes))
	for _, route := range routes {
		p := netip.MustParsePrefix(route)
		best := -1
		device := ""
		for _, link := range links {
			prefix, err := netip.ParsePrefix(link.Destination)
			if err != nil || !interfaceToken.MatchString(link.Device) || link.Device == m.ifaceName ||
				prefix.Bits() > p.Bits() || !prefix.Contains(p.Addr()) {
				continue
			}
			if prefix.Bits() == best && device != link.Device {
				device = ""
			}
			if prefix.Bits() > best {
				best = prefix.Bits()
				device = link.Device
			}
		}
		if device == "" {
			return nil, fmt.Errorf("NAS 没有直接连接到子网 %s，或有多个接口使用同一网段", route)
		}
		devices = append(devices, device)
	}
	return devices, nil
}

// SetSubnetPolicy allows authenticated tunnel clients to initiate traffic to
// selected on-link networks. Conntrack limits replies, and SNAT returns them
// through this host without a route on each LAN device.
func (m *LinuxManager) SetSubnetPolicy(ctx context.Context, overlay netip.Prefix, input []string, grants []SubnetGrant) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.isolated || !interfaceToken.MatchString(m.ifaceName) || !overlay.IsValid() {
		return errors.New("子网路由要求启用 NAS 转发隔离")
	}
	routes, err := ValidateSubnets(input, overlay)
	if err != nil {
		return err
	}
	if len(routes) == 0 {
		grants = nil
	}
	if len(routes) > 0 && (len(grants) == 0 || len(grants) > 64) {
		return errors.New("请选择 1 至 64 台已配对的设备")
	}
	var devices []string
	if len(routes) > 0 {
		out, err := m.runner.Run(ctx, "sysctl", "-n", "net.ipv4.ip_forward")
		if err != nil || strings.TrimSpace(out) != "1" {
			return errors.New("请先在 NAS 系统中开启 IPv4 转发（net.ipv4.ip_forward=1）")
		}
		if err := m.verifySubnetGrants(ctx, overlay, grants); err != nil {
			return err
		}
		devices, err = m.subnetEgress(ctx, routes)
		if err != nil {
			return err
		}
	}
	if err := m.replaceSubnetPolicy(ctx, grants, routes, devices); err != nil {
		return err
	}
	m.grants = append([]SubnetGrant(nil), grants...)
	return nil
}

func (m *LinuxManager) subnetChainExists(ctx context.Context, table, chain string) (bool, error) {
	_, err := m.runner.Run(ctx, "iptables", "-w", "3", "-t", table, "-S", chain)
	var exit interface{ ExitCode() int }
	if errors.As(err, &exit) && exit.ExitCode() == 1 {
		return false, nil
	}
	return err == nil, err
}

func (m *LinuxManager) clearSubnetPolicyLocked(ctx context.Context) error {
	if _, err := m.runner.Look("iptables"); err != nil && !m.isolated {
		return nil
	}
	if err := m.replaceSubnetPolicy(ctx, nil, nil, nil); err != nil {
		return err
	}
	m.grants = nil
	return nil
}

func (m *LinuxManager) replaceSubnetPolicy(ctx context.Context, grants []SubnetGrant, routes, devices []string) error {
	filter, nat := m.subnetChains()
	filterExists, err := m.subnetChainExists(ctx, "filter", filter)
	if err != nil {
		return err
	}
	natExists, err := m.subnetChainExists(ctx, "nat", nat)
	if err != nil {
		return err
	}
	if len(routes) == 0 && !filterExists && !natExists {
		return nil
	}
	applyFilter := func(install bool) error {
		var conf strings.Builder
		conf.WriteString("*filter\n")
		if filterExists {
			fmt.Fprintf(&conf, "-D FORWARD -i %s -j %s\n-D FORWARD -o %s -j %s\n-F %s\n-X %s\n", m.ifaceName, filter, m.ifaceName, filter, filter, filter)
		}
		if install {
			fmt.Fprintf(&conf, "-N %s\n-I FORWARD 1 -i %s -j %s\n-I FORWARD 1 -o %s -j %s\n", filter, m.ifaceName, filter, m.ifaceName, filter)
			for _, grant := range grants {
				overlay := grant.IP + "/32"
				for i, route := range routes {
					fmt.Fprintf(&conf, "-A %s -i %s -o %s -s %s -d %s -m conntrack --ctstate NEW,ESTABLISHED,RELATED --ctdir ORIGINAL -j ACCEPT\n", filter, m.ifaceName, devices[i], overlay, route)
					fmt.Fprintf(&conf, "-A %s -i %s -o %s -s %s -d %s -m conntrack --ctstate ESTABLISHED,RELATED --ctdir REPLY -j ACCEPT\n", filter, devices[i], m.ifaceName, route, overlay)
				}
			}
			fmt.Fprintf(&conf, "-A %s -j DROP\n", filter)
		}
		conf.WriteString("COMMIT\n")
		_, err := m.runner.RunStdin(ctx, conf.String(), "iptables-restore", "--wait", "3", "--noflush")
		return err
	}
	// Close the forwarding gate before changing NAT. If any operation
	// fails, the existing NAS-only policy still blocks forwarding.
	if filterExists {
		if err := applyFilter(false); err != nil {
			return err
		}
		filterExists = false
	}
	if natExists || len(routes) > 0 {
		var conf strings.Builder
		conf.WriteString("*nat\n")
		if natExists {
			fmt.Fprintf(&conf, "-D POSTROUTING -j %s\n-F %s\n-X %s\n", nat, nat, nat)
		}
		if len(routes) > 0 {
			fmt.Fprintf(&conf, "-N %s\n-I POSTROUTING 1 -j %s\n", nat, nat)
			for _, grant := range grants {
				overlay := grant.IP + "/32"
				for i, route := range routes {
					fmt.Fprintf(&conf, "-A %s -o %s -s %s -d %s -j MASQUERADE\n", nat, devices[i], overlay, route)
				}
			}
		}
		conf.WriteString("COMMIT\n")
		if _, err := m.runner.RunStdin(ctx, conf.String(), "iptables-restore", "--wait", "3", "--noflush"); err != nil {
			return err
		}
	}
	if len(routes) > 0 {
		return applyFilter(true)
	}
	return nil
}
