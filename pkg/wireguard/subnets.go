package wireguard

import (
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
)

const MaxSubnets = 8

// ValidateSubnets restricts routes to private IPv4 destinations outside the
// overlay. A narrow prefix or a single host can be shared.
func ValidateSubnets(values []string, overlay netip.Prefix) ([]string, error) {
	return validateSubnets(values, overlay, false)
}

// ValidateSharedSubnets checks what a NAS offers. Ranges may be nested there,
// so that one device gets a whole network and another a single host in it.
func ValidateSharedSubnets(values []string, overlay netip.Prefix) ([]string, error) {
	return validateSubnets(values, overlay, true)
}

func validateSubnets(values []string, overlay netip.Prefix, nested bool) ([]string, error) {
	if len(values) > MaxSubnets {
		return nil, fmt.Errorf("最多可设置 %d 个子网", MaxSubnets)
	}
	private := []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
	}
	var routes []string
	var validated []netip.Prefix
	for _, value := range values {
		p, err := netip.ParsePrefix(strings.TrimSpace(value))
		if err != nil || !p.Addr().Is4() || p != p.Masked() {
			return nil, fmt.Errorf("请输入 IPv4 网段或主机地址，例如 192.168.120.0/24 或 192.168.120.15/32")
		}
		allowed := false
		for _, block := range private {
			if p.Bits() >= block.Bits() && block.Contains(p.Addr()) {
				allowed = true
			}
		}
		if !allowed || p.Overlaps(overlay) {
			return nil, fmt.Errorf("%s 必须是与隧道地址不重叠的私有 IPv4 网段", p)
		}
		for _, other := range validated {
			if p == other || !nested && p.Overlaps(other) {
				return nil, fmt.Errorf("子网 %s 与 %s 重叠", p, other)
			}
		}
		validated = append(validated, p)
		routes = append(routes, p.String())
	}
	sort.Strings(routes)
	return routes, nil
}

// SubnetFields accepts the same input in the dashboard, phone and CLI.
func SubnetFields(input string) []string {
	return strings.FieldsFunc(input, func(r rune) bool {
		return r == ',' || r == '，' || r == ' ' || r == '\t' || r == '\r' || r == '\n'
	})
}

// LocalPrefixes lists the IPv4 addresses of this computer's active networks,
// without loopback, link-local and the tunnel itself.
func LocalPrefixes(overlay netip.Prefix) []netip.Prefix {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []netip.Prefix
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addresses, _ := iface.Addrs()
		for _, address := range addresses {
			p, err := netip.ParsePrefix(address.String())
			if err == nil && p.Addr().Is4() && !p.Addr().IsLinkLocalUnicast() && !overlay.Contains(p.Addr()) {
				out = append(out, p)
			}
		}
	}
	return out
}

// SubnetConflicts explains which remote routes overlap a network this device
// is on right now. A single remote host is the recommended way around an
// overlap, so it only conflicts with this device's own address.
func SubnetConflicts(routes []string, local []netip.Prefix) []string {
	var out []string
	for _, route := range routes {
		p, err := netip.ParsePrefix(route)
		if err != nil {
			continue
		}
		for _, l := range local {
			if !p.Overlaps(l.Masked()) {
				continue
			}
			if p.IsSingleIP() {
				if p.Addr() == l.Addr() {
					out = append(out, fmt.Sprintf("%s 是本机当前的地址，无法用来访问远程设备。", route))
				}
				continue
			}
			out = append(out, fmt.Sprintf("%s 与当前网络 %s 重叠，可能无法同时访问两边的设备。如果现在就在 NAS 所在的网络，可以忽略；否则建议只填写需要访问的设备，例如 %s/32。",
				route, l.Masked(), p.Addr().Next()))
			break
		}
	}
	return out
}
