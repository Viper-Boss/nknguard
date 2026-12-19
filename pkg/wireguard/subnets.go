package wireguard

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

const MaxSubnets = 8

// ValidateSubnets restricts routes to private IPv4 destinations outside the
// overlay. A narrow prefix or a single host can be shared.
func ValidateSubnets(values []string, overlay netip.Prefix) ([]string, error) {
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
			if p.Overlaps(other) {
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
