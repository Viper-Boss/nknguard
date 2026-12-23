package wireguard

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The high metric keeps a newly connected LAN preferred until the next
// reconciliation removes the same-prefix tunnel route.
const windowsSubnetMetric = 20880

const (
	windowsForwardDirect = 3 // MIB_IPROUTE_TYPE_DIRECT
	windowsForwardStatic = 3 // MIB_IPPROTO_NETMGMT
)

var getIPv4ForwardTable = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetIpForwardTable")

type windowsSubnetRoute struct {
	prefix  netip.Prefix
	ifIndex int
	direct  bool
	manual  bool
	metric  uint32
}

// windowsIPv4Routes reads MIB_IPFORWARDTABLE, whose entries consist of
// fourteen DWORDs. Addresses and masks are in network byte order.
func windowsIPv4Routes() ([]windowsSubnetRoute, error) {
	const rowSize = 14 * 4
	var size uint32
	var buf []byte
	for attempt := 0; attempt < 4; attempt++ {
		var address unsafe.Pointer
		if len(buf) > 0 {
			address = unsafe.Pointer(&buf[0])
		}
		code, _, _ := getIPv4ForwardTable.Call(uintptr(address), uintptr(unsafe.Pointer(&size)), 0)
		switch windows.Errno(code) {
		case windows.ERROR_INSUFFICIENT_BUFFER:
			if size < 4 {
				return nil, fmt.Errorf("invalid Windows IPv4 route table size %d", size)
			}
			buf = make([]byte, size)
			continue
		case 0:
			if len(buf) < 4 {
				return nil, fmt.Errorf("empty Windows IPv4 route table buffer")
			}
		default:
			return nil, windows.Errno(code)
		}
		count := int(binary.LittleEndian.Uint32(buf))
		if count > (len(buf)-4)/rowSize {
			return nil, fmt.Errorf("truncated Windows IPv4 route table")
		}
		routes := make([]windowsSubnetRoute, 0, count)
		for offset := 4; offset < 4+count*rowSize; offset += rowSize {
			row := buf[offset : offset+rowSize]
			bits, width := net.IPMask(row[4:8]).Size()
			if width != 32 {
				continue
			}
			ip := netip.AddrFrom4([4]byte(row[:4]))
			routes = append(routes, windowsSubnetRoute{
				prefix:  netip.PrefixFrom(ip, bits).Masked(),
				ifIndex: int(binary.LittleEndian.Uint32(row[16:20])),
				direct:  binary.LittleEndian.Uint32(row[20:24]) == windowsForwardDirect,
				manual:  binary.LittleEndian.Uint32(row[24:28]) == windowsForwardStatic,
				metric:  binary.LittleEndian.Uint32(row[36:40]),
			})
		}
		return routes, nil
	}
	return nil, fmt.Errorf("Windows IPv4 route table changed during read")
}

// SetClientSubnets replaces the configured subnet routes and inspects the live
// table so routes from an older process do not survive a restart.
func (m *WindowsManager) SetClientSubnets(ctx context.Context, routes []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	overlay, err := netip.ParsePrefix(m.current.Address)
	if err != nil {
		return fmt.Errorf("无法确定 Windows 隧道网段: %w", err)
	}
	routes, err = ValidateSubnets(routes, overlay.Masked())
	if err != nil {
		return err
	}
	if err := m.refreshClientSubnets(ctx, overlay.Masked(), routes); err != nil {
		return err
	}
	m.clientSubnets = routes
	return nil
}

// MaintainClientSubnets observes the active IPv4 routes while connected. In
// particular, the longest-prefix match alone cannot keep an offline LAN host
// local if Windows falls back to another route of the same length.
func (m *WindowsManager) MaintainClientSubnets(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.applied || len(m.clientSubnets) == 0 || ctx.Err() != nil {
		return nil
	}
	overlay := netip.MustParsePrefix(m.current.Address).Masked()
	return m.refreshClientSubnets(ctx, overlay, m.clientSubnets)
}

func (m *WindowsManager) refreshClientSubnets(ctx context.Context, overlay netip.Prefix, routes []string) error {
	adapter, err := net.InterfaceByName(m.name)
	if err != nil {
		return fmt.Errorf("无法读取 Windows 隧道适配器: %w", err)
	}
	table, err := windowsIPv4Routes()
	if err != nil {
		return fmt.Errorf("无法读取 Windows 子网路由: %w", err)
	}
	return m.reconcileClientSubnets(ctx, overlay, routes, adapter.Index, table)
}

func (m *WindowsManager) reconcileClientSubnets(ctx context.Context, overlay netip.Prefix, desired []string, tunnelIndex int, table []windowsSubnetRoute) error {
	current := make(map[string]uint32)
	local := make(map[string]bool)
	var installed []string
	for _, route := range table {
		if !route.direct {
			continue
		}
		prefix := route.prefix.String()
		if route.ifIndex != tunnelIndex {
			// An explicit /32 remains a more specific tunnel route. The
			// subnet exemption covers on-link network routes of equal size.
			if route.prefix.Bits() < 32 {
				local[prefix] = true
			}
			continue
		}
		if route.manual {
			if _, err := ValidateSubnets([]string{prefix}, overlay); err == nil {
				installed = append(installed, prefix)
				current[prefix] = route.metric
			}
		}
	}
	for _, prefix := range installed {
		if !slices.Contains(desired, prefix) || local[prefix] {
			if _, err := m.runner.Run(ctx, "netsh.exe", "interface", "ipv4", "delete", "route",
				"prefix="+prefix, "interface="+m.name, "store=active"); err != nil {
				return fmt.Errorf("无法删除子网路由 %s: %w", prefix, err)
			}
			delete(current, prefix)
		}
	}
	for _, prefix := range desired {
		if local[prefix] {
			continue
		}
		verb := "add"
		if metric, ok := current[prefix]; ok {
			if metric >= windowsSubnetMetric {
				continue
			}
			verb = "set"
		}
		if _, err := m.runner.Run(ctx, "netsh.exe", "interface", "ipv4", verb, "route",
			"prefix="+prefix, "interface="+m.name,
			"metric="+strconv.Itoa(windowsSubnetMetric), "store=active"); err != nil {
			return fmt.Errorf("无法安装子网路由 %s: %w", prefix, err)
		}
	}
	return nil
}
