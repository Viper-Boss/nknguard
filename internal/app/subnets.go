package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Viper-Boss/nknguard/internal/state"
	"github.com/Viper-Boss/nknguard/pkg/mesh"
	"github.com/Viper-Boss/nknguard/pkg/wireguard"
)

type subnetPolicy interface {
	SetSubnetPolicy(context.Context, netip.Prefix, []string, []wireguard.SubnetGrant) error
}
type subnetGateway struct {
	mu              sync.Mutex
	policy          subnetPolicy
	store           *state.Store
	overlay         netip.Prefix
	network, device string
	routes          []string
	grants          []wireguard.SubnetGrant
	controller      *mesh.Controller
	logger          *slog.Logger
	counters        map[string]uint64
	active          bool
	lastError       string
	failures        int
}

// forwardingKeeper repairs firewall rules that other software removed.
type forwardingKeeper interface {
	MaintainForwarding(context.Context) (bool, error)
}

type clientSubnetMaintainer interface {
	MaintainClientSubnets(context.Context) error
}

func maintainClientSubnets(ctx context.Context, maintainer clientSubnetMaintainer, logger *slog.Logger) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	failed := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			err := maintainer.MaintainClientSubnets(ctx)
			if err != nil && !failed && ctx.Err() == nil {
				logger.Warn("检查客户端子网路由失败，将重试", "component", "wireguard", "error", err)
			}
			failed = err != nil
		}
	}
}

type subnetDevice struct {
	ID, Name, IP string
	Selected     bool
	Routes       []string
	// ClientRoutes only contains effective grants, reduced to non-overlapping
	// prefixes that can be pasted into a client without broadening access.
	ClientRoutes []string `json:"client_routes,omitempty"`
}

// subnetAccess is one device's choice in a request. Routes left out means all
// shared networks, as a page loaded before an upgrade still sends it.
type subnetAccess struct {
	Device string    `json:"device"`
	Routes *[]string `json:"routes"`
}
type subnetStatus struct {
	Revision  string         `json:"revision,omitempty"`
	Devices   []subnetDevice `json:"devices"`
	Supported bool           `json:"supported"`
	Active    bool           `json:"active"`
	Routes    []string       `json:"routes"`
	Error     string         `json:"error,omitempty"`
}

// The NAS can grant both a network and a host in it. Clients reject overlaps.
// Drop only descendants of an explicit grant to this same device. Never join
// adjacent ranges or depend on another device's broader permission.
func (g *subnetGateway) clientPrefixes(routes []string) []string {
	validated, err := wireguard.ValidateSharedSubnets(routes, g.overlay)
	if err != nil {
		return nil
	}
	var prefixes []netip.Prefix
	for _, value := range validated {
		if !slices.Contains(g.routes, value) {
			return nil
		}
		prefixes = append(prefixes, netip.MustParsePrefix(value))
	}
	return slices.DeleteFunc(validated, func(route string) bool {
		p := netip.MustParsePrefix(route)
		for _, other := range prefixes {
			if other.Bits() < p.Bits() && other.Contains(p.Addr()) {
				return true
			}
		}
		return false
	})
}

// clientRoutes is called after the controller authenticates the sender. Do
// not call back into the controller or delay its reply behind firewall I/O.
// A successful empty result is distinct from a temporarily unknown policy.
func (g *subnetGateway) clientRoutes(deviceID, virtualIP, wireguardKey string) ([]string, bool) {
	if g == nil || !g.mu.TryLock() {
		return nil, false
	}
	defer g.mu.Unlock()
	if !g.active {
		if g.failures != 0 || g.lastError != "" || len(g.routes) != 0 {
			return nil, false
		}
		return []string{}, true
	}
	for _, grant := range g.grants {
		if grant.DeviceID == deviceID && grant.IP == virtualIP && grant.Key == wireguardKey &&
			deviceID != "" && virtualIP != "" && wireguardKey != "" {
			routes := g.clientPrefixes(grant.Routes)
			return routes, len(routes) > 0
		}
	}
	return []string{}, true
}

var errStaleSubnets = errors.New("子网或设备授权已变更，请重新读取后再应用")

// Compare the same snapshot the editor used, including the private pin for
// each eligible device. Names, counters and connection activity don't affect
// the policy. Only the digest leaves the gateway.
func (g *subnetGateway) revision(eligible map[string]wireguard.SubnetGrant) string {
	state, _ := json.Marshal([]any{g.network, g.device, g.active, g.routes, g.grants, eligible})
	sum := sha256.Sum256(state)
	return hex.EncodeToString(sum[:])
}

// restore opens the saved policy. The monitor repeats it until it succeeds:
// at boot the LAN is often not configured yet when the daemon starts.
func (g *subnetGateway) restore(ctx context.Context) {
	v, err := g.store.LoadGateway(g.network, g.device)
	g.routes, g.grants = v.Routes, v.Grants
	if err == nil && len(v.Routes) > 0 {
		var m state.Membership
		m, err = g.store.LoadMembership()
		if err == nil && len(v.Grants) == 0 {
			err = errors.New("旧版共享已暂停，请勾选设备后重新保存")
		}
		if err == nil {
			for _, grant := range v.Grants {
				if !slices.Contains(m.Members, grant.DeviceID) {
					err = errors.New("设备授权已失效，请重新选择设备")
					break
				}
			}
		}
		if err == nil {
			err = g.policy.SetSubnetPolicy(ctx, g.overlay, v.Routes, v.Grants)
		}
	}
	g.active = err == nil && len(v.Routes) > 0
	g.counters = nil
	if err == nil {
		if g.failures > 0 && g.active {
			g.logger.Info("子网转发已恢复", "component", "subnet", "routes", g.routes)
		}
		g.lastError, g.failures = "", 0
		return
	}
	// Nothing may stay open while the panel reports the sharing as off.
	if closeErr := g.policy.SetSubnetPolicy(ctx, g.overlay, nil, nil); closeErr != nil {
		err = errors.Join(err, closeErr)
	}
	g.fail(err)
}

// fail records why the sharing is off and logs each distinct reason once.
func (g *subnetGateway) fail(err error) {
	g.active = false
	g.failures++
	if message := err.Error(); message != g.lastError {
		g.lastError = message
		g.logger.Warn("子网转发未恢复", "component", "subnet", "error", message)
	}
}

// maintain verifies the live rules and retries a policy that is not open.
func (g *subnetGateway) maintain(ctx context.Context) {
	if keeper, ok := g.policy.(forwardingKeeper); ok {
		repaired, err := keeper.MaintainForwarding(ctx)
		if ctx.Err() != nil {
			return
		}
		if repaired {
			g.counters = nil // reinstalled rules count from zero
			g.logger.Warn("转发规则被其他程序改动，已重新安装", "component", "subnet")
		}
		if err != nil {
			g.fail(err)
			return // the next tick reinstalls the policy or closes it
		}
	}
	if !g.active && (len(g.routes) > 0 || g.failures > 0) {
		g.restore(ctx)
	}
}
func (g *subnetGateway) choices() ([]subnetDevice, map[string]wireguard.SubnetGrant) {
	m, err := g.store.LoadMembership()
	if err != nil || !m.IsOwner || m.NetworkID != g.network || m.DeviceID != g.device {
		return nil, nil
	}
	pins := map[string]wireguard.SubnetGrant{}
	labels := map[string]string{}
	for _, r := range g.controller.Records() {
		if len(r.VirtualIPs) == 1 && r.WireGuardPublicKey != "" {
			pins[r.DeviceID] = wireguard.SubnetGrant{DeviceID: r.DeviceID, IP: r.VirtualIPs[0], Key: r.WireGuardPublicKey}
			labels[r.DeviceID] = r.Name
		}
	}
	selected := map[string][]string{}
	for _, p := range g.grants {
		pins[p.DeviceID] = p
		selected[p.DeviceID] = p.Routes
	}
	var list []subnetDevice
	allowed := map[string]wireguard.SubnetGrant{}
	for _, id := range m.Members {
		p, ok := pins[id]
		if ok && g.controller.Authorized(id) {
			allowed[id] = p
		} else {
			p.IP = ""
		}
		device := subnetDevice{ID: id, Name: labels[id], IP: p.IP, Selected: len(selected[id]) > 0, Routes: selected[id]}
		if g.active && p.IP != "" && device.Selected {
			device.ClientRoutes = g.clientPrefixes(device.Routes)
		}
		list = append(list, device)
	}
	return list, allowed
}
func (g *subnetGateway) status() subnetStatus {
	if g == nil {
		return subnetStatus{}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	devices, eligible := g.choices()
	if eligible == nil {
		return subnetStatus{Error: "无法核对当前网络的设备授权，请稍后重新读取"}
	}
	return subnetStatus{Revision: g.revision(eligible), Devices: devices, Supported: true, Active: g.active, Routes: g.routes, Error: g.lastError}
}
func (g *subnetGateway) save(ctx context.Context, routes []string, access []subnetAccess) error {
	return g.saveAtRevision(ctx, routes, access, nil)
}

func (g *subnetGateway) saveAtRevision(ctx context.Context, routes []string, access []subnetAccess, expected *string) error {
	routes, err := wireguard.ValidateSharedSubnets(routes, g.overlay)
	if err != nil {
		return err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	_, allowed := g.choices()
	if expected != nil && (allowed == nil || *expected != g.revision(allowed)) {
		return errStaleSubnets
	}
	var grants []wireguard.SubnetGrant
	if len(routes) > 0 {
		if len(access) == 0 || len(access) > 64 {
			return errors.New("请明确选择允许访问的设备")
		}
		for _, choice := range access {
			p, ok := allowed[choice.Device]
			if !ok {
				return errors.New("设备尚未建立可验证的连接或已被撤销")
			}
			p.Routes = slices.Clone(routes)
			if choice.Routes != nil {
				// Keep the order of the shared list and drop repetitions.
				p.Routes = slices.DeleteFunc(p.Routes, func(route string) bool { return !slices.Contains(*choice.Routes, route) })
				for _, route := range *choice.Routes {
					if !slices.Contains(p.Routes, route) {
						return errors.New("为设备选择的网段不在共享范围内：" + route)
					}
				}
			}
			if len(p.Routes) == 0 {
				return errors.New("请为每台获准的设备选择网段")
			}
			grants = append(grants, p)
			delete(allowed, choice.Device)
		}
	}
	return g.commit(ctx, routes, grants)
}
func (g *subnetGateway) remove(ctx context.Context, id string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	next := slices.DeleteFunc(slices.Clone(g.grants), func(p wireguard.SubnetGrant) bool { return p.DeviceID == id })
	if len(next) == len(g.grants) {
		return nil
	}
	if len(next) == 0 {
		return g.commit(ctx, nil, nil)
	}
	if g.active && g.commit(ctx, g.routes, next) == nil {
		return nil
	}
	// The sharing cannot be open right now, for example because the LAN is
	// down. Close it, forget only this device and let the monitor reopen it
	// for the others.
	if err := g.policy.SetSubnetPolicy(ctx, g.overlay, nil, nil); err != nil {
		return err
	}
	if err := g.store.SaveGateway(state.Subnets{NetworkID: g.network, DeviceID: g.device, Routes: g.routes, Grants: next}); err != nil {
		return err
	}
	g.grants, g.active, g.counters = next, false, nil
	g.failures = max(g.failures, 1)
	g.logger.Info("已移除设备的子网授权", "component", "subnet", "device", id)
	return nil
}
func (g *subnetGateway) commit(ctx context.Context, routes []string, grants []wireguard.SubnetGrant) error {
	g.sample(ctx)
	err := g.policy.SetSubnetPolicy(ctx, g.overlay, routes, grants)
	if err == nil {
		err = g.store.SaveGateway(state.Subnets{NetworkID: g.network, DeviceID: g.device, Routes: routes, Grants: grants})
	}
	g.counters = nil
	if err != nil {
		rollback, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer cancel()
		old, pins := g.routes, g.grants
		if !g.active {
			old, pins = nil, nil
		}
		restoreErr := g.policy.SetSubnetPolicy(rollback, g.overlay, old, pins)
		g.active = restoreErr == nil && len(old) > 0
		g.lastError = errors.Join(err, restoreErr).Error()
		g.logger.Error("子网授权变更失败", "component", "subnet", "error", g.lastError)
		return errors.New(g.lastError)
	}
	describe := func(grants []wireguard.SubnetGrant) []string {
		var out []string
		for _, p := range grants {
			out = append(out, p.DeviceID+"="+strings.Join(p.Routes, ","))
		}
		return out
	}
	before, after := describe(g.grants), describe(grants)
	g.logger.Info("子网授权变更", "component", "subnet", "previous_devices", before, "devices", after, "previous_routes", g.routes, "routes", routes)
	g.routes, g.grants, g.active, g.lastError = routes, grants, len(routes) > 0, ""
	g.failures = 0
	return nil
}
func (g *subnetGateway) sample(ctx context.Context) {
	reader, ok := g.policy.(interface {
		SubnetCounters(context.Context) (map[string]uint64, error)
	})
	if !ok || !g.active {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	totals, err := reader.SubnetCounters(ctx)
	if err != nil {
		g.logger.Warn("读取子网访问计数失败", "component", "subnet", "error", err)
		return
	}
	for target, n := range totals {
		previous := g.counters[target]
		if n < previous {
			previous = 0
		}
		if n > previous {
			g.logger.Info("子网访问", "component", "subnet", "device_and_route", target, "packets", n-previous)
		}
	}
	g.counters = totals
}

const (
	subnetRetryInterval = 10 * time.Second
	subnetCheckInterval = time.Minute
	// Retry quickly for five minutes, then once per check interval.
	subnetFastRetries = 30
)

func (g *subnetGateway) monitor(ctx context.Context) {
	t := time.NewTicker(subnetRetryInterval)
	defer t.Stop()
	checked := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			g.mu.Lock()
			retry := g.failures > 0 && g.failures <= subnetFastRetries
			if retry || time.Since(checked) >= subnetCheckInterval {
				checked = time.Now()
				g.sample(ctx)
				g.maintain(ctx)
			}
			g.mu.Unlock()
		}
	}
}

// maintainIsolation covers an owner without a subnet gateway, which still
// relies on the NAS-only rules.
func maintainIsolation(ctx context.Context, keeper forwardingKeeper, logger *slog.Logger) {
	t := time.NewTicker(subnetCheckInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			repaired, err := keeper.MaintainForwarding(ctx)
			if ctx.Err() != nil {
				return
			}
			if repaired {
				logger.Warn("转发隔离规则被其他程序改动，已重新安装", "component", "wireguard")
			}
			if err != nil {
				logger.Error("检查转发隔离规则失败", "component", "wireguard", "error", err)
			}
		}
	}
}
func (d *Daemon) registerSubnetRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/subnets", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, d.subnets.status())
	})
	mux.HandleFunc("POST /api/subnets", func(w http.ResponseWriter, r *http.Request) {
		if !dashboardActionAllowed(r) {
			http.Error(w, "需要从 NAS 控制台提交", http.StatusForbidden)
			return
		}
		if d.subnets == nil {
			http.Error(w, "子网路由要求 Linux NAS 并启用设备审批", http.StatusConflict)
			return
		}
		var req struct {
			Revision string `json:"revision"`
			Devices  []string
			Grants   []subnetAccess `json:"grants"`
			Routes   *string        `json:"routes"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32768)).Decode(&req); err != nil || req.Routes == nil {
			http.Error(w, "请提交需要共享的子网", http.StatusBadRequest)
			return
		}
		if req.Revision == "" {
			http.Error(w, "此页面缺少子网版本，请刷新网页后重试", http.StatusPreconditionRequired)
			return
		}
		if req.Grants == nil {
			for _, id := range req.Devices {
				req.Grants = append(req.Grants, subnetAccess{Device: id})
			}
		}
		ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
		defer cancel()
		d.Pairing.mu.Lock()
		err := d.subnets.saveAtRevision(ctx, wireguard.SubnetFields(*req.Routes), req.Grants, &req.Revision)
		d.Pairing.mu.Unlock()
		if errors.Is(err, errStaleSubnets) {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeJSON(w, d.subnets.status())
	})
}
