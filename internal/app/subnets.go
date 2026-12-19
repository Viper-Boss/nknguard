package app

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/Viper-Boss/nknguard/internal/state"
	"github.com/Viper-Boss/nknguard/pkg/mesh"
	"github.com/Viper-Boss/nknguard/pkg/wireguard"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"time"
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
}
type subnetDevice struct {
	ID, Name, IP string
	Selected     bool
}
type subnetStatus struct {
	Devices   []subnetDevice `json:"devices"`
	Supported bool           `json:"supported"`
	Active    bool           `json:"active"`
	Routes    []string       `json:"routes"`
	Error     string         `json:"error,omitempty"`
}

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
	if err != nil {
		g.lastError = err.Error()
		g.logger.Warn("子网转发未恢复", "component", "subnet", "error", err)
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
	selected := map[string]bool{}
	for _, p := range g.grants {
		pins[p.DeviceID] = p
		selected[p.DeviceID] = true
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
		list = append(list, subnetDevice{id, labels[id], p.IP, selected[id]})
	}
	return list, allowed
}
func (g *subnetGateway) status() subnetStatus {
	if g == nil {
		return subnetStatus{}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	devices, _ := g.choices()
	return subnetStatus{Devices: devices, Supported: true, Active: g.active, Routes: g.routes, Error: g.lastError}
}
func (g *subnetGateway) save(ctx context.Context, routes, ids []string) error {
	routes, err := wireguard.ValidateSubnets(routes, g.overlay)
	if err != nil {
		return err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	var grants []wireguard.SubnetGrant
	if len(routes) > 0 {
		if len(ids) == 0 || len(ids) > 64 {
			return errors.New("请明确选择允许访问的设备")
		}
		_, allowed := g.choices()
		for _, id := range ids {
			p, ok := allowed[id]
			if !ok {
				return errors.New("设备尚未建立可验证的连接或已被撤销")
			}
			grants = append(grants, p)
			delete(allowed, id)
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
	if len(next) == 0 || !g.active {
		return g.commit(ctx, nil, nil)
	}
	return g.commit(ctx, g.routes, next)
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
	var before, after []string
	for _, p := range g.grants {
		before = append(before, p.DeviceID)
	}
	for _, p := range grants {
		after = append(after, p.DeviceID)
	}
	g.logger.Info("子网授权变更", "component", "subnet", "previous_devices", before, "devices", after, "previous_routes", g.routes, "routes", routes)
	g.routes, g.grants, g.active, g.lastError = routes, grants, len(routes) > 0, ""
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
func (g *subnetGateway) monitor(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			g.mu.Lock()
			g.sample(ctx)
			g.mu.Unlock()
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
			Devices []string
			Routes  *string `json:"routes"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil || req.Routes == nil {
			http.Error(w, "请提交需要共享的子网", http.StatusBadRequest)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
		defer cancel()
		d.Pairing.mu.Lock()
		err := d.subnets.save(ctx, wireguard.SubnetFields(*req.Routes), req.Devices)
		d.Pairing.mu.Unlock()
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeJSON(w, d.subnets.status())
	})
}
