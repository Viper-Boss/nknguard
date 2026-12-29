package mobile

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/Viper-Boss/nknguard/internal/state"
	"github.com/Viper-Boss/nknguard/pkg/backoff"
	"github.com/Viper-Boss/nknguard/pkg/controlhub"
	"github.com/Viper-Boss/nknguard/pkg/directice"
	"github.com/Viper-Boss/nknguard/pkg/discovery"
	"github.com/Viper-Boss/nknguard/pkg/mesh"
	"github.com/Viper-Boss/nknguard/pkg/nat"
	"github.com/Viper-Boss/nknguard/pkg/nknclient"
	"github.com/Viper-Boss/nknguard/pkg/protocol"
	"github.com/Viper-Boss/nknguard/pkg/rendezvous"
	"github.com/Viper-Boss/nknguard/pkg/signaling"
	"github.com/Viper-Boss/nknguard/pkg/wireguard"
	"github.com/Viper-Boss/nknguard/pkg/wireguard/userspace"
)

// Prepared is what the app needs to build the VpnService interface.
type Prepared struct {
	RoutePlan
	VirtualIP    string   `json:"virtual_ip"`
	PrefixBits   int      `json:"prefix_bits"`
	OverlayCIDR  string   `json:"overlay_cidr"`
	MTU          int      `json:"mtu"`
	NASID        string   `json:"nas_id"`
	NASAddress   string   `json:"nas_address"`
	RouteCIDR    string   `json:"route_cidr"`
	SubnetRoutes []string `json:"subnet_routes,omitempty"`
}

var errRevoked = errors.New("本机授权已被 NAS 撤销，请重新配对")
var mobileDiscovery func(context.Context, *session) (discovery.Discovery, error)

func (a *Agent) pairedProfile() (Profile, error) {
	profile, paired, err := loadProfile(a.StateDir)
	if err != nil {
		return Profile{}, err
	}
	if !paired || !a.Secrets.Has(SecretJoinSecret) {
		return Profile{}, errors.New("请先完成 NAS 配对")
	}
	if profile.RevokedAt != nil {
		return Profile{}, errRevoked
	}
	return profile, nil
}

// prepare derives the overlay address before the VPN exists. It is the same
// deterministic allocation the daemon uses, restored from runtime state when
// the phone has connected before.
func (a *Agent) prepare() (any, error) {
	profile, err := a.pairedProfile()
	if err != nil {
		return nil, err
	}
	device, _, err := a.identity()
	if err != nil {
		return nil, err
	}
	virtual, err := a.virtualIP(profile, device.DeviceID())
	if err != nil {
		return nil, err
	}
	route := nasRoute(profile.NASVirtualIP)
	subnets, err := a.loadSubnets(profile)
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	plan := planRoutes(subnets, a.localPrefixes)
	a.mu.Unlock()
	return Prepared{
		RoutePlan: plan,
		VirtualIP: virtual.String(), PrefixBits: OverlayCIDR.Bits(), OverlayCIDR: OverlayCIDR.String(),
		MTU: TunnelMTU, NASID: profile.NASID, NASAddress: profile.NASAddress,
		RouteCIDR: route, SubnetRoutes: subnets,
	}, nil
}

func (a *Agent) virtualIP(profile Profile, deviceID string) (netip.Addr, error) {
	runtime, err := a.store().LoadRuntime()
	if err != nil {
		return netip.Addr{}, err
	}
	if addr, err := netip.ParseAddr(runtime.VirtualIP); err == nil && OverlayCIDR.Contains(addr) {
		return addr, nil
	}
	taken := make(map[netip.Addr]string)
	cached, _ := a.store().LoadPeerCache()
	for _, record := range cached {
		for _, text := range record.VirtualIPs {
			if addr, err := netip.ParseAddr(text); err == nil {
				taken[addr] = record.DeviceID
			}
		}
	}
	return mesh.AllocateVirtualIP(OverlayCIDR, profile.NetworkID, deviceID, taken)
}

// session is one connection: from the TUN device arriving to disconnect.
type session struct {
	agent        *Agent
	profile      Profile
	virtual      netip.Addr
	wg           *userspace.Manager
	cancel       context.CancelFunc
	done         chan struct{}
	started      time.Time
	configured   []string
	tunnel       *sessionTUN
	sessionToken string
	ctx          context.Context

	mu         sync.Mutex
	applied    RoutePlan
	controller *mesh.Controller
	nknAddress string
	nknHealth  func() nknclient.ConnectionStatus
	phase      string
	lastError  string
	revoked    bool

	// Serialize ticker events with terminal status from another worker.
	statusMu sync.Mutex
	terminal bool
}

// Session phases, reported in status events. Only "direct" and "relay" mean
// that WireGuard has completed a handshake with the NAS recently.
const (
	PhaseIdle       = "idle"
	PhaseNKN        = "connecting_nkn"
	PhaseWaiting    = "waiting"
	PhaseDirect     = "direct"
	PhaseRelay      = "relay"
	PhaseRevoked    = "revoked"
	PhaseError      = "error"
	PhaseNotPaired  = "not_paired"
	PhaseConnecting = "connecting"
)

type tunnelArgs struct {
	Token         string   `json:"token"`
	SessionToken  string   `json:"session_token"`
	TunnelSubnets []string `json:"tunnel_subnets"`
}

func (a *Agent) connect(ctx context.Context, args tunnelArgs) (any, error) {
	profile, err := a.pairedProfile()
	if err != nil {
		return nil, err
	}
	device, _, err := a.identity()
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	if a.session != nil {
		select {
		case <-a.session.done:
			a.session = nil
		default:
		}
	}
	if a.session != nil {
		a.mu.Unlock()
		return nil, errors.New("已经在连接中")
	}
	if a.pairCancel != nil {
		a.mu.Unlock()
		return nil, errors.New("配对进行中，请稍后再连接")
	}
	if a.OpenTUN == nil {
		a.mu.Unlock()
		return nil, errors.New("this core cannot receive a TUN device")
	}
	subnets, err := a.loadSubnets(profile)
	if err != nil {
		a.mu.Unlock()
		return nil, err
	}
	plan := planRoutes(subnets, a.localPrefixes)
	if args.Token == "" || !slices.Equal(args.TunnelSubnets, plan.TunnelSubnets) {
		a.mu.Unlock()
		return nil, errors.New("子网路由已变更，请重新连接")
	}
	virtual, err := a.virtualIP(profile, device.DeviceID())
	if err != nil {
		a.mu.Unlock()
		return nil, err
	}
	// The session outlives this request; it is stopped by disconnect or by
	// the app closing our standard input, not by the request context.
	sessionCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	current := &session{
		agent: a, profile: profile, virtual: virtual, ctx: sessionCtx, cancel: cancel,
		done: make(chan struct{}), started: time.Now(), phase: PhaseConnecting,
		configured: subnets, applied: plan, sessionToken: args.Token,
	}
	a.session = current
	a.mu.Unlock()

	openCtx, openCancel := context.WithTimeout(ctx, 15*time.Second)
	defer openCancel()
	tunDevice, err := a.OpenTUN(openCtx, args.Token)
	if err == nil {
		current.tunnel = newSessionTUN(tunDevice)
		current.wg = userspace.New(a.Secrets, func() (tun.Device, error) { return current.tunnel, nil }, a.Logger)
		err = current.wg.EnsureInterface(ctx, wireguard.InterfaceConfig{
			Name: "nkg0", Address: netip.PrefixFrom(virtual, OverlayCIDR.Bits()).String(), MTU: TunnelMTU,
		})
		if err != nil {
			_ = current.tunnel.Close()
		}
	}
	if err != nil {
		// No status worker has started yet. Replace any previous session's
		// successful timeline even when the descriptor handoff fails.
		current.setPhase(PhaseError, "VPN 接口启动失败")
		current.finishConnectionHistory()
		cancel()
		close(current.done)
		a.mu.Lock()
		a.session = nil
		a.mu.Unlock()
		return nil, err
	}
	a.Logger.Info("vpn interface handed to wireguard", "component", "session", "virtual_ip", virtual.String())
	go current.run(sessionCtx, device)
	return a.status(), nil
}

// VpnService has established a replacement interface for a different set of
// routes. Neither the paired identity nor the WireGuard peer needs to change.
func (a *Agent) replaceTUN(ctx context.Context, args tunnelArgs) (any, error) {
	a.mu.Lock()
	s := a.session
	if s == nil || s.ctx.Err() != nil || args.SessionToken == "" || args.SessionToken != s.sessionToken {
		a.mu.Unlock()
		return nil, errors.New("原 VPN 会话已关闭")
	}
	plan := planRoutes(s.configured, a.localPrefixes)
	a.mu.Unlock()
	if args.Token == "" || args.Token == args.SessionToken || !slices.Equal(args.TunnelSubnets, plan.TunnelSubnets) {
		return nil, errors.New("子网路由已变更，请重新连接")
	}
	openCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	device, err := a.OpenTUN(openCtx, args.Token)
	if err != nil {
		return nil, err
	}
	if err := s.tunnel.replace(device); err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.applied = plan
	s.mu.Unlock()
	a.Logger.Info("vpn routes updated", "component", "session", "local", len(plan.LocalSubnets), "tunnel", len(plan.TunnelSubnets))
	return a.status(), nil
}

func (a *Agent) disconnect() {
	a.mu.Lock()
	current := a.session
	a.mu.Unlock()
	if current == nil {
		return
	}
	current.mu.Lock()
	controller := current.controller
	current.mu.Unlock()
	if controller != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		controller.NotifyDisconnect(ctx)
		cancel()
	}
	current.cancel()
	<-current.done
	a.mu.Lock()
	if a.session == current {
		a.session = nil
	}
	a.mu.Unlock()
	a.emit("status", a.status())
}

func (s *session) setPhase(phase, lastError string) {
	s.mu.Lock()
	if s.phase != PhaseError && !s.revoked {
		s.phase, s.lastError = phase, lastError
	}
	s.mu.Unlock()
}

func (s *session) run(ctx context.Context, device interface{ DeviceID() string }) {
	a := s.agent
	defer close(s.done)
	defer func() {
		downCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = s.wg.Down(downCtx)
		a.Logger.Info("vpn session stopped", "component", "session")
	}()

	statusDone := make(chan struct{})
	go func() {
		defer close(statusDone)
		s.statusLoop(ctx)
	}()
	defer func() { s.cancel(); <-statusDone }()
	controller, err := s.prepareController(ctx)
	if err != nil {
		s.stopWithMessage("无法初始化 NAS 连接，请检查配对和本地配置")
		return
	}
	if mobileDiscovery != nil {
		if backend, err := mobileDiscovery(ctx, s); err == nil {
			controller.Discovery = backend
			defer backend.Close()
		} else {
			a.Logger.Warn("DHT unavailable; continuing with NKN", "error", err)
		}
	}
	s.mu.Lock()
	s.controller = controller
	s.mu.Unlock()

	var alternate signaling.Transport
	if transport, ok := controller.Discovery.(signaling.Transport); ok {
		alternate = transport
	}
	hub := controlhub.New(ctx, alternate, controller.Rendezvous)
	defer hub.Close()
	controller.Signaling, controller.Relay = hub, hub
	controllerDone := make(chan struct{})
	var controllerErr error
	go func() {
		controllerErr = controller.Run(ctx)
		if controllerErr != nil && ctx.Err() == nil {
			a.Logger.Warn("controller stopped", "error", controllerErr)
			s.stopWithMessage("连接核心已停止，请重试")
		}
		s.cancel()
		close(controllerDone)
	}()
	defer func() { s.cancel(); <-controllerDone }()
	defer s.persist(controller)
	seed, err := a.nknSeed()
	if err != nil {
		s.stopWithMessage("无法读取 NKN 凭据，请解锁手机后重试")
		return
	}
	a.mu.Lock()
	seedRPC := a.seedRPC
	a.mu.Unlock()
	retry := backoff.Policy{Initial: 2 * time.Second, Max: time.Minute}
	for attempt := 0; ctx.Err() == nil; attempt++ {
		s.setPhase(PhaseNKN, "")
		if a.OpenPlane == nil {
			s.stopWithMessage("当前核心不支持 NKN，请检查安装包")
			return
		}
		plane, err := a.OpenPlane(ctx, seed, seedRPC)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			s.setPhase(PhaseNKN, "NKN 连接失败，稍后重试："+err.Error())
			a.Logger.Warn("NKN connection failed", "component", "session", "error", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(retry.Delay(attempt)):
			}
			continue
		}
		if err := hub.Attach(plane.Signaling, plane.Relay, nil); err != nil {
			_ = plane.Close()
			if ctx.Err() == nil {
				s.stopWithMessage("无法启用 NKN 信令，请重试")
			}
			return
		}
		if bootstrap, ok := plane.Signaling.(interface {
			StartDHTBootstrap(context.Context, any, []string, *slog.Logger)
		}); ok {
			bootstrap.StartDHTBootstrap(ctx, controller.Discovery, seedRPC, a.Logger)
		}
		s.runController(ctx, plane, controller, controllerDone)
		return
	}
}

func (s *session) prepareController(ctx context.Context) (*mesh.Controller, error) {
	a := s.agent
	identityDevice, _, err := a.identity()
	if err != nil {
		return nil, err
	}
	key, err := a.membershipKey(s.profile)
	if err != nil {
		return nil, err
	}
	store := a.store()
	runtime, err := store.LoadRuntime()
	if err != nil {
		return nil, err
	}

	controller := mesh.New()
	if a.Timing != nil {
		controller.Config.Timing = *a.Timing
	}
	controller.Config.NetworkID = s.profile.NetworkID
	controller.Config.DeviceName = s.profile.DeviceName
	controller.Config.OverlayCIDR = OverlayCIDR
	controller.Config.Keepalive = 25
	controller.Config.Members = []string{s.profile.NASID}
	controller.Config.RequireApproval = true
	controller.Config.ClientDevice = true
	controller.Config.SubnetGateway = s.profile.NASID
	controller.Config.SubnetRoutes = slices.Clone(s.configured)
	controller.Device = identityDevice
	controller.Membership = key
	controller.CredentialOwner = s.profile.NASID
	controller.CredentialAddress = s.profile.NASAddress
	controller.RequestSubnetRoutes = true
	controller.AcceptCredential = func(secret string) error {
		if err := a.Secrets.WriteSecret(SecretJoinSecret, []byte(secret)); err != nil {
			return err
		}
		s.stopWithMessage("NAS 已轮换凭据，已安全保存，请重新连接")
		return nil
	}
	controller.Logger = a.Logger
	controller.SetSequence(runtime.Sequence)
	controller.ReserveSequence = store.ReserveSequence
	controller.SetVirtualIP(s.virtual)
	controller.WireGuard = s.wg
	if a.Candidates != nil {
		controller.Candidates = a.Candidates
	} else {
		controller.Candidates = &userspace.CandidateSource{
			Manager:  s.wg,
			Gatherer: nat.Gatherer{STUNServers: a.stunList(), Interfaces: a.interfaceAddrs},
		}
	}
	controller.Direct = &mesh.WireGuardStrategy{WireGuard: s.wg, Nudge: s.wg.Nudge}
	controller.ICE = &directice.Config{STUNServers: a.stunList(), Interfaces: a.interfaceAddrs}
	controller.Nudge = s.wg.Nudge
	controller.Rendezvous = rendezvous.Static{s.profile.NASAddress}
	controller.OnPeerError = func(deviceID string, report protocol.Error) {
		if deviceID == s.profile.NASID && report.Code == protocol.ErrorNotAuthorized {
			s.markRevoked()
		}
	}

	cached, _ := store.LoadPeerCache()
	for _, record := range cached {
		if record.DeviceID == s.profile.NASID {
			controller.IngestCached(ctx, record)
		}
	}
	hints, _ := store.LoadLinkHints()
	a.mu.Lock()
	localAddresses := append([]netip.Addr(nil), a.localAddrs...)
	a.mu.Unlock()
	for _, hint := range hints {
		if hint.DeviceID == s.profile.NASID && cachedEndpointFitsNetwork(hint.Endpoint, localAddresses) && controller.RestoreLinkHint(hint.DeviceID, hint.PublicKey, hint.Endpoint, hint.SeenAt) {
			a.Logger.Info("trying last verified direct endpoint first", "component", "session")
		}
	}

	return controller, nil
}

func cachedEndpointFitsNetwork(endpoint string, local []netip.Addr) bool {
	target, err := netip.ParseAddrPort(endpoint)
	if err != nil {
		return false
	}
	addr := target.Addr().Unmap()
	if !addr.IsPrivate() {
		return !addr.Is4() || !netip.MustParsePrefix("100.64.0.0/10").Contains(addr)
	}
	bits := 24
	if addr.Is6() {
		bits = 64
	}
	for _, own := range local {
		own = own.Unmap()
		if own.BitLen() == addr.BitLen() && netip.PrefixFrom(own, bits).Contains(addr) {
			return true
		}
	}
	return false
}

func (s *session) runController(ctx context.Context, plane *Plane, controller *mesh.Controller, controllerDone <-chan struct{}) {
	for _, record := range controller.Records() {
		plane.Signaling.SetPeerAddress(record.DeviceID, record.NKNAddress)
	}
	s.mu.Lock()
	s.nknAddress = plane.Signaling.LocalAddress()
	s.nknHealth = plane.Health
	if s.phase != PhaseError && !s.revoked {
		s.phase = PhaseWaiting
	}
	s.mu.Unlock()
	s.agent.Logger.Info("connected to NKN", "component", "session", "nkn_address", redact(plane.Signaling.LocalAddress()))
	var closeOnce sync.Once
	closePlane := func() { closeOnce.Do(func() { _ = plane.Close() }) }
	stopClose := context.AfterFunc(ctx, closePlane)
	defer stopClose()
	defer closePlane()
	persistDone := make(chan struct{})
	go func() {
		defer close(persistDone)
		ticker := time.NewTicker(5 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.persist(controller)
			}
		}
	}()
	<-controllerDone
	s.cancel()
	<-persistDone
	s.persist(controller)
}

func (s *session) markRevoked() {
	s.mu.Lock()
	if s.revoked {
		s.mu.Unlock()
		return
	}
	s.revoked = true
	s.phase = PhaseRevoked
	s.lastError = errRevoked.Error()
	s.mu.Unlock()
	a := s.agent
	a.Logger.Warn("the NAS reports this device is no longer approved", "component", "session")
	if profile, paired, err := loadProfile(a.StateDir); err == nil && paired {
		now := time.Now().UTC()
		profile.RevokedAt = &now
		if err := saveProfile(a.StateDir, profile); err != nil {
			a.Logger.Warn("saving revocation failed", "component", "session", "error", err)
		}
	}
	a.emit("revoked", map[string]string{"nas_id": s.profile.NASID, "message": errRevoked.Error()})
	// Tear down from a separate goroutine: this runs inside the controller's
	// dispatcher, which disconnect waits for.
	go a.disconnect()
}

func (s *session) persist(controller *mesh.Controller) {
	store := s.agent.store()
	runtime := state.Runtime{Sequence: controller.Sequence(), ProtocolVersion: protocol.Version, VirtualIP: s.virtual.String()}
	if err := store.SaveRuntime(runtime); err != nil {
		s.agent.Logger.Warn("saving runtime state failed", "component", "state", "error", err)
	}
	_ = store.SavePeerCache(controller.Records())
	for _, peer := range controller.Peers() {
		if peer.DeviceID == s.profile.NASID && peer.VirtualIP != "" && peer.VirtualIP != s.profile.NASVirtualIP {
			if profile, paired, err := loadProfile(s.agent.StateDir); err == nil && paired && profile.NASID == s.profile.NASID && profile.RevokedAt == nil && profile.NASVirtualIP != peer.VirtualIP {
				profile.NASVirtualIP = peer.VirtualIP
				_ = saveProfile(s.agent.StateDir, profile)
			}
		}
	}
	previous, _ := store.LoadLinkHints()
	hints := make([]state.LinkHint, 0, 1)
	for _, hint := range previous {
		if hint.DeviceID == s.profile.NASID && time.Since(hint.SeenAt) < 7*24*time.Hour {
			hints = append(hints[:0], hint)
		}
	}
	for _, peer := range controller.Peers() {
		if peer.DeviceID == s.profile.NASID && peer.Path == mesh.PathDirectWG && peer.DirectTransport != "ice-udp" && peer.Endpoint != "" {
			hints = []state.LinkHint{{DeviceID: peer.DeviceID, PublicKey: peer.WireGuardPublicKey, Endpoint: peer.Endpoint, SeenAt: time.Now()}}
		}
	}
	_ = store.SaveLinkHints(hints)
}

func (s *session) networkChanged(ctx context.Context) {
	if s.wg != nil {
		if err := s.wg.Rebind(); err != nil {
			s.agent.Logger.Warn("rebinding WireGuard after a network change failed", "component", "session", "error", err)
		}
	}
	s.mu.Lock()
	controller := s.controller
	online := s.nknAddress != ""
	s.mu.Unlock()
	if controller == nil || !online {
		return
	}
	go func() {
		refreshCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		// Sends a packet to the NAS at once (so its WireGuard roams to the
		// phone's new address), gathers fresh candidates, pushes them to the
		// NAS and clears the direct-retry backoff.
		controller.NetworkChanged(refreshCtx)
	}()
	s.agent.Logger.Info("network changed; retrying the direct path", "component", "session")
}

func (s *session) statusLoop(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	defer s.finishConnectionHistory()
	var last Status
	lastSent := time.Time{}
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		current := s.agent.status()
		if current.ConnectionPhase == "disconnected" {
			s.stopAfterRecoveryTimeout()
			return
		}
		// Byte counters change every second while traffic flows; send those
		// at most every few seconds, and any state change at once.
		changed := current.ConnectionStep != last.ConnectionStep || current.RecoveryRemaining != last.RecoveryRemaining ||
			current.Phase != last.Phase || current.Path != last.Path || current.LastError != last.LastError ||
			current.Endpoint != last.Endpoint || current.NASVirtualIP != last.NASVirtualIP || current.NKNAddress != last.NKNAddress
		if changed || time.Since(lastSent) >= 3*time.Second {
			s.statusMu.Lock()
			if !s.terminal && ctx.Err() == nil {
				s.agent.emit("status", current)
			}
			s.statusMu.Unlock()
			last, lastSent = current, time.Now()
		}
	}
}

// Publish the terminal status before the status worker stops. Otherwise the
// Android foreground service could keep displaying its last countdown.
func (s *session) stopAfterRecoveryTimeout() {
	s.stopWithMessage(recoveryTimeoutMessage)
}
func (s *session) stopWithMessage(message string) {
	s.statusMu.Lock()
	defer s.statusMu.Unlock()
	if s.terminal {
		return
	}
	s.terminal = true
	s.setPhase(PhaseError, message)
	s.finishConnectionHistory()
	status := s.agent.status()
	s.agent.emit("status", status)
	s.cancel()
}

func nasRoute(value string) string {
	if ip, err := netip.ParseAddr(value); err == nil && ip.Is4() && OverlayCIDR.Contains(ip) {
		return netip.PrefixFrom(ip, 32).String()
	}
	return OverlayCIDR.String()
}
