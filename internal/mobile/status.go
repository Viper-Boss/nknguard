package mobile

import (
	"context"
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Viper-Boss/nknguard/internal/app"
	"github.com/Viper-Boss/nknguard/pkg/mesh"
	"github.com/Viper-Boss/nknguard/pkg/nat"
	"github.com/Viper-Boss/nknguard/pkg/nknclient"
	"github.com/Viper-Boss/nknguard/pkg/protocol"
	"github.com/Viper-Boss/nknguard/pkg/wireguard"
)

// Status is the payload of status events and of the status command. Every
// field is observed: Phase is "direct" or "relay" only while WireGuard has a
// fresh handshake with the NAS on that path.
type Status struct {
	RoutePlan
	SubnetOffer        *protocol.SubnetOffer       `json:"subnet_offer,omitempty"`
	RouteChangePending bool                        `json:"route_change_pending,omitempty"`
	ConnectionStep     string                      `json:"connection_step"`
	ConnectionHint     string                      `json:"connection_hint"`
	FirstHandshakeMS   *int64                      `json:"first_handshake_ms,omitempty"`
	ConnectionEvents   []ConnectionEvent           `json:"connection_events,omitempty"`
	ConnectionPhase    string                      `json:"connection_phase,omitempty"`
	RecoveryRemaining  int64                       `json:"recovery_remaining_seconds,omitempty"`
	Phase              string                      `json:"phase"`
	Connected          bool                        `json:"connected"`
	Paired             bool                        `json:"paired"`
	Revoked            bool                        `json:"revoked"`
	NASID              string                      `json:"nas_id,omitempty"`
	NASName            string                      `json:"nas_name,omitempty"`
	NASAddress         string                      `json:"nas_address,omitempty"`
	NASVirtualIP       string                      `json:"nas_virtual_ip,omitempty"`
	VirtualIP          string                      `json:"virtual_ip,omitempty"`
	NKNAddress         string                      `json:"nkn_address,omitempty"`
	NKNConnected       bool                        `json:"nkn_connected"`
	NKNConnection      *nknclient.ConnectionStatus `json:"nkn_connection,omitempty"`
	Path               string                      `json:"path"`
	PeerState          string                      `json:"peer_state,omitempty"`
	Endpoint           string                      `json:"endpoint,omitempty"`
	DirectTransport    string                      `json:"direct_transport,omitempty"`
	DirectEndpoint     string                      `json:"direct_endpoint,omitempty"`
	LastHandshake      int64                       `json:"last_handshake_unix,omitempty"`
	HandshakeOK        bool                        `json:"handshake_fresh"`
	RxBytes            int64                       `json:"rx_bytes"`
	TxBytes            int64                       `json:"tx_bytes"`
	RelayFallback      int                         `json:"relay_fallbacks"`
	LastError          string                      `json:"last_error,omitempty"`
	Since              int64                       `json:"since_unix,omitempty"`
	RouteCIDR          string                      `json:"route_cidr,omitempty"`
	SubnetRoutes       []string                    `json:"subnet_routes,omitempty"`
	AllowedCIDR        string                      `json:"allowed_cidr,omitempty"`
	DirectAttempting   bool                        `json:"direct_attempting"`
	NextDirectRetry    time.Time                   `json:"next_direct_retry,omitempty"`
	DHTEnabled         bool                        `json:"dht_enabled"`
	DHTFallbackActive  bool                        `json:"dht_fallback_active"`
	DHTPeers           int                         `json:"dht_peers"`
	RelayReady         bool                        `json:"relay_ready"`
	RelayStandby       bool                        `json:"relay_standby"`
	NATBehaviour       nat.Behaviour               `json:"nat_behaviour"`
	NATMeasuredAt      int64                       `json:"nat_measured_at,omitempty"`
	NATCached          bool                        `json:"nat_cached,omitempty"`
}

func (a *Agent) status() (status Status) {
	status = Status{Phase: PhaseIdle, Path: string(mesh.PathNone), NATBehaviour: nat.BehaviourUnknown}
	profile, paired, _ := loadProfile(a.StateDir)
	if paired {
		status.SubnetRoutes, _ = a.loadSubnets(profile)
		status.Paired = a.Secrets.Has(SecretJoinSecret)
		status.Revoked = profile.RevokedAt != nil
		status.NASID = profile.NASID
		status.NASAddress = profile.NASAddress
		status.NASVirtualIP = profile.NASVirtualIP
	}
	switch {
	case !status.Paired:
		status.Phase = PhaseNotPaired
	case status.Revoked:
		status.Phase = PhaseRevoked
		status.LastError = errRevoked.Error()
	}
	a.mu.Lock()
	current := a.session
	sampled := time.Now()
	a.mu.Unlock()
	defer a.decorateStatus(current, sampled, profile.PairedAt, &status)
	if current == nil {
		return status
	}
	current.mu.Lock()
	status.RoutePlan = current.applied
	controller := current.controller
	status.Phase = current.phase
	status.LastError = current.lastError
	status.NKNAddress = current.nknAddress
	status.NKNConnected = current.nknAddress != ""
	health := current.nknHealth
	status.VirtualIP = current.virtual.String()
	status.Since = current.started.Unix()
	status.RouteCIDR = nasRoute(current.profile.NASVirtualIP)
	revoked := current.revoked
	current.mu.Unlock()
	if health != nil {
		connection := health()
		status.NKNConnection = &connection
		status.NKNConnected = connection.State == "connected"
		if !status.NKNConnected && status.Phase == PhaseWaiting {
			status.Phase = PhaseNKN
		}
	}
	status.Connected = true
	select {
	case <-current.done:
		status.Connected = false
	default:
	}
	if revoked {
		status.Revoked = true
		return status
	}
	if controller == nil {
		return status
	}
	status.RouteChangePending = !slices.Equal(current.configured, status.SubnetRoutes)
	if routes, ok := controller.SubnetOffer(); ok && status.Connected && status.Paired && !status.Revoked {
		status.SubnetOffer = &protocol.SubnetOffer{Routes: append([]string{}, routes...)}
	}
	status.RelayFallback = controller.Metrics().RelayFallbacks
	status.NATBehaviour, status.NATMeasuredAt, status.NATCached = controller.MappingStatus()
	var nas mesh.Snapshot
	for _, peer := range controller.Peers() {
		if peer.DeviceID == current.profile.NASID {
			nas = peer
		}
	}
	status.PeerState = string(nas.State)
	status.ConnectionPhase, status.RecoveryRemaining = controller.ConnectionStatus(current.profile.NASID)
	status.NASName = nas.Name
	if nas.VirtualIP != "" {
		status.NASVirtualIP = nas.VirtualIP
	}
	status.DirectAttempting = nas.DirectAttempting
	status.DirectTransport, status.DirectEndpoint = nas.DirectTransport, nas.DirectEndpoint
	if nas.Relay != nil {
		status.RelayReady, status.RelayStandby = nas.Relay.Open, nas.Relay.Standby
	}
	status.NextDirectRetry = nas.NextDirectRetry
	status.DHTEnabled, status.DHTPeers, _ = controller.DiscoveryStatus()
	status.DHTFallbackActive = status.DHTEnabled && controller.DiscoveryFallbackActive()
	if nas.VirtualIP != "" {
		status.AllowedCIDR = nas.VirtualIP + "/32"
	}
	if nas.LastError != "" && status.LastError == "" {
		status.LastError = nas.LastError
	}
	var stat wireguard.PeerStats
	if nas.WireGuardPublicKey != "" && current.wg != nil {
		stats, _ := current.wg.Stats(context.Background())
		for _, candidate := range stats {
			if candidate.PublicKey == nas.WireGuardPublicKey {
				stat = candidate
			}
		}
	}
	status.Endpoint = stat.Endpoint
	status.LastHandshake = stat.LastHandshake
	status.HandshakeOK = stat.Current
	status.RxBytes = stat.TransferRxBytes
	status.TxBytes = stat.TransferTxBytes
	status.Path = string(mesh.PathNone)
	if status.Phase == PhaseError || status.Phase == PhaseRevoked || !status.Connected {
		// A fresh handshake can outlive a session that was explicitly stopped.
		return status
	}
	switch {
	case stat.Current && nas.Path == mesh.PathDirectWG:
		status.Phase, status.Path = PhaseDirect, string(mesh.PathDirectWG)
	case stat.Current && nas.Path == mesh.PathNKNRelay:
		status.Phase, status.Path = PhaseRelay, string(mesh.PathNKNRelay)
	case status.Phase == PhaseDirect || status.Phase == PhaseRelay:
		status.Phase = PhaseWaiting
	}
	if status.ConnectionPhase == "reconnecting" {
		status.Phase = "reconnecting"
	}
	return status
}

var (
	longHex    = regexp.MustCompile(`[0-9a-fA-F]{24,}`)
	longBase64 = regexp.MustCompile(`[A-Za-z0-9+/_-]{32,}={0,2}`)
)

// redact shortens long identifiers for local logging only. User-facing
// diagnostics are built from a separate allowlist and never copy log lines.
func redact(text string) string {
	shorten := func(match string) string {
		if len(match) <= 12 {
			return match
		}
		return match[:6] + "…" + match[len(match)-4:]
	}
	text = longHex.ReplaceAllStringFunc(text, shorten)
	return longBase64.ReplaceAllStringFunc(text, shorten)
}

func (a *Agent) diagnostics() string {
	status := a.status()
	a.mu.Lock()
	addresses := a.localAddrs // replaced as a slice, never mutated
	a.mu.Unlock()
	var lines []string
	if a.Logs != nil {
		lines = a.Logs.Lines()
	}
	return connectionReport(status, addresses, lines, time.Now())
}

// Build a shareable report from measurements and fixed categories only.
// The UI may display addresses locally. Never copy node, device or NAS
// identifiers, private network ranges, error strings or SDK log lines here.
func connectionReport(s Status, addresses []netip.Addr, lines []string, now time.Time) string {
	var out strings.Builder
	fmt.Fprintf(&out, "NKNGuard Android core %s\n", app.Version)
	fmt.Fprintf(&out, "generated: %s\n", now.UTC().Format(time.RFC3339))
	fmt.Fprintf(&out, "phase: %s  path: %s  step: %s  paired: %t  revoked: %t\n",
		category(s.Phase, PhaseIdle, PhaseConnecting, PhaseNKN, PhaseWaiting, PhaseDirect, PhaseRelay, PhaseError, PhaseRevoked, PhaseNotPaired, "reconnecting"),
		category(s.Path, string(mesh.PathDirectWG), string(mesh.PathNKNRelay), string(mesh.PathNone)), describeConnection(&s).step, s.Paired, s.Revoked)
	if s.RecoveryRemaining > 0 {
		fmt.Fprintf(&out, "retry_remaining_seconds: %d\n", s.RecoveryRemaining)
	}
	v4, v6 := 0, 0
	for _, ip := range addresses {
		if ip.Unmap().Is4() {
			v4++
		} else if ip.Is6() {
			v6++
		}
	}
	fmt.Fprintf(&out, "underlying: ipv4=%d ipv6=%d\n", v4, v6)
	fmt.Fprintf(&out, "routes: configured=%d via_tunnel=%d local=%d mtu=%d\n",
		len(s.SubnetRoutes), len(s.TunnelSubnets), len(s.LocalSubnets), TunnelMTU)
	fmt.Fprintf(&out, "nkn: connected=%t\n", s.NKNConnected)
	if c := s.NKNConnection; c != nil {
		open := 0
		for _, node := range c.Nodes {
			if !node.Closed {
				open++
			}
		}
		fmt.Fprintf(&out, "nkn_check: state=%s sockets_open=%d/%d",
			category(c.State, "checking", "connected", "reconnecting", "closed"), open, len(c.Nodes))
		if !c.LastSuccess.IsZero() {
			fmt.Fprintf(&out, " last_success_age_s=%d latency_ms=%d", max(0, int64(now.Sub(c.LastSuccess).Seconds())), c.LatencyMS)
		}
		if c.LastError != "" {
			fmt.Fprintf(&out, " issue=%s", issueCategory(c.LastError))
		}
		out.WriteByte('\n')
	}
	fmt.Fprintf(&out, "dht: enabled=%t fallback=%t neighbors=%d\n", s.DHTEnabled, s.DHTFallbackActive, s.DHTPeers)
	fmt.Fprintf(&out, "nat_mapping: %s cached=%t (filtering not measured)\n",
		category(string(s.NATBehaviour), string(nat.BehaviourOpen), string(nat.BehaviourEndpointIndependent), string(nat.BehaviourAddressDependent)), s.NATCached)
	fmt.Fprintf(&out, "wireguard: peer_state=%s endpoint_kind=%s fresh=%t rx=%d tx=%d relay_fallbacks=%d",
		category(s.PeerState, string(mesh.StateDiscovered), string(mesh.StateSignaling), string(mesh.StateCandidateExchange), string(mesh.StatePunching), string(mesh.StateWGConnecting), string(mesh.StateDirect), string(mesh.StateRelayConnecting), string(mesh.StateRelay), string(mesh.StateDegraded), string(mesh.StateOffline)),
		endpointKind(s.Endpoint), s.HandshakeOK, s.RxBytes, s.TxBytes, s.RelayFallback)
	if s.LastHandshake > 0 {
		fmt.Fprintf(&out, " handshake_age_s=%d", max(0, now.Unix()-s.LastHandshake))
	}
	out.WriteByte('\n')
	fmt.Fprintf(&out, "paths: probing_direct=%t ice_udp=%t ice_endpoint_kind=%s relay_ready=%t standby=%t\n",
		s.DirectAttempting, s.DirectTransport == "ice-udp", endpointKind(s.DirectEndpoint), s.RelayReady, s.RelayStandby)
	if s.LastError != "" {
		fmt.Fprintf(&out, "last_issue: %s\n", issueCategory(s.LastError))
	}
	if s.FirstHandshakeMS != nil {
		fmt.Fprintf(&out, "first_handshake_ms: %d\n", *s.FirstHandshakeMS)
	}
	if len(s.ConnectionEvents) != 0 {
		out.WriteString("connection_events:")
		for _, event := range s.ConnectionEvents {
			fmt.Fprintf(&out, " +%dms/%s", event.ElapsedMS, category(event.Step, "starting", "nkn", "nas", "endpoint", "direct_probe", "handshake", "relay_handshake", "direct", "relay", "reconnecting", "error", "revoked", "stopped"))
		}
		out.WriteByte('\n')
	}
	counts := make(map[string]int)
	for _, line := range lines {
		if key := issueCategory(line); key != "other" {
			counts[key]++
		}
	}
	if len(counts) > 0 {
		out.WriteString("recent_log_counts:")
		for _, key := range slices.Sorted(maps.Keys(counts)) {
			fmt.Fprintf(&out, " %s=%d", key, counts[key])
		}
		out.WriteByte('\n')
	}
	return out.String()
}

func category(text string, choices ...string) string {
	if slices.Contains(choices, text) {
		return text
	}
	return "unknown"
}

func endpointKind(endpoint string) string {
	if endpoint == "" {
		return "none"
	}
	ap, err := netip.ParseAddrPort(endpoint)
	if err != nil {
		return "unknown"
	}
	ip := ap.Addr().Unmap()
	switch {
	case ip.IsLoopback():
		return "loopback"
	case ip.Is4() && ip.IsPrivate():
		return "private-v4"
	case ip.Is4():
		return "ipv4"
	case ip.IsPrivate():
		return "private-v6"
	default:
		return "ipv6"
	}
}

func issueCategory(line string) string {
	switch {
	case strings.Contains(line, "no known endpoint"):
		return "no_endpoint"
	case strings.Contains(line, "no direct path"):
		return "no_direct_path"
	case strings.Contains(line, "deadline exceeded"), strings.Contains(line, "timeout"), strings.Contains(line, "timed out"), strings.Contains(line, "超时"):
		return "timeout"
	case strings.Contains(line, "connection reset"):
		return "reset"
	case strings.Contains(line, "permission denied"):
		return "permission"
	case strings.Contains(line, "failed to find any peer in table"):
		return "empty_dht"
	case strings.Contains(line, "session closed"):
		return "closed"
	default:
		return "other"
	}
}
