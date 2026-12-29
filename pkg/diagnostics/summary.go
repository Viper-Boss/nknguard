package diagnostics

import (
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"

	"github.com/Viper-Boss/nknguard/pkg/mesh"
	"github.com/Viper-Boss/nknguard/pkg/wireguard"
)

// This schema deliberately has no free-form inputs. Keys of Connections are
// device IDs and are never copied into the exported array.
type bundleConnection struct {
	Step             string   `json:"connection_step"`
	Issue            string   `json:"issue,omitempty"`
	ElapsedMS        *int64   `json:"elapsed_ms,omitempty"`
	FirstHandshakeMS *int64   `json:"first_handshake_ms,omitempty"`
	Remaining        int64    `json:"recovery_remaining_seconds,omitempty"`
	EndpointKind     string   `json:"endpoint_kind"`
	Received         bool     `json:"received"`
	Sent             bool     `json:"sent"`
	PunchRounds      int      `json:"punch_rounds"`
	RecentStates     []string `json:"recent_states,omitempty"`
}

type bundleStatus struct {
	Version      string             `json:"version,omitempty"`
	NKNConnected bool               `json:"nkn_connected"`
	NKNLatencyMS int64              `json:"nkn_latency_ms,omitempty"`
	NKNClients   int                `json:"nkn_clients"`
	NKNClosed    int                `json:"nkn_closed"`
	WireGuard    string             `json:"wireguard_state"`
	DHTFallback  bool               `json:"dht_fallback_active"`
	DHTPeers     int                `json:"dht_peers"`
	DHTRoutes    int                `json:"dht_routes"`
	Peers        int                `json:"peers"`
	Connections  []bundleConnection `json:"connections"`
}

var releaseVersion = regexp.MustCompile(`^v?[0-9]{1,3}\.[0-9]{1,4}\.[0-9]{1,4}(-(rc|alpha|beta|preview)\.[0-9]{1,4})?$`)

func enum(value string, allowed ...string) string {
	for _, item := range allowed {
		if value == item {
			return item
		}
	}
	return "other"
}

func endpointKind(addr string) string {
	if addr == "" {
		return "none"
	}
	ep, err := netip.ParseAddrPort(addr)
	if err != nil {
		return "unknown"
	}
	ip := ep.Addr().Unmap()
	if ip.IsLoopback() {
		return "loopback"
	}
	if ip.Is4() {
		return "ipv4"
	}
	return "ipv6"
}

func summaryStatus(s Status) bundleStatus {
	out := bundleStatus{
		NKNConnected: s.NKNConnected, NKNLatencyMS: int64(s.NKNConnection.LatencyMS),
		NKNClients:  len(s.NKNConnection.Nodes),
		DHTFallback: s.DHTFallbackActive, DHTPeers: s.DHTPeers, DHTRoutes: s.DHTRoutes,
		WireGuard: enum(string(s.WireGuard.State), "up", "down", "unsupported", "tools_missing", "disabled", "error"),
		Peers:     len(s.Peers), Connections: make([]bundleConnection, 0, len(s.Connections)),
	}
	if releaseVersion.MatchString(s.Version) {
		out.Version = s.Version
	}
	for _, node := range s.NKNConnection.Nodes {
		if node.Closed {
			out.NKNClosed++
		}
	}
	peers := make(map[string]mesh.Snapshot, len(s.Peers))
	stats := make(map[string]wireguard.PeerStats, len(s.WireGuard.Peers))
	for _, p := range s.Peers {
		peers[p.DeviceID] = p
	}
	for _, st := range s.WireGuard.Peers {
		if st.PublicKey != "" {
			stats[st.PublicKey] = st
		}
	}
	for id, conn := range s.Connections {
		peer := peers[id]
		stat := stats[peer.WireGuardPublicKey]
		endpoint := stat.Endpoint
		if endpoint == "" || peer.DirectTransport == "ice-udp" && conn.Step == "direct" {
			endpoint = peer.Endpoint
		}
		entry := bundleConnection{
			Step:      enum(conn.Step, "not_paired", "idle", "starting", "nkn", "nas", "endpoint", "direct_probe", "handshake", "relay_handshake", "direct", "relay", "reconnecting", "revoked", "error"),
			Issue:     enum(conn.Issue, "", "timeout", "recovery_timeout", "path_lost", "nkn_unconfirmed", "wg_unavailable", "wg_setup", "wg_down", "no_peer", "no_endpoint", "no_reply", "relay_timeout", "permission"),
			ElapsedMS: conn.ElapsedMS, FirstHandshakeMS: conn.FirstHandshakeMS, Remaining: conn.Remaining,
			EndpointKind: endpointKind(endpoint), Received: stat.TransferRxBytes > 0, Sent: stat.TransferTxBytes > 0, PunchRounds: peer.PunchRounds,
		}
		for _, transition := range peer.History[max(0, len(peer.History)-12):] {
			entry.RecentStates = append(entry.RecentStates, enum(string(transition.To), "UNKNOWN", "DISCOVERED", "SIGNALING", "CANDIDATE_EXCHANGE", "PUNCHING", "WG_CONNECTING", "DIRECT", "RELAY_CONNECTING", "RELAY", "DEGRADED", "OFFLINE"))
		}
		out.Connections = append(out.Connections, entry)
	}
	return out
}

func summaryReport(input Report) Report {
	out := Report{GeneratedAt: input.GeneratedAt}
	for _, check := range input.Checks {
		name := enum(check.Name, "daemon", "last shutdown", "WireGuard", "NKN")
		level := enum(string(check.Level), string(LevelOK), string(LevelWarn), string(LevelFail))
		out.Add(name, Level(level), "")
	}
	return out
}

func summaryLogs(lines []string) string {
	counts := make(map[string]int)
	for _, line := range lines {
		lower := strings.ToLower(line)
		switch {
		case strings.Contains(lower, "no known endpoint"):
			counts["no_endpoint"]++
		case strings.Contains(lower, "no direct path"):
			counts["no_direct_path"]++
		case strings.Contains(lower, "deadline exceeded"), strings.Contains(lower, "timeout"), strings.Contains(lower, "timed out"), strings.Contains(lower, "超时"):
			counts["timeout"]++
		case strings.Contains(lower, "connection reset"):
			counts["reset"]++
		case strings.Contains(lower, "permission denied"), strings.Contains(lower, "access is denied"):
			counts["permission"]++
		case strings.Contains(lower, "failed to find any peer in table"):
			counts["empty_dht"]++
		case strings.Contains(lower, "session closed"):
			counts["closed"]++
		case strings.Contains(lower, "level=error"), strings.Contains(lower, "level=warn"):
			counts["other"]++
		}
	}
	keys := make([]string, 0, len(counts))
	for key := range counts {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var out strings.Builder
	fmt.Fprintf(&out, "sample_lines=%d\n", len(lines))
	for _, key := range keys {
		fmt.Fprintf(&out, "%s=%d\n", key, counts[key])
	}
	return out.String()
}
