package diagnostics

import (
	"strings"
	"time"

	"github.com/Viper-Boss/nknguard/pkg/mesh"
	"github.com/Viper-Boss/nknguard/pkg/wireguard"
)

// Connection uses the same stage codes as the Android client. Times are
// measured by this node, so the two ends may observe different durations.
type Connection struct {
	Step             string `json:"connection_step"`
	Label            string `json:"connection_label"`
	Hint             string `json:"connection_hint"`
	Issue            string `json:"issue,omitempty"`
	ElapsedMS        *int64 `json:"elapsed_ms,omitempty"`
	FirstHandshakeMS *int64 `json:"first_handshake_ms,omitempty"`
	Remaining        int64  `json:"recovery_remaining_seconds,omitempty"`
}

// ObserveConnections only combines snapshots. Rendering the dashboard or
// exporting a report must not issue network probes or extend a retry lease.
func (s *Status) ObserveConnections(c *mesh.Controller, now time.Time) {
	s.Connections = make(map[string]Connection, len(s.Peers))
	stats := make(map[string]wireguard.PeerStats, len(s.WireGuard.Peers))
	for _, stat := range s.WireGuard.Peers {
		if stat.PublicKey != "" {
			stats[stat.PublicKey] = stat
		}
	}
	for i := range s.Peers {
		p := &s.Peers[i]
		o := c.ConnectionObservation(p.DeviceID, now)
		p.ConnectionPhase, p.RecoveryRemaining = o.Phase, o.Remaining
		s.Connections[p.DeviceID] = s.describeConnection(*p, stats[p.WireGuardPublicKey], o, c.Config.ClientDevice, now)
	}
	// A client can spend its entire connection budget waiting for an owner
	// record. A cached address by itself is not such a record.
	// The local API starts before the credential owner is initialized. Use
	// the client-wide lease until a peer record can be matched by ID.
	if c.Config.ClientDevice && len(s.Peers) == 0 {
		o := c.ConnectionObservation("", now)
		s.Connections[""] = s.describeConnection(mesh.Snapshot{}, wireguard.PeerStats{}, o, true, now)
	}
}

// ConnectionFor also works with older daemons that return raw snapshots.
func (s *Status) ConnectionFor(p mesh.Snapshot, client bool) Connection {
	if conn, ok := s.Connections[p.DeviceID]; ok {
		return conn
	}
	if conn, ok := s.Connections[""]; client && ok && len(s.Peers) == 0 {
		return conn
	}
	var stat wireguard.PeerStats
	for _, candidate := range s.WireGuard.Peers {
		if candidate.PublicKey != "" && candidate.PublicKey == p.WireGuardPublicKey {
			stat = candidate
			break
		}
	}
	o := mesh.ConnectionObservation{Phase: p.ConnectionPhase, Remaining: p.RecoveryRemaining}
	return s.describeConnection(p, stat, o, client, time.Now())
}

func elapsedMS(start, end time.Time) *int64 {
	if start.IsZero() || end.Before(start) {
		return nil
	}
	ms := end.Sub(start).Milliseconds()
	return &ms
}

func (s *Status) describeConnection(p mesh.Snapshot, stat wireguard.PeerStats, o mesh.ConnectionObservation, client bool, now time.Time) Connection {
	end := now
	if !o.EndedAt.IsZero() {
		end = o.EndedAt
	}
	result := Connection{
		ElapsedMS:        elapsedMS(o.ObservedAt, end),
		FirstHandshakeMS: elapsedMS(o.ObservedAt, o.ConfirmedAt),
		Remaining:        o.Remaining,
	}
	stage := func(step, label, hint, issue string) Connection {
		result.Step, result.Label, result.Hint, result.Issue = step, label, hint, issue
		return result
	}
	fresh := stat.Current && stat.LastHandshake > 0 && s.WireGuard.State == wireguard.StateUp
	wgError := strings.ToLower(s.WireGuard.Error)
	lastError := strings.ToLower(p.LastError)
	switch {
	case o.TimedOut:
		if !o.ConfirmedAt.IsZero() {
			return stage("error", "恢复超时", "重试已停止。网络恢复后可从客户端重新连接，原配对保留。", "recovery_timeout")
		}
		return stage("error", "连接超时", "未能及时确认链路。请检查双方网络和授权，断开后再连接。", "timeout")
	case o.Phase == "disconnected":
		return stage("idle", "已断开", "本次连接已结束，保留原配对。", "")
	case o.Phase == "reconnecting":
		return stage("reconnecting", "正在恢复连接", "正在重试直连和中继，倒计时结束后停止。", "path_lost")
	case fresh && p.Path == mesh.PathDirectWG:
		result.Remaining = 0
		if !s.NKNConnected {
			return stage("direct", "直连握手成功", "直连已建立，NKN 信令仍在恢复。", "nkn_unconfirmed")
		}
		return stage("direct", "直连握手成功", "WireGuard 已确认直连。", "")
	case fresh && p.Path == mesh.PathNKNRelay:
		result.Remaining = 0
		return stage("relay", "中继握手成功", "NKN 正在转发加密流量，直连恢复后自动切回。", "")
	case !client && o.Phase == "idle" && p.Path != mesh.PathDirectWG && p.Path != mesh.PathNKNRelay:
		return stage("idle", "等待客户端连接", "客户端发起连接后显示进度。", "")
	case s.WireGuard.State != wireguard.StateUp && (strings.Contains(wgError, "permission denied") || strings.Contains(wgError, "access is denied") || strings.Contains(wgError, "operation not permitted")):
		return stage("error", "WireGuard 权限不足", "请确认管理员权限和隧道服务权限。", "permission")
	case s.WireGuard.State == wireguard.StateToolsMissing || s.WireGuard.State == wireguard.StateUnsupported:
		return stage("error", "WireGuard 不可用", "请检查系统对 WireGuard 的支持及工具安装情况。", "wg_unavailable")
	case s.WireGuard.State == wireguard.StateError || s.WireGuard.State == wireguard.StateDisabled:
		return stage("error", "隧道未启动", "请检查 WireGuard 配置和启动权限。", "wg_setup")
	case s.WireGuard.State == wireguard.StateDown:
		return stage("starting", "正在准备隧道", "尚未检测到 WireGuard 接口。若持续等待，请检查启动权限。", "wg_down")
	case !s.NKNConnected:
		if s.DHTFallbackActive {
			return stage("nkn", "正在恢复 NKN", "NKN 消息尚未确认，已启用 DHT 辅助发现。", "nkn_unconfirmed")
		}
		return stage("nkn", "正在验证 NKN", "等待 NKN 消息回执。若持续等待，可尝试切换网络。", "nkn_unconfirmed")
	case p.State == "" || p.State == mesh.StateUnknown:
		if client {
			return stage("nas", "等待 NAS 信息", "NKN 已通，请确认 NAS 在线且本机已获授权。", "no_peer")
		}
		return stage("nas", "等待设备信息", "NKN 已通，尚未收到可用的客户端信息。", "no_peer")
	case p.Relay != nil && p.Relay.Open && !p.Relay.Standby:
		return stage("relay_handshake", "验证中继隧道", "中继会话已建立，等待 WireGuard 确认通路。", "")
	case p.DirectAttempting:
		return stage("direct_probe", "探测直连路径", "正在尝试直连，收到有效握手后才会显示已连接。", "")
	case p.State == mesh.StateDegraded && strings.HasPrefix(lastError, "relay:") && (strings.Contains(lastError, "timeout") || strings.Contains(lastError, "deadline exceeded") || strings.Contains(lastError, "timed out")):
		return stage("endpoint", "上次中继连接超时", "暂未建立可用路径。请检查双方网络，等待下一次尝试。", "relay_timeout")
	case stat.Endpoint == "" && p.Endpoint == "":
		return stage("endpoint", "等待可用端点", "已获得设备信息，正在寻找可用的直连或中继地址。", "no_endpoint")
	case fresh:
		return stage("handshake", "确认传输路径", "已收到 WireGuard 握手，正在确认传输路径。", "")
	case stat.TransferTxBytes > 0 && stat.TransferRxBytes == 0:
		return stage("handshake", "等待握手回复", "已发送数据，尚未收到 WireGuard 回复。", "no_reply")
	default:
		return stage("handshake", "等待握手", "已选定端点，正在等待 WireGuard 握手。", "")
	}
}
