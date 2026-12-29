package mobile

import (
	"slices"
	"time"

	"github.com/Viper-Boss/nknguard/pkg/mesh"
)

// ConnectionEvent contains only a duration and vocabulary defined here.
// No peer identifiers, endpoint strings or arbitrary errors are retained.
type ConnectionEvent struct {
	ElapsedMS int64  `json:"elapsed_ms"`
	Step      string `json:"step"`
	Label     string `json:"label"`
}

type connectionStage struct {
	step, label, hint string
}

const recoveryTimeoutMessage = "恢复超时，连接已停止。点按连接重试。"

// describeConnection interprets existing observations. A saved virtual IP
// or an open NKN socket alone does not establish a path to this NAS.
func describeConnection(s *Status) connectionStage {
	switch {
	case s.Revoked || s.Phase == PhaseRevoked:
		return connectionStage{"revoked", "授权已撤销", "请在 NAS 确认授权，重新配对后再连接。"}
	case s.LastError == recoveryTimeoutMessage || (s.Phase != PhaseError && s.ConnectionPhase == "disconnected"):
		return connectionStage{"error", "连接超时", "请查看最近的连接步骤。网络恢复后可再次连接，原配对已保留。"}
	case s.Phase == PhaseError || s.ConnectionPhase == "disconnected":
		return connectionStage{"error", "连接未完成", "请查看最近的连接步骤，确认网络和 NAS 状态后再试。"}
	case s.Phase == PhaseNotPaired:
		return connectionStage{"not_paired", "尚未配对", "在 NAS 的“配对与授权”中生成二维码，再扫码或粘贴链接。"}
	case !s.Connected || s.Phase == PhaseIdle:
		return connectionStage{"idle", "未连接", "点按连接后启动 VPN。"}
	case s.Phase == "reconnecting" || s.ConnectionPhase == "reconnecting":
		return connectionStage{"reconnecting", "正在恢复连接", "正在重试直连和中继。倒计时结束后会停止尝试，保留配对。"}
	case s.HandshakeOK && s.Path == string(mesh.PathDirectWG):
		if !s.NKNConnected {
			return connectionStage{"direct", "直连握手成功", "直连已建立，NKN 信令仍在恢复。"}
		}
		return connectionStage{"direct", "直连握手成功", "WireGuard 已与 NAS 直接握手。"}
	case s.HandshakeOK && s.Path == string(mesh.PathNKNRelay):
		return connectionStage{"relay", "中继握手成功", "NKN 正在转发加密流量，直连恢复后自动切回。"}
	case s.Phase == PhaseConnecting:
		return connectionStage{"starting", "正在准备 VPN", "正在启动 VPN 并应用路由。"}
	case !s.NKNConnected:
		if s.DHTFallbackActive {
			return connectionStage{"nkn", "正在恢复 NKN", "NKN 消息暂未确认，正在通过 DHT 查找 NAS。"}
		}
		if s.Endpoint != "" {
			return connectionStage{"nkn", "正在验证 NKN", "NKN 消息暂未确认，同时尝试已有的 NAS 地址。"}
		}
		return connectionStage{"nkn", "正在验证 NKN", "等待 NKN 消息回执。若持续等待，可尝试切换网络。"}
	case s.PeerState == "" || s.PeerState == string(mesh.StateUnknown):
		return connectionStage{"nas", "等待 NAS 信息", "NKN 已通，尚未获得可用的 NAS 信息。请确认 NAS 在线且本机已获授权。"}
	case s.RelayReady && !s.RelayStandby:
		return connectionStage{"relay_handshake", "验证中继隧道", "中继会话已建立，正在等待 WireGuard 确认通路。"}
	case s.DirectAttempting:
		return connectionStage{"direct_probe", "探测直连路径", "正在测试 NAS 直连地址，收到有效握手后才会显示已连接。"}
	case s.Endpoint == "":
		return connectionStage{"endpoint", "等待可用端点", "已获得 NAS 信息，正在寻找可用的直连或中继地址。"}
	case s.HandshakeOK:
		return connectionStage{"handshake", "确认传输路径", "已收到 WireGuard 握手，正在确认传输路径。"}
	case s.TxBytes > 0 && s.RxBytes == 0:
		return connectionStage{"handshake", "等待握手回复", "已向 NAS 发送数据，尚未收到 WireGuard 回复。"}
	default:
		return connectionStage{"handshake", "等待握手", "已选定端点，正在等待 WireGuard 握手。"}
	}
}

const maxConnectionEvents = 12

// One history per running core. Only transitions are stored. Milliseconds
// measure when the local status sampler first saw a handshake, not its RTT.
type connectionHistory struct {
	started, sampled time.Time
	pairedAt         time.Time
	events           []ConnectionEvent
	firstHandshake   *int64
	finished         bool
}

func (h *connectionHistory) begin(s *session) {
	if h.started != s.started || !h.pairedAt.Equal(s.profile.PairedAt) {
		*h = connectionHistory{started: s.started, sampled: s.started, pairedAt: s.profile.PairedAt}
		h.add(s.started, "starting", "开始连接")
	}
}

func (h *connectionHistory) add(at time.Time, step, label string) {
	if n := len(h.events); n > 0 && h.events[n-1].Step == step {
		return
	}
	if len(h.events) == maxConnectionEvents {
		copy(h.events, h.events[1:])
		h.events = h.events[:maxConnectionEvents-1]
	}
	h.events = append(h.events, ConnectionEvent{ElapsedMS: at.Sub(h.started).Milliseconds(), Step: step, Label: label})
}

func (a *Agent) decorateStatus(current *session, sampled, pairedAt time.Time, status *Status) {
	if current != nil {
		// A timeout can win while this poll is collecting peer statistics.
		// Never show a stale countdown or a successful path after it.
		current.mu.Lock()
		if current.phase == PhaseError {
			status.Phase, status.LastError = PhaseError, current.lastError
			status.Connected, status.HandshakeOK = false, false
			status.Path = string(mesh.PathNone)
			status.ConnectionPhase, status.RecoveryRemaining = "disconnected", 0
		}
		current.mu.Unlock()
	}
	stage := describeConnection(status)
	status.ConnectionStep, status.ConnectionHint = stage.step, stage.hint
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.session != current {
		return // a late sample must not contaminate a replacement session
	}
	h := &a.history
	if current == nil {
		// A new pairing in this core must not inherit a previous connection.
		if status.Phase == PhaseNotPaired || !h.pairedAt.Equal(pairedAt) {
			*h = connectionHistory{}
			return
		}
	} else {
		h.begin(current)
		// Polls from the UI and the one-second sampler can overlap.
		if !h.finished && !sampled.Before(h.sampled) {
			h.sampled = sampled
			h.add(sampled, stage.step, stage.label)
			if h.firstHandshake == nil && status.Connected && status.HandshakeOK && !status.Revoked {
				ms := sampled.Sub(h.started).Milliseconds()
				h.firstHandshake = &ms
			}
		}
	}
	status.ConnectionEvents = slices.Clone(h.events)
	if h.firstHandshake != nil {
		ms := *h.firstHandshake
		status.FirstHandshakeMS = &ms
	}
}

func (s *session) finishConnectionHistory() {
	s.mu.Lock()
	phase, revoked, message := s.phase, s.revoked, s.lastError
	s.mu.Unlock()
	a := s.agent
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.session != s {
		return
	}
	h := &a.history
	h.begin(s)
	if h.finished {
		return
	}
	now := time.Now()
	// A revoke or a startup error can stop the worker between two ticks.
	if revoked || phase == PhaseRevoked || phase == PhaseError {
		stage := describeConnection(&Status{Phase: phase, Revoked: revoked, LastError: message})
		h.add(now, stage.step, stage.label)
	}
	h.add(now, "stopped", "连接已停止")
	h.finished = true
}
