//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows"

	"github.com/Viper-Boss/nknguard/internal/app"
	"github.com/Viper-Boss/nknguard/internal/state"
	"github.com/Viper-Boss/nknguard/pkg/diagnostics"
	"github.com/Viper-Boss/nknguard/pkg/mesh"
	"github.com/Viper-Boss/nknguard/pkg/usagestats"
	"github.com/Viper-Boss/nknguard/pkg/wireguard"
)

type clientWindow struct {
	installingDependency bool
	mu                   sync.Mutex
	globals              globals
	pairing              bool
	connecting           bool
	disconnecting        bool
	launchDone           chan struct{}
	background           windows.Handle
	connectSince         time.Time
	message              string
	pairCode             string
	nasAddress           string
	errorMessage         string
	// usage is the anonymous usage-statistics reporter; nil if unavailable.
	usage *usagestats.Reporter
}

func (w *clientWindow) update(fn func()) {
	w.mu.Lock()
	defer w.mu.Unlock()
	fn()
}

func (w *clientWindow) snapshot() map[string]any {
	w.mu.Lock()
	pairing, connecting, connectSince, message, pairCode, nasAddress, errorMessage :=
		w.pairing, w.connecting, w.connectSince, w.message, w.pairCode, w.nasAddress, w.errorMessage
	installingDependency := w.installingDependency
	disconnecting := w.disconnecting
	w.mu.Unlock()
	cfg, _, err := loadConfig(w.globals)
	result := map[string]any{
		"installing_dependency": installingDependency, "paired": false, "connected": false, "pairing": pairing,
		"connecting": connecting, "message": message,
		"disconnecting": disconnecting,
		"pair_code":     pairCode, "nas_address": nasAddress,
		"error": errorMessage, "path": "none",
	}
	if err != nil {
		result["error"] = err.Error()
		return result
	}
	tools, reason := wireguard.NewHostManager(nil, cfg.WireGuard.Interface, cfg.Paths.StateDir).Supported(context.Background())
	result["route_cidr"] = cfg.OverlayPrefix().String()
	result["tools_missing"] = tools == wireguard.StateToolsMissing
	result["tools_reason"] = reason
	current, err := state.New(cfg.Paths.StateDir).LoadMembership()
	if err == nil && current.NetworkID != "" {
		result["paired"] = true
		result["device_id"] = current.DeviceID
		result["network_id"] = current.NetworkID
		if routes, loadErr := state.New(cfg.Paths.StateDir).LoadSubnets(current.NetworkID, current.DeviceID); loadErr == nil {
			result["subnet_routes"] = strings.Join(routes, "、")
			result["subnet_overlap"] = len(wireguard.SubnetConflicts(routes, wireguard.LocalPrefixes(cfg.OverlayPrefix()))) > 0
		}
		if len(cfg.Discovery.StaticPeers) > 0 {
			result["nas_address"] = cfg.Discovery.StaticPeers[0]
		}
	}
	status, err := app.NewClient(cfg.Paths.Socket).Status()
	if err == nil {
		w.update(func() { w.connecting = false })
		applyDaemonStatus(result, current, status)
	} else if !connecting {
		if cleanupErr := app.CheckShutdown(cfg.Paths.StateDir); cleanupErr != nil {
			result["cleanup_failed"] = true
			result["error"] = cleanupErr.Error()
			result["message"] = "隧道清理尚未确认完成，请点击“重试清理”并允许管理员操作。"
		}
	} else if connecting {
		errorPath := filepath.Join(os.Getenv("LOCALAPPDATA"), "NKNGuard", "last-error.txt")
		if raw, readErr := os.ReadFile(errorPath); readErr == nil && len(raw) > 0 {
			w.update(func() { w.connecting = false; w.errorMessage = strings.TrimSpace(string(raw)) })
			result["connecting"] = false
			result["error"] = strings.TrimSpace(string(raw))
		} else if time.Since(connectSince) > 45*time.Second {
			message := "连接超时；请确认已安装 WireGuard，并检查 Windows 管理员授权"
			w.update(func() { w.connecting = false; w.errorMessage = message })
			result["connecting"] = false
			result["error"] = message
		}
	}
	return result
}

// connected means the local daemon can be stopped. Only a confirmed path to
// the paired owner enables opening the NAS or copying its IP.
func applyDaemonStatus(view map[string]any, current state.Membership, status diagnostics.Status) {
	view["connected"], view["connecting"] = true, false
	view["local_nkn_address"], view["virtual_ip"] = status.NKNAddress, status.VirtualIP
	view["wireguard_state"], view["path"] = string(status.WireGuard.State), "none"
	var owner mesh.Snapshot
	if len(current.Members) == 1 {
		owner.DeviceID = current.Members[0]
	}
	for _, p := range status.Peers {
		if (owner.DeviceID != "" && p.DeviceID == owner.DeviceID) || (owner.DeviceID == "" && len(status.Peers) == 1 && len(current.Members) == 0) {
			owner = p
			break
		}
	}
	conn := status.ConnectionFor(owner, true)
	if (current.NetworkID != "" && current.NetworkID != status.NetworkID) || (current.DeviceID != "" && current.DeviceID != status.DeviceID) {
		conn = diagnostics.Connection{Step: "error", Label: "当前连接与配对信息不符", Hint: "请断开当前隧道，确认配对信息后重新连接。"}
	}
	view["phase"], view["connection_label"], view["connection_hint"] = conn.Step, conn.Label, conn.Hint
	if (conn.Step == "direct" && owner.Path == mesh.PathDirectWG) || (conn.Step == "relay" && owner.Path == mesh.PathNKNRelay) {
		// stateText expects the built-in string type, not mesh.PathType.
		view["path"] = string(owner.Path)
		view["nas_address"], view["nas_ip"] = owner.NKNAddress, owner.VirtualIP
		if owner.VirtualIP != "" {
			view["allowed_cidr"] = owner.VirtualIP + "/32"
		}
	}
	var details []string
	if conn.FirstHandshakeMS != nil {
		details = append(details, fmt.Sprintf("首握手 %.1f 秒", float64(*conn.FirstHandshakeMS)/1000))
	} else if conn.ElapsedMS != nil {
		details = append(details, fmt.Sprintf("耗时 %d 秒", *conn.ElapsedMS/1000))
	}
	if conn.Remaining > 0 {
		details = append(details, fmt.Sprintf("剩余 %d 秒", conn.Remaining))
	}
	view["timing"] = strings.Join(details, " · ")
}

type pairProgress struct{ window *clientWindow }

var codePattern = regexp.MustCompile("验证码 ([0-9]{6})")

func (p pairProgress) Write(raw []byte) (int, error) {
	message := strings.TrimSpace(string(raw))
	p.window.update(func() {
		p.window.message = message
		if matched := codePattern.FindStringSubmatch(message); len(matched) == 2 {
			p.window.pairCode = matched[1]
		}
	})
	return len(raw), nil
}

func (w *clientWindow) pair(invitation, name string) error {
	invite, err := app.ParsePairInvite(invitation)
	if err != nil {
		return err
	}
	cfg, _, err := loadConfig(w.globals)
	if err != nil {
		return err
	}
	current, err := state.New(cfg.Paths.StateDir).LoadMembership()
	if err != nil {
		return err
	}
	if current.NetworkID != "" {
		return errors.New("这台电脑已经配对；请先断开原有网络")
	}
	if name != "" {
		cfg.Device.Name = name
	}
	w.mu.Lock()
	if w.pairing {
		w.mu.Unlock()
		return errors.New("已有配对申请正在进行")
	}
	w.pairing = true
	w.pairCode = ""
	w.nasAddress = invite.NASAddress
	w.errorMessage = ""
	w.message = "正在向 NAS 发送配对申请…"
	w.mu.Unlock()
	go func() {
		ctx, cancel := context.WithDeadline(context.Background(), invite.ExpiresAt)
		defer cancel()
		result, err := app.PairDevice(ctx, cfg, invitation, pairProgress{window: w})
		if err == nil {
			cfg.Discovery.StaticPeers = append(cfg.Discovery.StaticPeers, result.NASAddress)
			err = writeConfig(w.globals, cfg, result.NetworkID)
		}
		w.update(func() {
			w.pairing = false
			if err != nil {
				w.errorMessage = err.Error()
				w.message = "配对未完成"
			} else {
				w.message = "NAS 已批准，可以连接"
				w.pairCode = ""
				w.nasAddress = result.NASAddress
			}
		})
	}()
	return nil
}

func (w *clientWindow) connect() error {
	cfg, _, err := loadConfig(w.globals)
	if err != nil {
		return err
	}
	current, err := state.New(cfg.Paths.StateDir).LoadMembership()
	if err != nil || current.NetworkID == "" {
		return errors.New("请先完成 NAS 配对")
	}
	if _, err := app.NewClient(cfg.Paths.Socket).Status(); err == nil {
		return nil
	}
	if toolState, _ := wireguard.NewHostManager(nil, cfg.WireGuard.Interface, cfg.Paths.StateDir).Supported(context.Background()); toolState == wireguard.StateToolsMissing {
		return errors.New("请先点击“安装 WireGuard”，从官网安装后再连接")
	}
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	w.mu.Lock()
	if w.launchDone != nil {
		select {
		case <-w.launchDone:
		default:
			w.mu.Unlock()
			return errors.New("请先完成或取消管理员授权")
		}
	}
	if w.connecting || w.disconnecting {
		w.mu.Unlock()
		return errors.New("连接操作尚未完成")
	}
	if w.background != 0 {
		code, waitErr := windows.WaitForSingleObject(w.background, 0)
		if waitErr != nil || code != windows.WAIT_OBJECT_0 {
			w.mu.Unlock()
			return errors.New("后台仍在运行，请先断开")
		}
		_ = windows.CloseHandle(w.background)
		w.background = 0
	}
	done := make(chan struct{})
	w.launchDone = done
	w.connecting = true
	w.connectSince = time.Now()
	w.errorMessage = ""
	w.message = "正在请求管理员权限并建立连接…"
	w.mu.Unlock()
	_ = os.Remove(filepath.Join(os.Getenv("LOCALAPPDATA"), "NKNGuard", "last-error.txt"))
	handle, err := runElevated(executable, w.globals.configPath)
	w.mu.Lock()
	w.background = handle
	if err != nil {
		w.connecting = false
		w.errorMessage = err.Error()
	}
	close(done)
	w.mu.Unlock()
	return err
}

func (w *clientWindow) disconnect() error {
	cfg, _, err := loadConfig(w.globals)
	if err != nil {
		return err
	}
	w.mu.Lock()
	if w.disconnecting {
		w.mu.Unlock()
		return errors.New("正在断开，请稍后")
	}
	w.disconnecting = true
	done := w.launchDone
	w.mu.Unlock()
	defer w.update(func() { w.disconnecting = false })
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if done != nil {
		select {
		case <-done:
		case <-ctx.Done():
			return errors.New("请完成或取消管理员授权后，再退出")
		}
	}
	w.mu.Lock()
	handle := w.background
	w.mu.Unlock()
	retryCleanup := app.CheckShutdown(cfg.Paths.StateDir) != nil
	err = waitForClientStop(ctx, func() (bool, error) {
		if handle == 0 {
			return true, nil
		}
		code, err := windows.WaitForSingleObject(handle, 0)
		return code == windows.WAIT_OBJECT_0, err
	}, app.NewClient(cfg.Paths.Socket).Down)
	if err == nil {
		err = app.CheckShutdown(cfg.Paths.StateDir)
	}
	if err != nil && retryCleanup && ctx.Err() == nil {
		// waitForClientStop must first confirm that the old process exited.
		if handle != 0 {
			code, waitErr := windows.WaitForSingleObject(handle, 0)
			if waitErr != nil || code != windows.WAIT_OBJECT_0 {
				return err
			}
		}
		executable, exeErr := os.Executable()
		if exeErr != nil {
			return exeErr
		}
		repair, repairErr := runElevatedCommand(executable, w.globals.configPath, "cleanup")
		if repairErr != nil {
			return repairErr
		}
		w.update(func() {
			if w.background != 0 {
				_ = windows.CloseHandle(w.background)
			}
			w.background = repair
		})
		err = waitForClientStop(ctx, func() (bool, error) {
			code, waitErr := windows.WaitForSingleObject(repair, 0)
			return code == windows.WAIT_OBJECT_0, waitErr
		}, app.NewClient(cfg.Paths.Socket).Down)
		if err == nil {
			var exitCode uint32
			if codeErr := windows.GetExitCodeProcess(repair, &exitCode); codeErr != nil {
				err = codeErr
			} else if exitCode != 0 {
				err = errors.New("清理程序未成功完成，请查看诊断日志后重试")
			} else {
				err = app.CheckShutdown(cfg.Paths.StateDir)
			}
		}
	}
	if err == nil {
		w.update(func() {
			if w.background != 0 {
				_ = windows.CloseHandle(w.background)
				w.background = 0
			}
			w.launchDone = nil
			w.connecting = false
			w.message = "已断开"
			w.errorMessage = ""
		})
	}
	return err
}

// clientUsageReporter counts this computer in the anonymous usage statistics
// while the window is open. The background service shares the same state
// file, so the switch applies to both.
func clientUsageReporter(g globals) *usagestats.Reporter {
	cfg, _, err := loadConfig(g)
	if err != nil {
		return nil
	}
	node, err := app.OpenNode(cfg)
	if err != nil {
		return nil
	}
	return app.NewUsageReporter(cfg, node.Keystore, nil)
}
