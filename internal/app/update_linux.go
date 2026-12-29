//go:build linux

package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/Viper-Boss/nknguard/internal/config"
	"github.com/Viper-Boss/nknguard/pkg/releaseupdate"
)

func updateKind() string {
	exe, _ := os.Executable()
	installed, err := filepath.EvalSymlinks("/var/apps/nknguard/target/bin/nknguard")
	if err == nil && installed == exe {
		return "fnos"
	}
	return "linux"
}

func updateSupported(cfg config.Config) bool {
	if os.Geteuid() != 0 || cfg.SourceFile == "" {
		return false
	}
	if _, err := exec.LookPath("systemd-run"); err != nil {
		return false
	}
	if updateKind() == "fnos" {
		info, err := os.Stat(fnosCenterSocket)
		return err == nil && info.Mode()&os.ModeSocket != 0
	}
	_, err := os.Stat("/etc/systemd/system/nknguard.service")
	return err == nil
}

func launchUpdate(cfg config.Config, dir string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, "systemd-run", "--quiet", "--collect", "--unit=nknguard-update-"+filepath.Base(dir), "--property=StandardOutput=null", "--property=StandardError=null", exe,
		"--config", cfg.SourceFile, "--state-dir", cfg.Paths.StateDir, "--socket", cfg.Paths.Socket, "update-apply", dir).Run()
}

// ApplyUpdate runs in a separate transient service so stopping the main daemon
// cannot kill the update or rollback. It accepts only root-owned staged jobs.
func ApplyUpdate(cfg config.Config, dir string) (resultErr error) {
	if !updateSupported(cfg) {
		return errors.New("unsupported installation")
	}
	root := filepath.Join(cfg.Paths.StateDir, "updates")
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return err
	}
	realDir, err := filepath.EvalSymlinks(dir)
	if err != nil || filepath.Dir(realDir) != realRoot || !strings.HasPrefix(filepath.Base(realDir), "job-") {
		return errors.New("update job outside private staging directory")
	}
	st, err := os.Stat(realDir)
	if err != nil {
		return err
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != 0 || st.Mode().Perm()&0o077 != 0 {
		return errors.New("update job must be private and owned by root")
	}
	lock := filepath.Join(realRoot, "apply.lock")
	f, err := os.OpenFile(lock, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return errors.New("another update is running")
	}
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	statePath := filepath.Join(cfg.Paths.StateDir, "update-result.json")
	var next, taskID string
	writeState := func(state, message string) {
		raw, _ := json.Marshal(map[string]any{"state": state, "message": message, "time": time.Now().UTC(), "version": next, "task_id": taskID})
		tmp := statePath + ".tmp"
		if os.WriteFile(tmp, raw, 0o600) == nil {
			_ = os.Rename(tmp, statePath)
		}
	}
	writeState("verifying", "正在验证更新包")
	defer func() {
		if errors.Is(resultErr, errFnosCancelled) {
			writeState("cancelled", resultErr.Error())
		} else if resultErr != nil {
			writeState("failed", resultErr.Error())
		}
		_ = os.RemoveAll(realDir)
	}()
	staged, err := os.MkdirTemp(realDir, "verified-")
	if err != nil {
		return err
	}
	_, next, err = releaseupdate.StageBundle(filepath.Join(realDir, "incoming.zip"), staged, Version, updateKind(), runtime.GOARCH)
	if err != nil {
		return err
	}
	payload := filepath.Join(staged, "payload")
	if updateKind() == "fnos" {
		fpk := filepath.Join(staged, "update.fpk")
		if err := os.Rename(payload, fpk); err != nil {
			return err
		}
		writeState("installing", "正在通过飞牛应用中心升级并核验版本")
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
		defer cancel()
		client := newFnosUpgradeClient(fnosCenterSocket, cfg.Paths.Socket)
		defer client.http.CloseIdleConnections()
		client.confirm = func(ctx context.Context, version, fp string) error {
			if err := waitFnosConfirmation(ctx, cfg.Paths.StateDir, version, fp, 3*time.Minute); err != nil {
				return err
			}
			writeState("installing", "已确认本次安装，正在复核飞牛指纹")
			return nil
		}
		if err := client.upgrade(ctx, fpk, next, func(id string) {
			taskID = id
			writeState("installing", "正在等待飞牛升级任务与服务就绪")
		}); err != nil {
			return err
		}
		writeState("complete", "已更新到 "+next+"，安装版本与运行版本均已确认")
		return nil
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	unit, err := exec.CommandContext(ctx, "systemctl", "show", "nknguard.service", "-p", "ExecStart", "--value").Output()
	if err != nil || !strings.Contains(string(unit), "path="+exe+" ;") || !strings.Contains(string(unit), cfg.SourceFile) {
		return errors.New("systemd service does not match the current executable and configuration")
	}
	control := func(ctx context.Context, action string) error {
		return exec.CommandContext(ctx, "systemctl", action, "nknguard.service").Run()
	}
	healthy := func() bool {
		conn, err := net.DialTimeout("unix", cfg.Paths.Socket, time.Second)
		if err != nil {
			return false
		}
		_ = conn.Close()
		status, err := NewClient(cfg.Paths.Socket).Status()
		return err == nil && strings.TrimPrefix(status.Version, "v") == strings.TrimPrefix(next, "v")
	}
	err = replaceService(ctx, exe, payload, control, healthy, 30*time.Second, func() {
		writeState("installing", "正在更新服务，配对和配置保持不变")
	})
	if err == nil {
		writeState("complete", "已更新到 "+next+"；上一版程序保留为 .previous")
	}
	return err
}

func replaceService(ctx context.Context, exe, payload string, control func(context.Context, string) error, healthy func() bool, wait time.Duration, installing func()) error {
	// Keep the replacement on the executable's filesystem for atomic rename.
	replacement := exe + ".update"
	if err := copyUpdateFile(payload, replacement); err != nil {
		return err
	}
	defer os.Remove(replacement)
	backup := exe + ".previous"
	// Keep the installed path present until the single atomic replacement.
	// A power interruption while preparing the backup still leaves the old executable.
	if err := copyUpdateFile(exe, backup+".new"); err != nil {
		return err
	}
	defer os.Remove(backup + ".new")
	if err := os.Rename(backup+".new", backup); err != nil {
		return err
	}
	installing()
	if err := control(ctx, "stop"); err != nil {
		// systemctl can time out after the stop job has already been queued.
		restore, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if restart := control(restore, "start"); restart != nil {
			return fmt.Errorf("stop failed (%v), original service restart failed: %w", err, restart)
		}
		return fmt.Errorf("stop service: %w", err)
	}
	rollback := func(cause error) error {
		// A timed-out start must not also disable rollback.
		stop, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		_ = control(stop, "stop")
		cancel()
		if err := os.Rename(backup, exe); err != nil {
			return fmt.Errorf("update failed (%v); restore previous binary: %w", cause, err)
		}
		restore, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if err := control(restore, "start"); err != nil {
			return fmt.Errorf("previous binary restored but restart failed: %w", err)
		}
		return fmt.Errorf("已恢复上一版：%w", cause)
	}
	if err := os.Rename(replacement, exe); err != nil {
		return rollback(err)
	}
	if err := control(ctx, "start"); err != nil {
		return rollback(err)
	}
	deadline, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	for {
		if healthy() {
			return nil
		}
		select {
		case <-deadline.Done():
			return rollback(fmt.Errorf("new service did not become healthy within %s: %w", wait, deadline.Err()))
		case <-time.After(time.Second):
		}
	}
}

func copyUpdateFile(source, target string) error {
	in, err := os.Open(source)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	if err == nil {
		err = out.Sync()
	}
	closeErr := out.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(target)
	}
	return err
}
