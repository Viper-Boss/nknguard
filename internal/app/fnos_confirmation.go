package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// The HTTP server and the isolated installer live in different processes.
// A private temporary directory binds one decision to one verified job.
type fnosPrompt struct {
	State       string    `json:"state"`
	Message     string    `json:"message"`
	Version     string    `json:"version"`
	ID          string    `json:"confirmation_id"`
	Fingerprint string    `json:"fingerprint"`
	Time        time.Time `json:"time"`
	Expires     time.Time `json:"expires"`
}

type fnosDecision struct {
	ID          string `json:"confirmation_id"`
	Version     string `json:"version"`
	Fingerprint string `json:"fingerprint"`
	Approve     *bool  `json:"approve"`
}

var errFnosCancelled = errors.New("已取消本次飞牛更新，原服务保持运行")

func (p fnosPrompt) matches(d fnosDecision) bool {
	return p.State == "confirming" && time.Now().Before(p.Expires) &&
		strings.HasPrefix(p.ID, "confirm-") && filepath.Base(p.ID) == p.ID && p.ID == d.ID &&
		p.Version == d.Version && p.Fingerprint == d.Fingerprint && d.Approve != nil
}

func waitFnosConfirmation(ctx context.Context, stateDir, version, fp string, timeout time.Duration) error {
	dir, err := os.MkdirTemp(filepath.Join(stateDir, "updates"), "confirm-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	now := time.Now().UTC()
	p := fnosPrompt{State: "confirming", Message: "NKNGuard 发布签名已验证，正在等待飞牛安装包确认。", Version: version, ID: filepath.Base(dir), Fingerprint: fp, Time: now, Expires: now.Add(timeout)}
	if err = atomicUpdateJSON(filepath.Join(stateDir, "update-result.json"), p); err != nil {
		return err
	}
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	deadline, cancel := context.WithDeadline(ctx, p.Expires)
	defer cancel()
	for {
		select {
		case <-deadline.Done():
			return errors.New("飞牛安装确认已超时，未提交升级，请重新发起更新")
		case <-ticker.C:
			raw, err := os.ReadFile(filepath.Join(dir, "decision.json"))
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			var d fnosDecision
			if err != nil || json.Unmarshal(raw, &d) != nil || !p.matches(d) {
				return errors.New("飞牛安装确认无效或已过期")
			}
			if !*d.Approve {
				return errFnosCancelled
			}
			return nil
		}
	}
}

// Called under the same mutex as /apply and /upload. The path comes from
// the root-owned job, never directly from an HTTP request.
func decideFnosUpdate(stateDir string, d fnosDecision) error {
	raw, err := os.ReadFile(filepath.Join(stateDir, "update-result.json"))
	var p fnosPrompt
	if err != nil || json.Unmarshal(raw, &p) != nil || !p.matches(d) {
		return errors.New("安装包已变更或确认已过期，请刷新更新状态")
	}
	dir := filepath.Join(stateDir, "updates", p.ID)
	path := filepath.Join(dir, "decision.json")
	if _, err = os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		return errors.New("本次确认已经提交")
	}
	// Do not recreate an expired job.
	tmp, err := os.CreateTemp(dir, ".decision-")
	if err != nil {
		return errors.New("确认任务已结束")
	}
	defer os.Remove(tmp.Name())
	err = json.NewEncoder(tmp).Encode(d)
	closeErr := tmp.Close()
	if err != nil || closeErr != nil {
		return errors.New("无法保存本次确认")
	}
	if err = os.Rename(tmp.Name(), path); err != nil {
		return fmt.Errorf("提交确认失败: %w", err)
	}
	return nil
}

func handleFnosDecision(w http.ResponseWriter, r *http.Request, stateDir string) {
	if !dashboardActionAllowed(r) {
		http.Error(w, "same-origin action required", 403)
		return
	}
	var d fnosDecision
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048)).Decode(&d) != nil || d.Approve == nil {
		http.Error(w, "请明确确认或取消本次安装", 400)
		return
	}
	if err := decideFnosUpdate(stateDir, d); err != nil {
		http.Error(w, err.Error(), 409)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}
