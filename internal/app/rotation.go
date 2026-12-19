package app

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/Viper-Boss/nknguard/pkg/membership"
	"github.com/Viper-Boss/nknguard/pkg/protocol"
)

var errReload = errors.New("reload after credential rotation")

func (d *Daemon) requestReload() { d.reload.Store(true); d.Stop() }

func (p *Pairing) rotate() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.rotating || !p.owner() || !p.mesh.Config.RequireApproval {
		return errors.New("需要启用审批的 NAS 管理员")
	}
	secret, err := membership.NewJoinSecret()
	if err != nil {
		return err
	}
	if err = p.node.Keystore.WriteSecret(JoinSecretName, []byte(secret)); err != nil {
		return err
	}
	p.rotating = true
	p.invite = PairInvite{}
	clear(p.pending)
	clear(p.recent)
	return nil
}

// Dispatch has already verified the sender's signature and replay window.
// Re-read the original pairing address under the same lock used for revocation.
func (p *Pairing) refreshCredential(ctx context.Context, id, source, connection string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	m, err := p.node.State.LoadMembership()
	if err != nil || !m.IsOwner || !p.mesh.Config.RequireApproval || p.rotating || p.transport == nil ||
		source == "" || source != m.MemberAddresses[id] || !slices.Contains(m.Members, id) || len(connection) != 32 {
		return errors.New("credential refresh refused")
	}
	if time.Since(p.refreshed[id]) < 5*time.Second {
		return nil
	}
	secret, err := p.node.JoinSecret()
	if err != nil {
		return err
	}
	reply, err := protocol.Seal(p.node.Device, m.NetworkID, id, protocol.TypeRekey, protocol.CredentialUpdate{ConnectionID: connection, Secret: secret})
	if err != nil {
		return err
	}
	if p.refreshed == nil {
		p.refreshed = make(map[string]time.Time)
	}
	p.refreshed[id] = time.Now()
	return p.transport.SendAddress(ctx, source, reply)
}

func (d *Daemon) rotateHandler(logins *loginThrottle) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !dashboardActionAllowed(r) || d.Pairing == nil || d.down == nil {
			http.Error(w, "请求未获授权", 403)
			return
		}
		var req struct{ Current string }
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&req) != nil || req.Current == "" {
			http.Error(w, "请输入管理密码", 400)
			return
		}
		ok, wait := logins.verify(func() bool { return d.Node.VerifyDashboardPassword(req.Current) })
		if wait > 0 {
			tooManyAttempts(w, wait)
			return
		}
		if !ok {
			http.Error(w, "管理密码不正确", 403)
			return
		}
		if err := d.Pairing.rotate(); err != nil {
			http.Error(w, "轮换失败，请确认审批设置和密钥目录权限", 409)
			return
		}
		d.Logger.Info("已轮换网络加入凭据，正在重新加载", "component", "security")
		w.WriteHeader(http.StatusNoContent)
		_ = http.NewResponseController(w).Flush()
		d.requestReload()
	}
}
