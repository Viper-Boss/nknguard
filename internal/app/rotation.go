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

func (p *Pairing) rotate(revision string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.rotating {
		return errRotationChanged
	}
	status, previous, err := p.rotationSnapshotLocked()
	if err != nil {
		return err
	}
	if !status.Supported {
		return errors.New("需要启用审批的 NAS 管理员")
	}
	if revision == "" || revision != status.Revision {
		return errRotationChanged
	}
	secret, err := membership.NewJoinSecret()
	if err != nil {
		return errors.New("未能生成新凭据，原凭据未更改。请稍后重试")
	}
	key, err := membership.Derive(p.mesh.Config.NetworkID, secret)
	if err != nil {
		return errRotationRead
	}
	next := &rotationEpoch{
		NetworkID: p.mesh.Config.NetworkID, OwnerID: p.node.Device.DeviceID(),
		RotatedAt: time.Now().UTC(), Binding: p.rotationBinding(key),
		Devices: make(map[string]rotationMember, len(status.Devices)),
	}
	for _, device := range status.Devices {
		next.Devices[device.DeviceID] = rotationMember{Supported: device.Supported, PairingBinding: device.pairingBinding}
	}
	if err := p.writeRotation(next, previous); err != nil {
		return err
	}
	if err = p.node.Keystore.WriteSecret(JoinSecretName, []byte(secret)); err != nil {
		return errors.New("新凭据写入失败，原凭据未更改。请检查密钥目录权限和剩余空间")
	}
	if previous != nil {
		// Discard previous history after commit. The staged copy is already
		// usable if this best-effort cleanup fails.
		_ = p.writeRotation(next, nil)
	}
	p.rotating = true
	p.invite = PairInvite{}
	clear(p.pending)
	clear(p.recent)
	return nil
}

// Dispatch has already verified the sender's signature and replay window.
// Re-read the original pairing address under the same lock used for revocation.
func (p *Pairing) refreshCredential(ctx context.Context, id, source, connection string) (sendErr error) {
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
	if p.refreshed == nil {
		p.refreshed = make(map[string]time.Time)
	}
	if p.refreshFailed == nil {
		p.refreshFailed = make(map[string]bool)
	}
	p.refreshed[id] = time.Now()
	defer func() { p.refreshFailed[id] = sendErr != nil }()
	secret, err := p.node.JoinSecret()
	if err != nil {
		return err
	}
	reply, err := protocol.Seal(p.node.Device, m.NetworkID, id, protocol.TypeRekey, protocol.CredentialUpdate{ConnectionID: connection, Secret: secret})
	if err != nil {
		return err
	}
	return p.transport.SendAddress(ctx, source, reply)
}

func (d *Daemon) rotateHandler(logins *loginThrottle) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !dashboardActionAllowed(r) || d.Pairing == nil || d.down == nil {
			http.Error(w, "请求未获授权", 403)
			return
		}
		var req struct{ Current, Revision string }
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
		if err := d.Pairing.rotate(req.Revision); err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		d.Logger.Info("已轮换网络加入凭据，正在重新加载", "component", "security")
		w.WriteHeader(http.StatusNoContent)
		_ = http.NewResponseController(w).Flush()
		d.requestReload()
	}
}
