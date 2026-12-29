package app

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"time"

	"github.com/Viper-Boss/nknguard/internal/state"
	"github.com/Viper-Boss/nknguard/pkg/discovery"
	"github.com/Viper-Boss/nknguard/pkg/membership"
	"github.com/Viper-Boss/nknguard/pkg/mesh"
	"github.com/Viper-Boss/nknguard/pkg/protocol"
)

const rotationMetaName = "rotation.meta"

var (
	errRotationChanged = errors.New("授权范围或凭据已变化，请重新核对后再轮换")
	errRotationRead    = errors.New("无法读取轮换记录或当前凭据，请检查密钥目录后刷新")
	errRotationWrite   = errors.New("未能写入轮换记录，原凭据未更改。请检查密钥目录权限和剩余空间")
)

// Store only one cohort plus the previous one while replacing join.secret.
// This is advisory local history, never an authority for admission or rekey.
// A crash between atomic renames selects whichever generation actually
// matches join.secret. No old secret or address is retained in this file.
type rotationHistory struct {
	Current  *rotationEpoch `json:"current"`
	Previous *rotationEpoch `json:"previous,omitempty"`
}

type rotationEpoch struct {
	NetworkID string                    `json:"network_id"`
	OwnerID   string                    `json:"owner_id"`
	RotatedAt time.Time                 `json:"rotated_at"`
	Binding   string                    `json:"binding"`
	Devices   map[string]rotationMember `json:"devices"`
}

type rotationMember struct {
	PairingBinding string `json:"pairing_binding,omitempty"`
	Supported      bool   `json:"supported,omitempty"`
	ConfirmedAt    int64  `json:"confirmed_at,omitempty"`
}

// Separate, deliberately narrow response. No transport address, membership
// proof, credential digest or identity key is part of the dashboard data.
type rotationStatus struct {
	Supported bool             `json:"supported"`
	Reloading bool             `json:"reloading,omitempty"`
	Revision  string           `json:"revision,omitempty"`
	RotatedAt int64            `json:"rotated_at,omitempty"`
	Devices   []rotationDevice `json:"devices,omitempty"`
	Warning   string           `json:"warning,omitempty"`
}

type rotationDevice struct {
	pairingBinding string
	DeviceID       string `json:"device_id"`
	Name           string `json:"name,omitempty"`
	Bound          bool   `json:"bound"`
	Supported      bool   `json:"supported"`
	State          string `json:"state"`
	ConfirmedAt    int64  `json:"confirmed_at,omitempty"`
}

func (p *Pairing) rotationBinding(key *membership.Key) string {
	sum := sha256.Sum256(key.Proof(p.node.Device.DeviceID(), p.node.Device.PublicKey()))
	return hex.EncodeToString(sum[:])
}

func rotationPairingBinding(address string) string {
	if address == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(address))
	return hex.EncodeToString(sum[:])
}

func (p *Pairing) readRotation(key *membership.Key, m state.Membership) (*rotationEpoch, error) {
	raw, err := p.node.Keystore.ReadSecret(rotationMetaName)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	var history rotationHistory
	if err != nil || json.Unmarshal(raw, &history) != nil || history.Current == nil {
		return nil, errRotationRead
	}
	binding := p.rotationBinding(key)
	for _, epoch := range []*rotationEpoch{history.Current, history.Previous} {
		if epoch != nil && epoch.NetworkID == m.NetworkID && epoch.OwnerID == m.DeviceID && epoch.Binding == binding {
			if epoch.RotatedAt.IsZero() || epoch.Devices == nil {
				return nil, errRotationRead
			}
			return epoch, nil
		}
	}
	return nil, nil
}

func (p *Pairing) writeRotation(current, previous *rotationEpoch) error {
	raw, err := json.Marshal(rotationHistory{Current: current, Previous: previous})
	if err != nil || p.node.Keystore.WriteSecret(rotationMetaName, raw) != nil {
		return errRotationWrite
	}
	return nil
}

func (p *Pairing) forgetRotationMemberLocked(id string) {
	if !p.node.Keystore.Has(rotationMetaName) {
		return
	}
	key, m, err := p.node.MembershipKey()
	if err != nil {
		return
	}
	current, err := p.readRotation(key, m)
	if err == nil && current != nil {
		if _, tracked := current.Devices[id]; tracked {
			delete(current.Devices, id)
			// A history write must never prevent revocation.
			_ = p.writeRotation(current, nil)
		}
	}
}

// Only consider a record already accepted by the controller. Re-check the
// pinned identity, freshness and proof against the actual credential on disk.
// An already stored confirmation attests past use, never current liveness.
func verifiedRotationRecord(r discovery.PeerRecord, m state.Membership, key *membership.Key, now time.Time) bool {
	return r.NKNAddress != "" && r.NKNAddress == m.MemberAddresses[r.DeviceID] &&
		r.Verify(m.NetworkID, now) == nil &&
		key.Verify(r.DeviceID, r.RootPublicKey, r.MembershipProof) == nil
}

// Caller holds p.mu. Revision covers the affected devices, pairing bindings
// and previous rotation, not traffic or progress. It protects two open tabs
// and a lost acknowledgement from accidentally starting a second rotation.
func (p *Pairing) rotationSnapshotLocked() (rotationStatus, *rotationEpoch, error) {
	if p.mesh == nil || !p.mesh.Config.RequireApproval || !p.mesh.Config.OwnerDevice {
		return rotationStatus{}, nil, nil
	}
	key, m, err := p.node.MembershipKey()
	if err != nil || !m.IsOwner || m.DeviceID != p.node.Device.DeviceID() || m.NetworkID != p.mesh.Config.NetworkID {
		return rotationStatus{}, nil, errRotationRead
	}
	current, err := p.readRotation(key, m)
	if err != nil {
		return rotationStatus{}, nil, err
	}
	status := rotationStatus{Supported: true, Reloading: p.rotating}
	var epoch time.Time
	if current != nil {
		epoch = current.RotatedAt
		status.RotatedAt = epoch.Unix()
	}
	raw, _ := json.Marshal([]any{m.NetworkID, m.DeviceID, m.Members, m.MemberAddresses, epoch})
	revision := sha256.Sum256(raw)
	status.Revision = hex.EncodeToString(revision[:])
	now := time.Now()
	records := make(map[string]discovery.PeerRecord)
	for _, record := range p.mesh.Records() {
		records[record.DeviceID] = record
	}
	changed := false
	for _, id := range m.Members {
		item := rotationDevice{DeviceID: id, Bound: m.MemberAddresses[id] != "", State: "ready", pairingBinding: rotationPairingBinding(m.MemberAddresses[id])}
		record, exists := records[id]
		verified := exists && verifiedRotationRecord(record, m, key, now)
		if verified {
			if len(record.Name) <= 80 {
				item.Name = record.Name
			}
			item.Supported = protocol.HasCapability(record.Capabilities, mesh.CapCredentialUpdateV1)
		}
		if !item.Bound {
			item.State = "re_pair"
		} else if current != nil {
			member, tracked := current.Devices[id]
			if tracked && member.PairingBinding == item.pairingBinding {
				item.Supported = item.Supported || member.Supported
				if member.ConfirmedAt == 0 && verified && record.IssuedAt >= status.RotatedAt {
					member.ConfirmedAt = record.IssuedAt
					current.Devices[id] = member
					changed = true
				}
				switch {
				case member.ConfirmedAt >= status.RotatedAt && member.ConfirmedAt <= now.Add(30*time.Second).Unix():
					item.State, item.ConfirmedAt = "confirmed", member.ConfirmedAt
				case p.refreshFailed[id]:
					item.State = "send_failed"
				case !p.refreshed[id].IsZero():
					item.State = "sent"
				default:
					item.State = "waiting"
				}
			} else {
				item.State = "new"
			}
		}
		status.Devices = append(status.Devices, item)
	}
	if changed && p.writeRotation(current, nil) != nil {
		status.Warning = "本次确认进度暂未写入磁盘，请检查密钥目录后刷新。"
	}
	return status, current, nil
}

func (p *Pairing) watchRotationProgress() {
	if !p.node.Keystore.Has(rotationMetaName) {
		return
	}
	p.rotationWake = make(chan struct{}, 1)
	p.mesh.RecordAccepted = p.noteFreshRecord
	p.noteFreshRecord() // Include any still-fresh records restored before setup.
}

func (p *Pairing) noteFreshRecord() {
	select {
	case p.rotationWake <- struct{}{}:
	default:
	}
}

// Return whether this generation still needs fresh proofs. The next
// generation starts a new daemon. No lock or I/O on the mesh receive path.
func (p *Pairing) persistRotationProgress() bool {
	if p.node == nil || p.node.Keystore == nil || !p.node.Keystore.Has(rotationMetaName) {
		return false
	}
	if !p.mu.TryLock() {
		p.noteFreshRecord()
		return true
	}
	defer p.mu.Unlock()
	if p.rotating {
		return false
	}
	status, _, err := p.rotationSnapshotLocked()
	if err != nil || status.Warning != "" {
		return true
	}
	for _, device := range status.Devices {
		switch device.State {
		case "waiting", "sent", "send_failed":
			return true
		}
	}
	return false
}

func (d *Daemon) rotationStatusHandler(w http.ResponseWriter, _ *http.Request) {
	p := d.Pairing
	if p == nil || d.down == nil {
		writeJSON(w, rotationStatus{})
		return
	}
	p.mu.Lock()
	status, _, err := p.rotationSnapshotLocked()
	p.mu.Unlock()
	if err != nil {
		http.Error(w, errRotationRead.Error(), http.StatusServiceUnavailable)
		return
	}
	writeJSON(w, status)
}
