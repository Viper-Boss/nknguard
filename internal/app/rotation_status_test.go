package app

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Viper-Boss/nknguard/internal/config"
	"github.com/Viper-Boss/nknguard/pkg/discovery"
	"github.com/Viper-Boss/nknguard/pkg/identity"
	"github.com/Viper-Boss/nknguard/pkg/membership"
	"github.com/Viper-Boss/nknguard/pkg/mesh"
	"github.com/Viper-Boss/nknguard/pkg/protocol"
	"github.com/Viper-Boss/nknguard/pkg/signaling"
)

const rotationTestAddress = "test-private-client-address"

func rotationFixture(t *testing.T) (*Node, *identity.DeviceIdentity) {
	t.Helper()
	cfg := config.Default()
	cfg.Paths.StateDir = t.TempDir()
	n, err := OpenNode(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = n.CreateNetwork(); err != nil {
		t.Fatal(err)
	}
	device, err := identity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	m, err := n.State.LoadMembership()
	if err != nil {
		t.Fatal(err)
	}
	m.Members = []string{device.DeviceID(), "legacy"}
	m.MemberAddresses = map[string]string{device.DeviceID(): rotationTestAddress}
	if err := n.State.SaveMembership(m); err != nil {
		t.Fatal(err)
	}
	return n, device
}

func reloadPairing(t *testing.T, n *Node) *Pairing {
	t.Helper()
	key, m, err := n.MembershipKey()
	if err != nil {
		t.Fatal(err)
	}
	c := mesh.New()
	c.Config = mesh.Config{OwnerDevice: true, NetworkID: m.NetworkID, RequireApproval: true, Members: slices.Clone(m.Members)}
	c.Device, c.Membership = n.Device, key
	return NewPairing(n, c, nil)
}

func readRotationPreview(t *testing.T, p *Pairing) rotationStatus {
	t.Helper()
	d := &Daemon{Node: p.node, Pairing: p, down: func() {}}
	response := httptest.NewRecorder()
	d.rotationStatusHandler(response, httptest.NewRequest(http.MethodGet, "/api/admin/rotate", nil))
	if response.Code != 200 {
		t.Fatalf("GET rotation status returned %d", response.Code)
	}
	secret, err := p.node.JoinSecret()
	if err != nil {
		t.Fatal(err)
	}
	for _, token := range []string{secret, rotationTestAddress, rotationPairingBinding(rotationTestAddress), "transport-private-failure", "binding", "membership_proof", "public_key", "nkn_address", "signature"} {
		if strings.Contains(response.Body.String(), token) {
			t.Fatal("rotation status leaked private data")
		}
	}
	var status rotationStatus
	if err := json.Unmarshal(response.Body.Bytes(), &status); err != nil {
		t.Fatal(err)
	}
	return status
}

func signedRotationRecord(t *testing.T, p *Pairing, device *identity.DeviceIdentity, key *membership.Key, address string, seq uint64, at time.Time) discovery.PeerRecord {
	t.Helper()
	r, err := discovery.Sign(device, discovery.PeerRecord{
		NetworkID: p.mesh.Config.NetworkID, Name: "phone", NKNAddress: address,
		Capabilities:    []string{mesh.CapCredentialUpdateV1},
		MembershipProof: key.Proof(device.DeviceID(), device.PublicKey()),
	}, seq, time.Minute, at)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

type rotationDelivery struct {
	signaling.Transport
	failed   bool
	attempts int
}

func (d *rotationDelivery) SendAddress(_ context.Context, _ string, _ protocol.Envelope) error {
	d.attempts++
	if d.failed {
		return errors.New("transport-private-failure")
	}
	return nil
}

func TestRotationProgressRequiresProofAndSurvivesRestart(t *testing.T) {
	n, device := rotationFixture(t)
	p := reloadPairing(t, n)
	id := device.DeviceID()
	old := p.mesh.Membership
	p.mesh.Ingest(t.Context(), signedRotationRecord(t, p, device, old, rotationTestAddress, 1, time.Now()))
	preview := readRotationPreview(t, p)
	if !preview.Supported || preview.RotatedAt != 0 || len(preview.Devices) != 2 ||
		preview.Devices[0].State != "ready" || preview.Devices[0].Name != "phone" || !preview.Devices[0].Supported ||
		preview.Devices[1].State != "re_pair" || preview.Devices[1].Bound {
		t.Fatalf("unexpected preview %+v", preview)
	}
	if err := p.rotate(preview.Revision); err != nil {
		t.Fatal(err)
	}
	if !readRotationPreview(t, p).Reloading {
		t.Fatal("missing reload state")
	}
	p = reloadPairing(t, n)
	check := func(expected string) rotationStatus {
		t.Helper()
		status := readRotationPreview(t, p)
		if status.RotatedAt == 0 || len(status.Devices) < 1 || status.Devices[0].State != expected ||
			(status.Devices[0].ConfirmedAt != 0) != (expected == "confirmed") {
			t.Fatalf("expected %s, got %+v", expected, status)
		}
		return status
	}
	waiting := check("waiting")
	if !waiting.Devices[0].Supported || waiting.Devices[1].State != "re_pair" {
		t.Fatal("lost impact details")
	}
	if err := p.rotate(preview.Revision); !errors.Is(err, errRotationChanged) {
		t.Fatal("stale revision started a second rotation")
	}
	send := &rotationDelivery{failed: true}
	p.SetTransport(send)
	nonce := strings.Repeat("a", 32)
	if p.refreshCredential(t.Context(), id, "wrong", nonce) == nil || send.attempts != 0 {
		t.Fatal("sent to unbound address")
	}
	check("waiting")
	if p.refreshCredential(t.Context(), id, rotationTestAddress, nonce) == nil {
		t.Fatal("expected delivery failure")
	}
	check("send_failed")
	_ = p.refreshCredential(t.Context(), id, rotationTestAddress, nonce)
	if send.attempts != 1 {
		t.Fatal("retry was not rate limited")
	}
	check("send_failed")
	p.refreshed[id] = time.Now().Add(-time.Minute)
	send.failed = false
	if err := p.refreshCredential(t.Context(), id, rotationTestAddress, nonce); err != nil {
		t.Fatal(err)
	}
	check("sent")

	// A valid identity or a successful transport send alone must not confirm.
	current := p.mesh.Membership
	stale := signedRotationRecord(t, p, device, old, rotationTestAddress, 2, time.Now())
	other := signedRotationRecord(t, p, device, current, "other", 3, time.Now())
	expired := signedRotationRecord(t, p, device, current, rotationTestAddress, 4, time.Now().Add(-time.Hour))
	tampered := signedRotationRecord(t, p, device, current, rotationTestAddress, 5, time.Now())
	tampered.Name = "edited"
	_, m, err := n.MembershipKey()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []discovery.PeerRecord{stale, other, expired, tampered} {
		if verifiedRotationRecord(r, m, current, time.Now()) {
			t.Fatal("invalid evidence accepted")
		}
		p.mesh.Ingest(t.Context(), r)
		check("sent")
	}
	p.mesh.Ingest(t.Context(), signedRotationRecord(t, p, device, current, rotationTestAddress, 6, time.Now()))
	p.persistRotationProgress() // No browser open when the client confirms.
	p = reloadPairing(t, n)
	confirmed := check("confirmed")
	if confirmed.Revision != waiting.Revision {
		t.Fatal("progress must not invalidate the reviewed scope")
	}
	raw, err := n.Keystore.ReadSecret(rotationMetaName)
	if err != nil {
		t.Fatal(err)
	}
	secret, _ := n.JoinSecret()
	if strings.Contains(string(raw), rotationTestAddress) || strings.Contains(string(raw), secret) {
		t.Fatal("history contains sensitive data")
	}
	m.MemberAddresses[id] = "new-binding"
	if err := n.State.SaveMembership(m); err != nil {
		t.Fatal(err)
	}
	check("new")
	if err := p.Revoke(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	status := readRotationPreview(t, p)
	if len(status.Devices) != 1 || status.Devices[0].DeviceID != "legacy" {
		t.Fatal("revoked device remains visible")
	}
	if send.attempts != 2 {
		t.Fatal("unsolicited delivery")
	}
}

func TestRotationStaleTabsAndHistoryRecovery(t *testing.T) {
	n, _ := rotationFixture(t)
	p := reloadPairing(t, n)
	preview := readRotationPreview(t, p)
	original, _ := n.JoinSecret()
	m, err := n.State.LoadMembership()
	if err != nil {
		t.Fatal(err)
	}
	m.Members = append(m.Members, "additional")
	if err := n.State.SaveMembership(m); err != nil {
		t.Fatal(err)
	}
	for _, rev := range []string{"", preview.Revision} {
		if err := p.rotate(rev); !errors.Is(err, errRotationChanged) {
			t.Fatal("accepted stale or absent revision")
		}
	}
	next := readRotationPreview(t, p)
	badMeta := filepath.Join(n.Keystore.Dir(), rotationMetaName)
	if err := os.Mkdir(badMeta, 0700); err != nil {
		t.Fatal(err)
	}
	if err := p.rotate(next.Revision); !errors.Is(err, errRotationRead) {
		t.Fatalf("invalid metadata accepted: %v", err)
	}
	if s, _ := n.JoinSecret(); s != original || p.rotating {
		t.Fatal("changed credential despite unreadable history")
	}
	if err := os.Remove(badMeta); err != nil {
		t.Fatal(err)
	}
	if err := p.rotate(next.Revision); err != nil {
		t.Fatal(err)
	}
	p = reloadPairing(t, n)
	before := readRotationPreview(t, p)
	_, previous, err := p.rotationSnapshotLocked()
	if err != nil || previous == nil {
		t.Fatal("missing history")
	}
	// Simulate an interrupted second rotation after staging, before the
	// credential rename. Only the generation matching disk is authoritative.
	staged := *previous
	staged.Binding = "uncommitted"
	staged.RotatedAt = previous.RotatedAt.Add(time.Hour)
	if err := p.writeRotation(&staged, previous); err != nil {
		t.Fatal(err)
	}
	if after := readRotationPreview(t, p); after.Revision != before.Revision || after.RotatedAt != before.RotatedAt {
		t.Fatal("uncommitted generation is visible")
	}
	if err := p.rotate(before.Revision); err != nil {
		t.Fatal(err)
	}
	if after := readRotationPreview(t, reloadPairing(t, n)); after.Revision == before.Revision || after.Devices[0].State != "waiting" {
		t.Fatal("second rotation did not reset progress")
	}
}

func TestRotationWorkerCapturesBriefConnectionsWithoutDashboard(t *testing.T) {
	n, client := rotationFixture(t)
	p := reloadPairing(t, n)
	p.watchRotationProgress()
	if p.rotationWake != nil || p.mesh.RecordAccepted != nil {
		t.Fatal("no tracking is needed before the first rotation")
	}
	old := p.mesh.Membership
	if err := p.rotate(readRotationPreview(t, p).Revision); err != nil {
		t.Fatal(err)
	}
	p = reloadPairing(t, n)
	p.watchRotationProgress()
	if p.rotationWake == nil || p.mesh.RecordAccepted == nil || len(p.rotationWake) != 1 {
		t.Fatal("missing initial cache check")
	}
	<-p.rotationWake
	current := p.mesh.Membership
	p.mesh.Ingest(t.Context(), signedRotationRecord(t, p, client, old, rotationTestAddress, 1, time.Now()))
	p.mesh.IngestCached(t.Context(), signedRotationRecord(t, p, client, current, rotationTestAddress, 2, time.Now().Add(-time.Hour)))
	if len(p.rotationWake) != 0 {
		t.Fatal("expired and rejected records triggered checks")
	}
	p.mesh.Ingest(t.Context(), signedRotationRecord(t, p, client, current, rotationTestAddress, 3, time.Now()))
	if len(p.rotationWake) != 1 {
		t.Fatal("fresh record did not trigger check")
	}
	for range 100 {
		p.mesh.RecordAccepted()
	}
	if len(p.rotationWake) != 1 {
		t.Fatal("burst was not coalesced")
	}
	<-p.rotationWake
	p.mu.Lock()
	retry := p.persistRotationProgress()
	p.mu.Unlock()
	if !retry || len(p.rotationWake) != 1 {
		t.Fatal("busy pairing operation dropped the check")
	}
	d := &Daemon{Pairing: p}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); d.persistLoop(ctx) }()
	defer func() { cancel(); <-done }()
	_, m, err := n.MembershipKey()
	if err != nil {
		t.Fatal(err)
	}
	limit := time.Now().Add(7 * time.Second)
	for time.Now().Before(limit) {
		// Reading the raw metadata cannot trigger a confirmation.
		epoch, err := p.readRotation(current, m)
		if err == nil && epoch != nil && epoch.Devices[client.DeviceID()].ConfirmedAt != 0 {
			return
		}
		time.Sleep(75 * time.Millisecond)
	}
	t.Fatal("background check missed a confirmed short connection")
}

func TestRotationConcurrentSubmissionsStartOnce(t *testing.T) {
	n, _ := rotationFixture(t)
	p := reloadPairing(t, n)
	revision := readRotationPreview(t, p).Revision
	results := make(chan error, 2)
	for range 2 {
		go func() { results <- p.rotate(revision) }()
	}
	first, second := <-results, <-results
	if first != nil {
		first, second = second, first
	}
	if first != nil || !errors.Is(second, errRotationChanged) {
		t.Fatalf("expected one commit and one conflict, got %v and %v", first, second)
	}
}
