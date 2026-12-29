package mesh

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"github.com/Viper-Boss/nknguard/pkg/acl"
	"github.com/Viper-Boss/nknguard/pkg/directice"
	"github.com/Viper-Boss/nknguard/pkg/discovery"
	"github.com/Viper-Boss/nknguard/pkg/identity"
	"github.com/Viper-Boss/nknguard/pkg/membership"
	"github.com/Viper-Boss/nknguard/pkg/nat"
	"github.com/Viper-Boss/nknguard/pkg/protocol"
	"github.com/Viper-Boss/nknguard/pkg/relay"
	"github.com/Viper-Boss/nknguard/pkg/rendezvous"
	"github.com/Viper-Boss/nknguard/pkg/signaling"
	"github.com/Viper-Boss/nknguard/pkg/wireguard"
)

// CandidateSource produces this node's own candidates. The production source
// is nat.WireGuardGatherer; tests use a static list.
type CandidateSource interface {
	Gather(ctx context.Context) ([]nat.EndpointCandidate, nat.PortMapping, error)
}

// PeerConnector exchanges private-DHT bootstrap addresses in signed records.
type PeerConnector interface {
	LocalAddresses() []string
	ConnectPeer(context.Context, []string)
}

// StaticCandidates is a CandidateSource that returns a fixed list. It is also
// what a node with a known public endpoint and no need for STUN uses.
type StaticCandidates []nat.EndpointCandidate

// Gather returns the list.
func (s StaticCandidates) Gather(context.Context) ([]nat.EndpointCandidate, nat.PortMapping, error) {
	return append([]nat.EndpointCandidate(nil), s...), nat.PortMapping{Behaviour: nat.BehaviourOpen, PortPreserving: true}, nil
}

// Controller wires the planes together. It owns the peer table, republishes
// this node's record, and reconciles the data plane towards the table.
//
// Every goroutine it starts is tied to the context passed to Run and counted
// in one WaitGroup, and Run does not return until that count is zero:
// `nknguard down` must leave nothing running.
type Controller struct {
	Config     Config
	Device     *identity.DeviceIdentity
	Membership *membership.Key
	Discovery  discovery.Discovery
	Signaling  signaling.Transport
	WireGuard  wireguard.Manager
	Relay      relay.Relay
	Direct     DirectStrategy
	ICE        *directice.Config
	Candidates CandidateSource
	// Rendezvous supplies transport addresses that might be members. Each
	// gets a signed PEER_INFO introduction; see pkg/rendezvous.
	Rendezvous rendezvous.Source
	Policy     acl.Policy
	// PairRequest handles an untrusted, signed enrollment request. It must
	// validate a short-lived invitation before exposing it for local approval.
	PairRequest                        func(context.Context, protocol.Envelope) error
	RefreshCredential                  func(context.Context, string, string, string) error
	AcceptCredential                   func(string) error
	CredentialOwner, CredentialAddress string
	// RecordAccepted is a non-blocking hint to recheck admitted, fresh
	// records. It must not perform I/O or wait for the controller.
	RecordAccepted func()
	// Only the approving NAS can look up a pinned device's applied grants.
	// A client has to opt in and confirm an offer outside the controller.
	ProvideSubnetRoutes func(deviceID, source, virtualIP, wireguardKey string) ([]string, bool)
	RequestSubnetRoutes bool
	Logger              *slog.Logger
	// Nudge asks WireGuard to handshake now. See UDPNudge.
	Nudge func(ctx context.Context, virtualIP netip.Addr)
	// OnPeerError observes a verified ERROR message from an admitted peer.
	// A client uses it to learn that its NAS has revoked it.
	OnPeerError func(deviceID string, report protocol.Error)
	// OnSecurityFailure stops the host when a revoked key cannot be removed.
	// It must not wait for Controller.Run (the caller may be one of its workers).
	OnSecurityFailure func(error)
	// ReserveSequence durably reserves counters before a signed record leaves
	// the process. Hosts can batch reservations to reduce flash writes.
	ReserveSequence func(uint64) error

	mu            sync.RWMutex
	peers         map[string]*Peer
	admitted      map[string]struct{}
	bridges       map[string]*relay.Bridge
	icePaths      map[string]*icePath
	icePending    map[string]*icePending
	iceOperations map[string]*iceOperation
	// lastReconcile is when the reconcile loop last ran, to notice a host
	// that was suspended.
	lastReconcile time.Time
	sequence      uint64
	selfCands     []nat.EndpointCandidate
	mapping       nat.PortMapping
	natHistory    mappingHistory
	gatherID      uint64
	clockRefresh  chan struct{}
	virtualIP     netip.Addr
	metrics       Metrics
	// introduced remembers when each rendezvous address was last sent our
	// record, so a static list or a topic listing does not turn into a
	// message per address per tick.
	introduced map[string]time.Time
	// refused remembers when each unapproved device was last told so, so a
	// revoked device that keeps introducing itself costs one reply a minute.
	refused map[string]time.Time
	// cachedEndpoints are untrusted hints bound to already verified records.
	// Only a new WireGuard handshake can promote one to a working path.
	cachedEndpoints map[string]netip.AddrPort
	// Approved transport hints bootstrap record exchange; they never authorize
	// a tunnel or replace the counterpart's signed WireGuard record.
	bootstrapAddresses   map[string]string
	publications         map[string]recordPublication
	recordRequests       map[string]time.Time
	introductionAttempts map[string]uint32
	connections          map[string]connectionWindow
	clientConnectionID   string
	clientConnectUntil   time.Time
	clientInfoReceived   bool
	subnetOffer          *routeSuggestion

	wg sync.WaitGroup
}

// Config is the controller's tunable surface.
type Config struct {
	// SubnetGateway and SubnetRoutes are locally approved client settings.
	SubnetGateway string
	SubnetRoutes  []string
	NetworkID     string
	DeviceName    string
	DeviceTags    []string
	OverlayCIDR   netip.Prefix
	Keepalive     int
	RecordTTL     time.Duration
	// Members is an explicit allow-list on top of membership proofs. It lets
	// an operator pin a device that predates the join secret, and it is empty
	// in a normal deployment.
	Members         []string
	RequireApproval bool
	OwnerDevice     bool
	ClientDevice    bool
	Timing          Timing
}

// Timing holds every interval the controller runs on. They are one struct so
// the test suite can compress the whole schedule without touching logic.
type Timing struct {
	// RepublishInterval must be well under RecordTTL, or peers see this node
	// expire between publications.
	RepublishInterval time.Duration
	// ReconcileInterval is how often the data plane is compared with intent.
	ReconcileInterval time.Duration
	// PollInterval is how often discovery is polled as a backstop to Watch.
	PollInterval time.Duration
	// PunchLead is how far ahead the rendezvous is set. It has to cover one
	// signalling round trip over NKN, which is hundreds of milliseconds.
	PunchLead time.Duration
	// RelayAfter is how long a peer may sit without any path before the
	// initiator opens the relay even though a direct attempt is pending.
	RelayAfter time.Duration
	// ReceiveTimeout is how long a peer's received-byte counter may stand
	// still before its path counts as dead. Zero derives it from the
	// keepalive interval (two intervals plus five seconds, so one lost
	// keepalive is tolerated); negative disables the check and leaves only
	// the three-minute handshake freshness.
	ReceiveTimeout time.Duration
	Selector       Selector
}

// DefaultConfig returns the shipped defaults.
func DefaultConfig() Config {
	return Config{
		OverlayCIDR: netip.MustParsePrefix("10.88.0.0/16"),
		Keepalive:   25,
		RecordTTL:   discovery.DefaultRecordTTL,
		Timing: Timing{
			RepublishInterval: 30 * time.Second,
			ReconcileInterval: 2 * time.Second,
			PollInterval:      15 * time.Second,
			PunchLead:         1500 * time.Millisecond,
			RelayAfter:        20 * time.Second,
			Selector:          *DefaultSelector(),
		},
	}
}

// Metrics are the counters `nknguard status` reports.
type Metrics struct {
	PeersTotal          int   `json:"peers_total"`
	PeersDirect         int   `json:"peers_direct"`
	PeersRelay          int   `json:"peers_relay"`
	PunchSuccess        int   `json:"punch_success"`
	PunchFailure        int   `json:"punch_failure"`
	RelayFallbacks      int   `json:"relay_fallback_count"`
	RelayFailures       int   `json:"relay_dial_failures"`
	RelayInterrupts     int   `json:"relay_interrupts"`
	RelayRecoveries     int   `json:"relay_recoveries"`
	RelayLastRecoveryMS int64 `json:"relay_last_recovery_ms"`
	PathSwitches        int   `json:"path_switch_count"`
	RecordsRejected     int   `json:"records_rejected"`
	EnvelopesRejected   int   `json:"envelopes_rejected"`
}

// New returns a controller with an empty peer table and a deny-all policy.
func New() *Controller {
	return &Controller{
		Config:               DefaultConfig(),
		clockRefresh:         make(chan struct{}, 1),
		peers:                make(map[string]*Peer),
		admitted:             make(map[string]struct{}),
		bridges:              make(map[string]*relay.Bridge),
		icePaths:             make(map[string]*icePath),
		icePending:           make(map[string]*icePending),
		iceOperations:        make(map[string]*iceOperation),
		introduced:           make(map[string]time.Time),
		refused:              make(map[string]time.Time),
		cachedEndpoints:      make(map[string]netip.AddrPort),
		bootstrapAddresses:   make(map[string]string),
		publications:         make(map[string]recordPublication),
		recordRequests:       make(map[string]time.Time),
		introductionAttempts: make(map[string]uint32),
		connections:          make(map[string]connectionWindow),
		Policy:               acl.DefaultPolicy(),
	}
}

func (c *Controller) logger() *slog.Logger {
	if c.Logger != nil {
		return c.Logger
	}
	return slog.Default()
}

// MaxPeers caps the peer table. A household mesh is tens of devices; the cap
// exists so that a flood of valid-looking records cannot grow memory without
// end (spec §28).
const MaxPeers = 512

// maxIntroduced caps the rendezvous bookkeeping for the same reason: a public
// NKN topic can list any number of addresses.
const maxIntroduced = 4096

// ErrNotJoined means the controller has no network to operate in.
var ErrNotJoined = errors.New("mesh: no network configured — run `nknguard join` first")

// Run drives the controller until ctx is cancelled and returns only after
// every goroutine it started has finished.
func (c *Controller) Run(ctx context.Context) error {
	c.mu.RLock()
	hasMembers := len(c.Config.Members) > 0
	c.mu.RUnlock()
	switch {
	case c.Config.NetworkID == "":
		return ErrNotJoined
	case c.Device == nil:
		return errors.New("mesh: controller has no device identity")
	case c.Membership == nil && !hasMembers:
		return errors.New("mesh: no membership key and no explicit members — nobody could ever be admitted")
	case c.Signaling == nil:
		return errors.New("mesh: signalling is required")
	case c.Discovery == nil && c.Rendezvous == nil:
		return errors.New("mesh: no discovery backend and no rendezvous source — peers could never be found")
	}

	// Our own candidates must exist before anything that carries our record
	// goes out, or the first introduction advertises no way to reach us.
	if !c.Config.OwnerDevice {
		c.probeCached(ctx)
	}
	c.spawn(func() { c.reconcileLoop(ctx) })
	c.bootstrapDiscovery(ctx)
	c.gatherCandidates(ctx)

	dispatcher := c.newDispatcher()
	c.spawn(func() { _ = dispatcher.Run(ctx, c.Signaling) })
	// Cached peers are skipped by ordinary rendezvous introductions. Ask them
	// explicitly for a fresh signed record as soon as signaling is ready.
	c.spawn(func() {
		if c.Config.OwnerDevice || c.Config.ClientDevice {
			return
		}
		if !signalingReady(ctx, c.Signaling) {
			return
		}
		record, err := c.buildRecord(ctx)
		if err != nil {
			return
		}
		raw, err := record.Marshal()
		if err != nil {
			return
		}
		for _, peer := range c.Records() {
			c.Signaling.SetPeerAddress(peer.DeviceID, peer.NKNAddress)
			_ = c.send(ctx, peer.DeviceID, protocol.TypePeerInfo, protocol.PeerInfo{Record: raw, WantReply: true})
		}
	})
	if c.Config.ClientDevice {
		c.spawn(func() { c.clientConnectLoop(ctx) })
	}
	if c.Config.OwnerDevice {
		c.spawn(func() { c.ownerConnectLoop(ctx) })
	}
	c.spawn(func() { c.publishLoop(ctx) })
	if c.Discovery != nil {
		c.spawn(func() { c.discoverLoop(ctx) })
	}
	if c.Rendezvous != nil {
		c.spawn(func() { c.rendezvousLoop(ctx) })
	}
	if acceptor, ok := c.Relay.(relay.Acceptor); ok {
		c.spawn(func() { c.relayAcceptLoop(ctx, acceptor) })
	}

	<-ctx.Done()
	c.closeBridges()
	c.wg.Wait()
	return ctx.Err()
}

// spawn starts a goroutine counted by the controller's WaitGroup. It is the
// only way this package starts one.
func (c *Controller) spawn(work func()) {
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		work()
	}()
}

// ---- membership ----------------------------------------------------------

// Authorized reports whether a device is a member of this network. It fails
// closed: a device is admitted only by a verified membership proof or an
// explicit allow-list entry, never by having sent a correctly signed message.
func (c *Controller) Authorized(deviceID string) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.authorizedLocked(deviceID)
}

func (c *Controller) authorizedLocked(deviceID string) bool {
	if _, ok := c.admitted[deviceID]; ok {
		return true
	}
	for _, member := range c.Config.Members {
		if member == deviceID {
			return true
		}
	}
	return false
}

func (c *Controller) admit(record discovery.PeerRecord) bool {
	if c.Membership != nil {
		if err := c.Membership.Verify(record.DeviceID, record.RootPublicKey, record.MembershipProof); err == nil {
			c.mu.Lock()
			if c.Config.RequireApproval {
				listed := false
				for _, member := range c.Config.Members {
					if member == record.DeviceID {
						listed = true
						break
					}
				}
				if !listed {
					c.mu.Unlock()
					return false
				}
			}
			c.admitted[record.DeviceID] = struct{}{}
			c.mu.Unlock()
			return true
		}
	}
	if c.Config.RequireApproval && c.Membership != nil {
		return false
	}
	return c.Authorized(record.DeviceID)
}

// permits applies the ACL between this node and a peer. Membership decides
// whether we talk; the ACL decides whether we build a tunnel.
func (c *Controller) permits(record discovery.PeerRecord) bool {
	if c.Config.RequireApproval && c.Authorized(record.DeviceID) {
		return true
	}
	self := acl.Subject{DeviceID: c.Device.DeviceID(), Name: c.Config.DeviceName, Tags: c.Config.DeviceTags}
	peer := acl.Subject{DeviceID: record.DeviceID, Name: record.Name}
	for _, capability := range record.Capabilities {
		if tag, ok := cutTag(capability); ok {
			peer.Tags = append(peer.Tags, tag)
		}
	}
	// A tunnel is bidirectional, so either direction being allowed is enough
	// to build it; per-direction filtering is a v0.2 firewall concern.
	return c.Policy.Permits(self, peer) || c.Policy.Permits(peer, self)
}

// ApproveDevice admits one identity after a local owner action. It is safe to
// call while the controller runs; the caller persists the returned member list.
func (c *Controller) ApproveDevice(deviceID string) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, member := range c.Config.Members {
		if member == deviceID {
			return append([]string(nil), c.Config.Members...)
		}
	}
	c.Config.Members = append(c.Config.Members, deviceID)
	return append([]string(nil), c.Config.Members...)
}

// RememberApprovedAddress retains the transport address verified during local
// pairing. Only approved identities may supply a hint; no peer is created.
func (c *Controller) RememberApprovedAddress(deviceID, address string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if address != "" && len(address) <= 256 && c.authorizedLocked(deviceID) {
		c.bootstrapAddresses[deviceID] = address
	}
}

// RevokeDevice drops authorization, the peer, and its WireGuard key.
func (c *Controller) RevokeDevice(ctx context.Context, deviceID string) ([]string, error) {
	c.mu.Lock()
	filtered := c.Config.Members[:0]
	for _, member := range c.Config.Members {
		if member != deviceID {
			filtered = append(filtered, member)
		}
	}
	c.Config.Members = filtered
	delete(c.admitted, deviceID)
	delete(c.bootstrapAddresses, deviceID)
	delete(c.publications, deviceID)
	delete(c.recordRequests, deviceID)
	delete(c.recordRequests, "reply:"+deviceID)
	delete(c.connections, deviceID)
	peer := c.peers[deviceID]
	if peer != nil {
		peer.Revoke()
	}
	delete(c.peers, deviceID)
	members := append([]string(nil), filtered...)
	c.mu.Unlock()
	c.closeBridge(deviceID)
	c.closeICEPath(deviceID)
	if peer != nil && c.WireGuard != nil {
		if key := peer.Record().WireGuardPublicKey; key != "" {
			return members, c.RemoveRevokedKey(ctx, key)
		}
	}
	return members, nil
}

func (c *Controller) PeerPublicKey(deviceID string) string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if peer := c.peers[deviceID]; peer != nil {
		return peer.Record().WireGuardPublicKey
	}
	return ""
}

// PruneUntrackedPeers keeps a surviving owner interface from carrying keys
// absent from its verified, approved cache after a crash or old-version revoke.
func (c *Controller) PruneUntrackedPeers(ctx context.Context) error {
	if !c.Config.OwnerDevice || !c.Config.RequireApproval || c.WireGuard == nil {
		return nil
	}
	allowed := make(map[string]bool)
	for _, record := range c.Records() {
		if c.Authorized(record.DeviceID) {
			allowed[record.WireGuardPublicKey] = true
		}
	}
	stats, err := c.WireGuard.Stats(ctx)
	if err != nil {
		return fmt.Errorf("cannot audit existing WireGuard peers: %w", err)
	}
	for _, peer := range stats {
		if !allowed[peer.PublicKey] {
			if err := c.RemoveRevokedKey(ctx, peer.PublicKey); err != nil {
				return err
			}
		}
	}
	return nil
}

// RemoveRevokedKey also covers late direct/relay workers that installed a key
// concurrently with revocation. Failure closes the entire interface and stops
// the host; callers still receive an error and may retry the durable queue.
func (c *Controller) RemoveRevokedKey(ctx context.Context, key string) error {
	if c.WireGuard == nil || key == "" {
		return nil
	}
	cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	err := c.WireGuard.RemovePeer(cleanCtx, key)
	cancel()
	if err == nil {
		return nil
	}
	err = fmt.Errorf("revoked WireGuard key cleanup failed: %w", err)
	if c.OnSecurityFailure != nil {
		c.OnSecurityFailure(err)
	}
	downCtx, downCancel := context.WithTimeout(context.Background(), 10*time.Second)
	downErr := c.WireGuard.Down(downCtx)
	downCancel()
	err = errors.Join(err, downErr)
	c.logger().Error("revocation cleanup failed; stopping tunnel", "error", err)
	return err
}

func cutTag(capability string) (string, bool) {
	const prefix = "tag:"
	if len(capability) > len(prefix) && capability[:len(prefix)] == prefix {
		return capability[len(prefix):], true
	}
	return "", false
}

// ---- accessors used by the daemon ---------------------------------------

func (c *Controller) peerFor(deviceID string) *Peer {
	c.mu.Lock()
	defer c.mu.Unlock()
	if existing, ok := c.peers[deviceID]; ok {
		return existing
	}
	if len(c.peers) >= MaxPeers {
		return nil
	}
	selector := c.Config.Timing.Selector
	created := NewPeerWithSelector(deviceID, &selector)
	c.peers[deviceID] = created
	return created
}

func (c *Controller) lookupPeer(deviceID string) (*Peer, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	peer, ok := c.peers[deviceID]
	return peer, ok
}

// Peers returns a snapshot of the peer table.
func (c *Controller) Peers() []Snapshot {
	c.mu.RLock()
	peers := make([]*Peer, 0, len(c.peers))
	for _, peer := range c.peers {
		peers = append(peers, peer)
	}
	c.mu.RUnlock()
	out := make([]Snapshot, 0, len(peers))
	for _, peer := range peers {
		snapshot := peer.Snapshot()
		snapshot.ConnectionPhase, snapshot.RecoveryRemaining = c.ConnectionStatus(peer.DeviceID())
		if path := c.icePathFor(peer.DeviceID()); path != nil && path.bridge.Stats().Open {
			snapshot.DirectTransport = "ice-udp"
			snapshot.DirectEndpoint = path.remote.String()
			if snapshot.Path == PathDirectWG {
				snapshot.Endpoint = path.remote.String()
			}
		}
		if bridge := c.bridgeFor(peer.DeviceID()); bridge != nil {
			stats := bridge.Stats()
			snapshot.Relay = &stats
		}
		out = append(out, snapshot)
	}
	return out
}

// Metrics returns the current counters.
func (c *Controller) Metrics() Metrics {
	c.mu.RLock()
	defer c.mu.RUnlock()
	metrics := c.metrics
	metrics.PeersTotal = len(c.peers)
	return metrics
}

// VirtualIP is this node's overlay address.
func (c *Controller) VirtualIP() netip.Addr {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.virtualIP
}

// SetVirtualIP installs a persisted overlay address.
func (c *Controller) SetVirtualIP(addr netip.Addr) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.virtualIP = addr
}

// PortMapping is the last NAT measurement, for the doctor command.
func (c *Controller) PortMapping() nat.PortMapping {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.mapping.Behaviour == "" {
		return nat.PortMapping{Behaviour: nat.BehaviourUnknown}
	}
	return c.mapping
}

// SetSequence seeds the record counter from persisted state.
func (c *Controller) SetSequence(sequence uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if sequence > c.sequence {
		c.sequence = sequence
	}
}

// Sequence is the current record counter, for persistence.
func (c *Controller) Sequence() uint64 {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.sequence
}

func (c *Controller) DiscoveryStatus() (bool, int, int) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.Discovery == nil {
		return false, 0, 0
	}
	if backend, ok := c.Discovery.(interface{ DiscoveryStatus() (int, int) }); ok {
		peers, routes := backend.DiscoveryStatus()
		return true, peers, routes
	}
	return true, 0, 0
}

func (c *Controller) LookupSummary() *discovery.LookupSummary {
	c.mu.RLock()
	backend, ok := c.Discovery.(interface {
		LookupSummary() discovery.LookupSummary
	})
	c.mu.RUnlock()
	if !ok {
		return nil
	}
	s := backend.LookupSummary()
	return &s
}

func (c *Controller) SetDiscovery(backend discovery.Discovery) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.Discovery = backend
}

// DiscoveryLANPeers reports the local DHT's connected private-address peers.
// A backend that does not provide this metric leaves it unknown.
func (c *Controller) DiscoveryLANPeers() *int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if backend, ok := c.Discovery.(interface{ DiscoveryLANPeers() int }); ok {
		count := backend.DiscoveryLANPeers()
		return &count
	}
	return nil
}

// Records returns the latest verified record for every peer, for the on-disk
// cache that lets a restart survive a discovery outage.
func (c *Controller) Records() []discovery.PeerRecord {
	c.mu.RLock()
	peers := make([]*Peer, 0, len(c.peers))
	for _, peer := range c.peers {
		peers = append(peers, peer)
	}
	c.mu.RUnlock()
	out := make([]discovery.PeerRecord, 0, len(peers))
	for _, peer := range peers {
		if record := peer.Record(); record.DeviceID != "" {
			out = append(out, record)
		}
	}
	return out
}

// Ingest feeds a record in as if discovery had produced it. The daemon uses it
// to replay the peer cache at boot.
func (c *Controller) Ingest(ctx context.Context, record discovery.PeerRecord) {
	c.ingestRecord(ctx, record)
}

// IngestCached restores a previously verified record for a short fast-path
// probe. The signature is still checked; live discovery will replace it.
func (c *Controller) IngestCached(ctx context.Context, record discovery.PeerRecord) {
	if record.ExpiresAt < time.Now().Add(-7*24*time.Hour).Unix() || record.IssuedAt <= 0 {
		return
	}
	c.ingestRecordAt(ctx, record, time.Unix(record.IssuedAt+1, 0))
}

// RestoreLinkHint prioritizes a recent observed endpoint for one bounded
// probe. It cannot authorize a peer or claim success without a new handshake.
func (c *Controller) RestoreLinkHint(deviceID, publicKey, endpoint string, seenAt time.Time) bool {
	if time.Since(seenAt) < 0 || time.Since(seenAt) > 7*24*time.Hour {
		return false
	}
	peer, ok := c.lookupPeer(deviceID)
	if !ok || peer.Record().WireGuardPublicKey != publicKey {
		return false
	}
	address, err := netip.ParseAddrPort(endpoint)
	if err != nil || address.Addr().IsLoopback() {
		return false
	}
	kind := nat.CandidateReflexive
	if address.Addr().IsPrivate() {
		kind = nat.CandidateHost
	}
	hint := nat.NewCandidate(kind, address, 20*time.Second, time.Now())
	hint.Priority = 2000
	if !hint.Usable() {
		return false
	}
	peer.MergeCandidates(append([]nat.EndpointCandidate{hint}, peer.Candidates()...), time.Now())
	c.mu.Lock()
	c.cachedEndpoints[deviceID] = address
	c.mu.Unlock()
	return true
}

// RunCached probes previously verified endpoints while NKN is opening. It
// must finish before Signaling/Relay/Discovery are assigned and Run starts.
// It does not publish records or authorize new peers.
func (c *Controller) RunCached(ctx context.Context) {
	defer c.wg.Wait()
	c.probeCached(ctx)
	ticker := time.NewTicker(orDefault(c.Config.Timing.ReconcileInterval, 2*time.Second))
	defer ticker.Stop()
	for {
		c.reconcileOnce(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (c *Controller) probeCached(ctx context.Context) {
	c.mu.RLock()
	hints := make(map[string]netip.AddrPort, len(c.cachedEndpoints))
	for id, endpoint := range c.cachedEndpoints {
		hints[id] = endpoint
	}
	c.mu.RUnlock()
	for id, endpoint := range hints {
		peer, ok := c.lookupPeer(id)
		if !ok || peer.Revoked() || !c.Authorized(id) || c.WireGuard == nil {
			continue
		}
		c.ensureWireGuardPeer(ctx, peer)
		if peer.NeedsInstall() {
			continue
		}
		if err := c.WireGuard.UpdateEndpoint(ctx, peer.Record().WireGuardPublicKey, endpoint.String()); err != nil {
			peer.NoteError("cached endpoint: " + err.Error())
			continue
		}
		c.nudgePeer(ctx, peer)
	}
}

// Bootstrap only from admitted signed records. A cached address is a dial
// hint, never a substitute for a fresh record or WireGuard authentication.
func (c *Controller) bootstrapDiscovery(ctx context.Context) {
	for _, record := range c.Records() {
		if !c.Authorized(record.DeviceID) {
			continue
		}
		if registry, ok := c.Discovery.(interface{ RegisterPeer(discovery.PeerRecord) }); ok {
			registry.RegisterPeer(record)
		}
		if connector, ok := c.Discovery.(PeerConnector); ok && len(record.DHTAddresses) > 0 {
			addresses := append([]string(nil), record.DHTAddresses...)
			c.spawn(func() { connector.ConnectPeer(ctx, addresses) })
		}
	}
}

// Reconnect forces an immediate direct attempt for one peer.
func (c *Controller) Reconnect(deviceID string) bool {
	peer, ok := c.lookupPeer(deviceID)
	if !ok || peer.Revoked() {
		return false
	}
	peer.mu.Lock()
	peer.selector.lastDirectTry = time.Time{}
	peer.selector.failures = 0
	peer.mu.Unlock()
	return true
}

// RequestDirect also wakes the initiating client when invoked on the NAS.
// KEEPALIVE extensions are ignored by older peers, preserving compatibility.
func (c *Controller) RequestDirect(ctx context.Context, deviceID string) bool {
	if !c.Reconnect(deviceID) {
		return false
	}
	c.spawn(func() {
		refreshCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		c.gatherCandidates(refreshCtx)
		if record, err := c.buildRecord(refreshCtx); err == nil {
			c.pushRecord(refreshCtx, record)
		}
		_ = c.send(refreshCtx, deviceID, protocol.TypeKeepalive, map[string]bool{"retry_direct": true})
	})
	return true
}

// AssignVirtualIP derives this node's overlay address, avoiding addresses
// already claimed in verified records.
func (c *Controller) AssignVirtualIP() (netip.Addr, error) {
	taken := make(map[netip.Addr]string)
	for _, record := range c.Records() {
		for _, address := range record.VirtualIPs {
			if addr, err := netip.ParseAddr(address); err == nil {
				taken[addr] = record.DeviceID
			}
		}
	}
	addr, err := AllocateVirtualIP(c.Config.OverlayCIDR, c.Config.NetworkID, c.Device.DeviceID(), taken)
	if err != nil {
		return netip.Addr{}, err
	}
	c.SetVirtualIP(addr)
	return addr, nil
}

// ---- publish and discover -----------------------------------------------

func (c *Controller) gatherCandidates(ctx context.Context) {
	if c.Candidates == nil {
		return
	}
	c.mu.Lock()
	c.gatherID++
	id := c.gatherID
	c.mu.Unlock()
	// Bound startup and refresh, including DNS and all STUN servers together.
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	candidates, mapping, err := c.Candidates.Gather(ctx)
	c.mu.Lock()
	if id != c.gatherID {
		c.mu.Unlock()
		return // a newer probe, clock correction or network change superseded us
	}
	if err != nil {
		c.mapping = nat.PortMapping{Behaviour: nat.BehaviourUnknown}
		c.mu.Unlock()
		c.logger().Warn("candidate gathering failed", "component", "nat", "error", err)
		return
	}
	c.natHistory.observe(mapping, time.Now())
	// A transient STUN outage must not erase a still-valid public mapping
	// and reset every peer's retry backoff on the next published record.
	reflexive := false
	for _, candidate := range candidates {
		if candidate.Type == nat.CandidateReflexive {
			reflexive = true
			break
		}
	}
	if !reflexive {
		for _, candidate := range c.selfCands {
			if candidate.Type == nat.CandidateReflexive && !candidate.Expired(time.Now()) {
				candidates = append(candidates, candidate)
			}
		}
		candidates = nat.SanitiseCandidates(candidates, time.Now())
	}
	c.selfCands = candidates
	c.mapping = mapping
	c.mu.Unlock()
}

// RefreshCandidates gathers this node's candidates now instead of at the next
// republish. A phone calls it after switching between Wi-Fi and mobile data.
func (c *Controller) RefreshCandidates(ctx context.Context) {
	c.gatherCandidates(ctx)
}

// NetworkChanged is called when this host's network changed (a new address,
// another Wi-Fi, a cable plugged in). It does three things, none of which
// disturbs a path that still works:
//
//   - sends a packet to every peer now, so WireGuard on the other side roams
//     to our new address at once instead of at the next keepalive;
//   - gathers candidates and pushes the fresh record to the peers, for the
//     case where the old path is gone and a new punch is needed;
//   - clears the direct-retry backoff, so that punch is not delayed by a wait
//     earned on the previous network.
func (c *Controller) NetworkChanged(ctx context.Context) {
	c.mu.Lock()
	c.invalidateCandidatesLocked()
	var cancelChecks []context.CancelFunc
	for _, operation := range c.iceOperations {
		cancelChecks = append(cancelChecks, operation.cancel)
	}
	c.mu.Unlock()
	for _, cancel := range cancelChecks {
		cancel()
	}
	c.mu.RLock()
	peers := make([]*Peer, 0, len(c.peers))
	for _, peer := range c.peers {
		peers = append(peers, peer)
	}
	c.mu.RUnlock()
	for _, peer := range peers {
		if peer.Revoked() {
			continue
		}
		c.Reconnect(peer.DeviceID())
		if c.icePathFor(peer.DeviceID()) != nil {
			c.closeICEPath(peer.DeviceID())
			peer.endpointMu.Lock()
			peer.mu.Lock()
			peer.path, peer.selector.current = PathNone, PathNone
			peer.mu.Unlock()
			peer.endpointMu.Unlock()
			if bridge := c.bridgeFor(peer.DeviceID()); bridge != nil {
				c.activateBridge(ctx, peer, bridge)
			}
		}
		c.nudgePeer(ctx, peer)
	}
	c.gatherCandidates(ctx)
	if record, err := c.buildRecord(ctx); err == nil {
		c.pushRecord(ctx, record)
	}
	c.logger().Info("network changed; refreshed candidates and nudged peers", "component", "mesh", "peers", len(peers))
}

// nudgePeer makes WireGuard send to the peer now.
func (c *Controller) nudgePeer(ctx context.Context, peer *Peer) {
	if c.Nudge == nil {
		return
	}
	record := peer.Record()
	if len(record.VirtualIPs) == 0 {
		return
	}
	if addr, err := netip.ParseAddr(record.VirtualIPs[0]); err == nil {
		c.Nudge(ctx, addr)
	}
}

// receiveTimeout is the silence after which a path counts as dead; zero
// disables the check.
func (c *Controller) receiveTimeout() time.Duration {
	switch timeout := c.Config.Timing.ReceiveTimeout; {
	case timeout < 0:
		return 0
	case timeout > 0:
		return timeout
	}
	if c.Config.Keepalive <= 0 {
		return 0
	}
	return time.Duration(2*c.Config.Keepalive)*time.Second + 5*time.Second
}

func (c *Controller) ownCandidates() []nat.EndpointCandidate {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return append([]nat.EndpointCandidate(nil), c.selfCands...)
}

func (c *Controller) buildRecord(ctx context.Context) (discovery.PeerRecord, error) {
	c.mu.Lock()
	c.sequence++
	sequence := c.sequence
	virtual := c.virtualIP
	c.mu.Unlock()
	if c.ReserveSequence != nil {
		if err := c.ReserveSequence(sequence); err != nil {
			return discovery.PeerRecord{}, err
		}
	}

	capabilities := c.capabilities()
	for _, tag := range c.Config.DeviceTags {
		capabilities = append(capabilities, "tag:"+tag)
	}
	record := discovery.PeerRecord{
		NetworkID:    c.Config.NetworkID,
		Name:         c.Config.DeviceName,
		NKNAddress:   c.Signaling.LocalAddress(),
		Candidates:   c.ownCandidates(),
		Capabilities: capabilities,
	}
	if connector, ok := c.Discovery.(PeerConnector); ok {
		record.DHTAddresses = connector.LocalAddresses()
	}
	if c.Membership != nil {
		record.MembershipProof = c.Membership.Proof(c.Device.DeviceID(), c.Device.PublicKey())
	}
	if virtual.IsValid() {
		record.VirtualIPs = []string{virtual.String()}
	}
	if c.WireGuard != nil {
		if key, err := c.WireGuard.PublicKey(ctx); err == nil {
			record.WireGuardPublicKey = key
		}
	}
	ttl := c.Config.RecordTTL
	if ttl <= 0 {
		ttl = discovery.DefaultRecordTTL
	}
	return discovery.Sign(c.Device, record, sequence, ttl, time.Now())
}

func (c *Controller) publishLoop(ctx context.Context) {
	interval := orDefault(c.Config.Timing.RepublishInterval, 30*time.Second)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	first := true
	clockAdjusted := false
	for {
		if !first {
			c.gatherCandidates(ctx)
		}
		first = false
		c.bootstrapDiscovery(ctx)
		record, err := c.buildRecord(ctx)
		if err != nil {
			c.logger().Error("building peer record failed", "component", "discovery", "error", err)
		} else {
			// Keep a fresh signed local record available to peers whose NKN is
			// down, without advertising or querying DHT while NKN is healthy.
			if local, ok := c.Discovery.(interface {
				StoreRecord(discovery.PeerRecord) error
			}); ok {
				_ = local.StoreRecord(record)
			}
			if c.Discovery != nil && c.DiscoveryFallbackActive() && c.discoveryPublicationDue(record, time.Now()) {
				if err := c.Discovery.Publish(ctx, record); err != nil && ctx.Err() == nil {
					// Publishing failing is survivable: established tunnels do
					// not depend on it (spec §59), and the next tick retries.
					c.logger().Warn("publishing peer record failed", "component", "discovery", "error", err)
				} else {
					c.notePublication("", record, time.Now(), false)
				}
			}
			if clockAdjusted {
				c.refreshLiveRecords(ctx, record)
			} else {
				c.pushRecord(ctx, record)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			clockAdjusted = false
		case <-c.clockRefresh:
			clockAdjusted = true
			ticker.Reset(interval)
		}
	}
}

// maxRecordPushes bounds the per-tick fan-out of our own record.
const maxRecordPushes = 64

// pushRecord sends our fresh record straight to every known peer over
// signalling. Discovery would get it there eventually; this gets it there now,
// which is what makes roaming fast (a new public address reaches peers within
// one republish interval) and what keeps a deployment with no discovery
// backend at all from letting records expire.
func (c *Controller) pushRecord(ctx context.Context, record discovery.PeerRecord) {
	pushed := 0
	for _, peer := range c.Records() {
		if pushed == maxRecordPushes {
			return
		}
		pushed++
		c.publishToPeer(ctx, peer.DeviceID, record, false)
	}
}

func (c *Controller) discoverLoop(ctx context.Context) {
	updates, err := c.Discovery.Watch(ctx, c.Config.NetworkID)
	if err != nil {
		c.logger().Warn("discovery watch unavailable, polling only", "component", "discovery", "error", err)
	}
	ticker := time.NewTicker(orDefault(c.Config.Timing.PollInterval, 15*time.Second))
	defer ticker.Stop()
	c.pollDiscovery(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case record, open := <-updates:
			if !open {
				updates = nil
				continue
			}
			c.ingestRecord(ctx, record)
		case <-ticker.C:
			c.pollDiscovery(ctx)
		}
	}
}

// rendezvousLoop introduces this node to every address a rendezvous source
// names. The introduction is our signed record; an address that belongs to a
// member answers with theirs, and ingestRecord takes it from there.
func (c *Controller) rendezvousLoop(ctx context.Context) {
	if !signalingReady(ctx, c.Signaling) {
		return
	}
	ticker := time.NewTicker(orDefault(c.Config.Timing.PollInterval, 15*time.Second))
	defer ticker.Stop()
	for {
		c.mu.RLock()
		approved := make([]string, 0, len(c.bootstrapAddresses))
		for _, address := range c.bootstrapAddresses {
			approved = append(approved, address)
		}
		c.mu.RUnlock()
		if !c.Config.OwnerDevice && !c.Config.ClientDevice {
			c.introduceWithInterval(ctx, approved, orDefault(c.Config.Timing.PollInterval, 15*time.Second))
		}
		if err := c.Rendezvous.Announce(ctx); err != nil && ctx.Err() == nil {
			c.logger().Warn("rendezvous announce failed", "component", "rendezvous", "error", err)
		}
		if !c.Config.OwnerDevice && !c.Config.ClientDevice {
			if addresses, err := c.Rendezvous.Addresses(ctx); err == nil {
				c.introduce(ctx, addresses)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// reintroduceAfter is how often an address that has not become a peer is
// re-sent our record. Long enough that a topic full of strangers costs little,
// short enough that a member who was offline is picked up within minutes.
const reintroduceAfter = 5 * time.Minute

func signalingReady(ctx context.Context, transport signaling.Transport) bool {
	if ready, ok := transport.(interface{ Ready() <-chan struct{} }); ok {
		select {
		case <-ctx.Done():
			return false
		case <-ready.Ready():
		}
	}
	return ctx.Err() == nil
}

func (c *Controller) introduce(ctx context.Context, addresses []string) {
	interval := reintroduceAfter
	if c.Config.ClientDevice {
		interval = orDefault(c.Config.Timing.PollInterval, 15*time.Second)
	}
	c.introduceWithInterval(ctx, addresses, interval)
}

func (c *Controller) introduceWithInterval(ctx context.Context, addresses []string, interval time.Duration) {
	self := c.Signaling.LocalAddress()
	known := make(map[string]struct{})
	for _, record := range c.Records() {
		// Waiting peers may have only a stale cache. Re-request the current
		// signed record until a working path exists.
		if peer, ok := c.lookupPeer(record.DeviceID); ok && peer.Path() != PathNone {
			known[record.NKNAddress] = struct{}{}
		}
	}
	var record []byte
	now := time.Now()
	for _, address := range addresses {
		if address == "" || address == self {
			continue
		}
		if _, isPeer := known[address]; isPeer {
			continue
		}
		c.mu.Lock()
		last, sent := c.introduced[address]
		retryInterval := interval
		if c.Config.OwnerDevice {
			retryInterval = offlineInterval(interval, c.introductionAttempts[address])
		}
		if sent && now.Sub(last) < retryInterval {
			c.mu.Unlock()
			continue
		}
		if len(c.introduced) >= maxIntroduced {
			for stale, at := range c.introduced {
				if now.Sub(at) >= reintroduceAfter {
					delete(c.introduced, stale)
				}
			}
			if len(c.introduced) >= maxIntroduced {
				c.mu.Unlock()
				return
			}
		}
		c.introduced[address] = now
		c.mu.Unlock()
		if record == nil {
			built, err := c.buildRecord(ctx)
			if err != nil {
				return
			}
			if record, err = built.Marshal(); err != nil {
				return
			}
		}
		envelope, err := protocol.Seal(c.Device, c.Config.NetworkID, "", protocol.TypePeerInfo, protocol.PeerInfo{Record: record, WantReply: true})
		if err != nil {
			return
		}
		if err := c.Signaling.SendAddress(ctx, address, envelope); err != nil {
			// A startup/offline send must not consume the retry interval.
			c.mu.Lock()
			if c.introduced[address] == now {
				delete(c.introduced, address)
			}
			c.mu.Unlock()
		}
		if c.Config.OwnerDevice {
			c.mu.Lock()
			// Successful local send is not evidence that an offline recipient
			// received it. Back off until a fresh signed record comes back.
			c.introduced[address] = now
			if c.introductionAttempts[address] < 16 {
				c.introductionAttempts[address]++
			}
			c.mu.Unlock()
		}
	}
}

func (c *Controller) onCredential(ctx context.Context, e protocol.Envelope) error {
	var update protocol.CredentialUpdate
	if !c.Config.ClientDevice || !c.Config.RequireApproval || c.CredentialAddress == "" ||
		e.ToDeviceID != c.Device.DeviceID() || e.FromDeviceID != c.CredentialOwner ||
		signaling.Source(ctx) != c.CredentialAddress || e.DecodePayload(&update) != nil || !membership.ValidJoinSecret(update.Secret) {
		return errors.New("invalid credential source or payload")
	}
	c.mu.Lock()
	if len(update.ConnectionID) != 32 || c.clientConnectionID != update.ConnectionID || c.clientInfoReceived || !time.Now().Before(c.clientConnectUntil) {
		c.mu.Unlock()
		return errors.New("stale credential update")
	}
	c.clientInfoReceived = true
	c.mu.Unlock()
	if err := c.AcceptCredential(update.Secret); err != nil {
		c.mu.Lock()
		if c.clientConnectionID == update.ConnectionID {
			c.clientInfoReceived = false
		}
		c.mu.Unlock()
		return errors.New("credential update failed")
	}
	return nil
}

// onPeerInfo accepts an introduction. It is an open message type, so the
// sender may be a stranger: the record inside must be signed by the same key
// that signed the envelope, and ingestRecord then applies the full chain —
// signature, freshness, membership proof, ACL — exactly as for a DHT record.
func (c *Controller) onPeerInfo(ctx context.Context, envelope protocol.Envelope) error {
	var info protocol.PeerInfo
	if err := envelope.DecodePayload(&info); err != nil {
		return err
	}
	record, err := discovery.UnmarshalRecord(info.Record)
	if err != nil {
		return err
	}
	if record.DeviceID != envelope.FromDeviceID {
		return errors.New("mesh: PEER_INFO carries someone else's record")
	}
	if c.Config.OwnerDevice && info.WantReply {
		// Only an approved root signing a fresh connection request on its pinned
		// NKN identity may recover after rotation. Never use the record as a reply address.
		if c.RefreshCredential != nil && c.Membership != nil && len(info.ConnectionID) == 32 &&
			signaling.Source(ctx) != "" && signaling.Source(ctx) == record.NKNAddress &&
			c.Authorized(record.DeviceID) && record.Verify(c.Config.NetworkID, time.Now()) == nil &&
			c.Membership.Verify(record.DeviceID, record.RootPublicKey, record.MembershipProof) != nil {
			return c.RefreshCredential(ctx, record.DeviceID, signaling.Source(ctx), info.ConnectionID)
		}
		if record.Verify(c.Config.NetworkID, time.Now()) != nil || !c.admit(record) || !c.permits(record) {
			c.refuseUnapproved(ctx, record)
			return nil
		}
		if !c.acceptConnectionRequest(record.DeviceID, info, envelope.Timestamp) {
			return nil
		}
	}
	c.ingestRecord(ctx, record)
	if c.Config.ClientDevice && record.Verify(c.Config.NetworkID, time.Now()) == nil && c.admit(record) {
		c.mu.Lock()
		if info.ConnectionID == c.clientConnectionID || !protocol.HasCapability(record.Capabilities, protocol.CapRecordRenewalV1) {
			c.clientInfoReceived = true
		}
		c.mu.Unlock()
		c.receiveSubnetOffer(ctx, envelope, record, info)
	}
	if !c.Authorized(record.DeviceID) {
		c.refuseUnapproved(ctx, record)
		return nil
	}
	if !info.WantReply {
		return nil
	}
	own, err := c.buildRecord(ctx)
	if err != nil {
		return err
	}
	raw, err := own.Marshal()
	if err != nil {
		return err
	}
	if c.Config.OwnerDevice && !c.ownerConnectionActive(record.DeviceID, time.Now()) {
		return nil
	}
	reply := protocol.PeerInfo{Record: raw, ConnectionID: info.ConnectionID, ConnectUntil: info.ConnectUntil}
	err = c.replyPeerInfo(ctx, envelope, record, info, reply)
	if err == nil {
		c.notePublication(record.DeviceID, own, time.Now(), false)
	}
	return err
}

// refuseInterval bounds NOT_AUTHORIZED replies to one device.
const refuseInterval = time.Minute

// refuseUnapproved tells a device that holds the network's join secret but is
// not on the owner's approval list — in practice, a device the owner revoked —
// that it will not be admitted. Without the reply such a client can only show
// "NAS not answering", which is indistinguishable from the NAS being offline.
//
// The reply goes only to a record that is correctly signed, fresh, carries a
// valid membership proof and arrived from the NKN address the record names, so
// a stranger learns nothing and cannot aim the reply at a third party. It is
// sent only by an owner that requires approval, the one node whose approval
// list is authoritative.
func (c *Controller) refuseUnapproved(ctx context.Context, record discovery.PeerRecord) {
	if !c.Config.OwnerDevice || !c.Config.RequireApproval || c.Membership == nil {
		return
	}
	source := signaling.Source(ctx)
	if source == "" || source != record.NKNAddress {
		return
	}
	if record.Verify(c.Config.NetworkID, time.Now()) != nil ||
		c.Membership.Verify(record.DeviceID, record.RootPublicKey, record.MembershipProof) != nil {
		return
	}
	now := time.Now()
	c.mu.Lock()
	if last, ok := c.refused[record.DeviceID]; ok && now.Sub(last) < refuseInterval {
		c.mu.Unlock()
		return
	}
	if len(c.refused) >= maxIntroduced {
		for id, at := range c.refused {
			if now.Sub(at) >= refuseInterval {
				delete(c.refused, id)
			}
		}
		if len(c.refused) >= maxIntroduced {
			c.mu.Unlock()
			return
		}
	}
	c.refused[record.DeviceID] = now
	c.mu.Unlock()
	envelope, err := protocol.Seal(c.Device, c.Config.NetworkID, record.DeviceID, protocol.TypeError, protocol.Error{
		Code:    protocol.ErrorNotAuthorized,
		Message: "this device is not approved by the network owner",
	})
	if err != nil {
		return
	}
	if err := c.Signaling.SendAddress(ctx, source, envelope); err == nil {
		c.logger().Info("told unapproved device it is not admitted", "component", "mesh", "peer", record.DeviceID)
	}
}

func (c *Controller) pollDiscovery(ctx context.Context) {
	if !c.DiscoveryFallbackActive() {
		return
	}
	records, err := c.Discovery.Lookup(ctx, c.Config.NetworkID)
	if err != nil {
		return
	}
	for _, record := range records {
		c.ingestRecord(ctx, record)
	}
}

// ingestRecord is where an untrusted record becomes a peer: signature and
// freshness first, then membership, then policy. A failure at any step is
// counted and dropped — the store is untrusted, so bad input is expected.
func (c *Controller) ingestRecord(ctx context.Context, record discovery.PeerRecord) {
	c.ingestRecordAt(ctx, record, time.Now())
}

func (c *Controller) ingestRecordAt(ctx context.Context, record discovery.PeerRecord, verifyAt time.Time) {
	if record.DeviceID == c.Device.DeviceID() {
		return
	}
	reject := func(reason string, err error) {
		c.mu.Lock()
		c.metrics.RecordsRejected++
		c.mu.Unlock()
		c.logger().Debug("peer record rejected", "component", "discovery", "peer", record.DeviceID, "reason", reason, "error", err)
	}
	if err := record.Verify(c.Config.NetworkID, verifyAt); err != nil {
		reject("verify", err)
		return
	}
	if !c.admit(record) {
		reject("membership", nil)
		return
	}
	if !c.permits(record) {
		reject("acl", nil)
		return
	}
	peer := c.peerFor(record.DeviceID)
	if peer == nil {
		reject("peer table full", nil)
		return
	}
	previous := peer.Record()
	if !peer.SetRecord(record) {
		return
	}
	if c.RecordAccepted != nil && record.ExpiresAt >= time.Now().Unix() {
		c.RecordAccepted()
	}
	if verifyAt.After(time.Now().Add(-time.Second)) {
		c.mu.Lock()
		delete(c.introductionAttempts, record.NKNAddress)
		publication := c.publications[record.DeviceID]
		publication.attempts = 0
		c.publications[record.DeviceID] = publication
		c.mu.Unlock()
	}
	if connector, ok := c.Discovery.(PeerConnector); ok && len(record.DHTAddresses) > 0 {
		if registry, ok := c.Discovery.(interface{ RegisterPeer(discovery.PeerRecord) }); ok {
			registry.RegisterPeer(record)
		}
		addresses := append([]string(nil), record.DHTAddresses...)
		c.spawn(func() { connector.ConnectPeer(ctx, addresses) })
	}
	if previous.DeviceID != "" && !sameCandidates(previous.Candidates, record.Candidates) && peer.Path() != PathDirectWG {
		// The peer moved. Whatever backoff its old address earned says
		// nothing about the new one, so try the new one now.
		c.Reconnect(record.DeviceID)
	}
	if record.NKNAddress != "" && c.Signaling != nil {
		c.Signaling.SetPeerAddress(record.DeviceID, record.NKNAddress)
		if c.Config.OwnerDevice {
			c.RememberApprovedAddress(record.DeviceID, record.NKNAddress)
		}
	}
	state := peer.State()
	if state == StateUnknown || state == StateOffline || state == StateDegraded {
		_, _ = peer.Apply(EventRecordSeen, time.Now())
		c.logger().Info("peer discovered", "component", "mesh", "peer", record.DeviceID, "name", record.Name)
		if c.Signaling != nil && (!c.Config.OwnerDevice || c.ownerConnectionActive(record.DeviceID, time.Now())) {
			c.sendHello(ctx, peer)
		}
	}
}

// ---- signalling ----------------------------------------------------------

func (c *Controller) newDispatcher() *signaling.Dispatcher {
	dispatcher := &signaling.Dispatcher{
		Acceptor: &protocol.Acceptor{
			NetworkID:     c.Config.NetworkID,
			LocalDeviceID: c.Device.DeviceID(),
			Replay:        protocol.NewReplayCache(0, 0),
		},
		Authorized: c.Authorized,
		Open:       map[protocol.MessageType]bool{protocol.TypePeerInfo: true, protocol.TypePairRequest: true},
		OpenLimit:  signaling.NewRateLimiter(10, 30),
		OnRejected: func(inbound signaling.Inbound, err error) {
			c.mu.Lock()
			c.metrics.EnvelopesRejected++
			rejected := c.metrics.EnvelopesRejected
			c.mu.Unlock()
			if rejected <= 5 || rejected%100 == 0 {
				c.logger().Warn("control message rejected", "component", "signaling", "from", inbound.Envelope.FromDeviceID, "type", inbound.Envelope.Type, "error", err)
			}
		},
	}
	dispatcher.Handle(protocol.TypePeerInfo, c.onPeerInfo)
	if c.AcceptCredential != nil {
		dispatcher.Handle(protocol.TypeRekey, c.onCredential)
	}
	if c.PairRequest != nil {
		dispatcher.Handle(protocol.TypePairRequest, c.PairRequest)
	}
	dispatcher.Handle(protocol.TypeHello, c.onHello)
	dispatcher.Handle(protocol.TypeCandidate, c.onCandidate)
	dispatcher.Handle(protocol.TypePunchRequest, c.onPunchRequest)
	dispatcher.Handle(protocol.TypePunchAck, c.onPunchAck)
	dispatcher.Handle(protocol.TypeICEOffer, c.onICEOffer)
	dispatcher.Handle(protocol.TypeICEAnswer, c.onICEAnswer)
	dispatcher.Handle(protocol.TypeWGReady, c.onWGReady)
	dispatcher.Handle(protocol.TypeKeepalive, c.onRecordKeepalive)
	dispatcher.Handle(protocol.TypeDisconnect, c.onDisconnect)
	dispatcher.Handle(protocol.TypeError, c.onError)
	return dispatcher
}

func (c *Controller) send(ctx context.Context, deviceID string, messageType protocol.MessageType, payload any) error {
	if c.Config.OwnerDevice && messageType != protocol.TypeError && !c.ownerConnectionActive(deviceID, time.Now()) {
		return nil
	}
	envelope, err := protocol.Seal(c.Device, c.Config.NetworkID, deviceID, messageType, payload)
	if err != nil {
		return err
	}
	return c.Signaling.Send(ctx, deviceID, envelope)
}

func (c *Controller) sendHello(ctx context.Context, peer *Peer) {
	if c.Config.OwnerDevice && !c.ownerConnectionActive(peer.DeviceID(), time.Now()) {
		return
	}
	hello := protocol.Hello{
		Versions:     protocol.LocalVersionRange(),
		Capabilities: c.capabilities(),
		DeviceName:   c.Config.DeviceName,
	}
	if err := c.send(ctx, peer.DeviceID(), protocol.TypeHello, hello); err != nil {
		peer.NoteError("hello: " + err.Error())
		return
	}
	_, _ = peer.Apply(EventHelloSent, time.Now())
	// Candidates go out with the HELLO rather than waiting for the reply. The
	// peer may not know us yet and drop the HELLO; sending both means whichever
	// side discovers the other second still ends up with both candidate sets.
	c.sendCandidates(ctx, peer)
}

func (c *Controller) sendCandidates(ctx context.Context, peer *Peer) {
	encoded, err := json.Marshal(c.ownCandidates())
	if err != nil {
		return
	}
	set := protocol.CandidateSet{Candidates: encoded}
	if c.WireGuard != nil {
		if key, err := c.WireGuard.PublicKey(ctx); err == nil {
			set.WireGuardPublicKey = key
		}
	}
	if virtual := c.VirtualIP(); virtual.IsValid() {
		set.VirtualIPs = []string{virtual.String()}
	}
	if err := c.send(ctx, peer.DeviceID(), protocol.TypeCandidate, set); err != nil {
		peer.NoteError("candidates: " + err.Error())
	}
}

func decodeCandidates(raw []byte) ([]nat.EndpointCandidate, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var candidates []nat.EndpointCandidate
	if err := json.Unmarshal(raw, &candidates); err != nil {
		return nil, err
	}
	if len(candidates) > nat.MaxCandidates {
		candidates = candidates[:nat.MaxCandidates]
	}
	return candidates, nil
}

func (c *Controller) onHello(ctx context.Context, envelope protocol.Envelope) error {
	if c.Config.OwnerDevice && !c.ownerConnectionActive(envelope.FromDeviceID, time.Now()) {
		return nil
	}
	var hello protocol.Hello
	if err := envelope.DecodePayload(&hello); err != nil {
		return err
	}
	if _, ok := protocol.Negotiate(protocol.LocalVersionRange(), hello.Versions); !ok {
		return c.send(ctx, envelope.FromDeviceID, protocol.TypeError, protocol.Error{
			Code:    protocol.ErrorVersionUnsupported,
			Message: fmt.Sprintf("this node speaks %d..%d", protocol.MinVersion, protocol.Version),
		})
	}
	peer, ok := c.lookupPeer(envelope.FromDeviceID)
	if !ok {
		// Authorized but no record yet: discovery will create the peer. We
		// do not create peers from signalling alone, because a peer without a
		// verified record has no pinned WireGuard key.
		return nil
	}
	_, _ = peer.Apply(EventHelloReceived, time.Now())
	c.sendCandidates(ctx, peer)
	return nil
}

func (c *Controller) onCandidate(_ context.Context, envelope protocol.Envelope) error {
	var set protocol.CandidateSet
	if err := envelope.DecodePayload(&set); err != nil {
		return err
	}
	peer, ok := c.lookupPeer(envelope.FromDeviceID)
	if !ok {
		return nil
	}
	// The key in a CANDIDATE message must match the one in the signed record.
	// A mismatch is either a rotation we have not seen the record for yet or
	// an attack; either way, the record is what we trust.
	if set.WireGuardPublicKey != "" && set.WireGuardPublicKey != peer.Record().WireGuardPublicKey {
		return errors.New("mesh: candidate set carries a key that does not match the signed record")
	}
	candidates, err := decodeCandidates(set.Candidates)
	if err != nil {
		return err
	}
	peer.MergeCandidates(candidates, time.Now())
	_, _ = peer.Apply(EventCandidatesGot, time.Now())
	return nil
}

func (c *Controller) onPunchRequest(ctx context.Context, envelope protocol.Envelope) error {
	if c.Config.OwnerDevice && !c.ownerConnectionActive(envelope.FromDeviceID, time.Now()) {
		return nil
	}
	var request protocol.PunchRequest
	if err := envelope.DecodePayload(&request); err != nil {
		return err
	}
	peer, ok := c.lookupPeer(envelope.FromDeviceID)
	if !ok {
		return nil
	}
	candidates, err := decodeCandidates(request.Candidates)
	if err != nil {
		return err
	}
	if len(candidates) > 0 {
		peer.MergeCandidates(candidates, time.Now())
	}
	startAt := time.UnixMilli(request.StartAtUnixMilli)
	// A rendezvous far in the future is either a clock problem or an attempt
	// to park our goroutine; refuse it rather than wait.
	if time.Until(startAt) > 10*time.Second {
		return c.send(ctx, envelope.FromDeviceID, protocol.TypePunchAck, protocol.PunchAck{Round: request.Round, Reason: "rendezvous too far ahead"})
	}
	if !peer.BeginAttempt() {
		return c.send(ctx, envelope.FromDeviceID, protocol.TypePunchAck, protocol.PunchAck{Round: request.Round, Reason: "attempt in progress"})
	}
	if err := c.send(ctx, envelope.FromDeviceID, protocol.TypePunchAck, protocol.PunchAck{Round: request.Round, Accepted: true}); err != nil {
		peer.EndAttempt(false)
		return err
	}
	var token nat.SessionToken
	copy(token[:], request.Token)
	c.ensureWireGuardPeer(ctx, peer)
	c.spawn(func() { c.runAttempt(ctx, peer, startAt, token, false) })
	return nil
}

func (c *Controller) onPunchAck(_ context.Context, envelope protocol.Envelope) error {
	var ack protocol.PunchAck
	if err := envelope.DecodePayload(&ack); err != nil {
		return err
	}
	if !ack.Accepted {
		if peer, ok := c.lookupPeer(envelope.FromDeviceID); ok {
			peer.NoteError("peer declined direct attempt: " + ack.Reason)
		}
	}
	return nil
}

func (c *Controller) onWGReady(_ context.Context, envelope protocol.Envelope) error {
	c.logger().Info("peer reports wireguard ready", "component", "mesh", "peer", envelope.FromDeviceID)
	return nil
}

func (c *Controller) onDisconnect(_ context.Context, envelope protocol.Envelope) error {
	var request protocol.Disconnect
	if err := envelope.DecodePayload(&request); err != nil {
		return err
	}
	if c.Config.OwnerDevice {
		c.stopOwnerConnection(envelope.FromDeviceID, request.ConnectionID, "客户端已断开")
	}
	if peer, ok := c.lookupPeer(envelope.FromDeviceID); ok {
		peer.NoteError("peer disconnected")
	}
	return nil
}

func (c *Controller) onError(_ context.Context, envelope protocol.Envelope) error {
	var report protocol.Error
	if err := envelope.DecodePayload(&report); err != nil {
		return err
	}
	c.logger().Warn("peer reported an error", "component", "signaling", "peer", envelope.FromDeviceID, "code", report.Code, "message", report.Message)
	if c.OnPeerError != nil {
		c.OnPeerError(envelope.FromDeviceID, report)
	}
	return nil
}

func sameCandidates(a, b []nat.EndpointCandidate) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].IP != b[i].IP || a[i].Port != b[i].Port || a[i].Type != b[i].Type {
			return false
		}
	}
	return true
}

func orDefault(value, fallback time.Duration) time.Duration {
	if value > 0 {
		return value
	}
	return fallback
}
