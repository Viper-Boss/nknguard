//go:build libp2pdht

// Package dht supplies private libp2p discovery using direct peers and
// short-lived encrypted rendezvous replicas on connected neighbors.
package dht

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	libp2p "github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	mdns "github.com/libp2p/go-libp2p/p2p/discovery/mdns"
	"github.com/multiformats/go-multiaddr"

	"github.com/Viper-Boss/nknguard/pkg/discovery"
	"github.com/Viper-Boss/nknguard/pkg/signaling"
)

// RecordProtocol serves this node's signed peer record.
const RecordProtocol = protocol.ID("/nknguard/record/1.0.0")

// LANServiceName scopes mDNS announcements to this project.
const LANServiceName = "nknguard"

var allowedProtocols = []string{
	"/ipfs/id/1.0.0",
	"/ipfs/id/push/1.0.0",
	"/ipfs/ping/1.0.0",
	string(RecordProtocol), string(indexProtocol),
	string(PrivateRecordProtocol),
	string(SignalProtocol),
}

// Options configures the backend.
type Options struct {
	StateDir       string
	ListenPort     int
	BootstrapPeers []string
	LANDiscovery   bool
	// Phones participate without serving a permanent routing table.
	ClientMode bool
	MapPorts   bool
	// Rendezvous is membership.Key.Rendezvous(): the providers key. Derived
	// from the join secret, so a network id alone does not enumerate members.
	Rendezvous       string
	RecordAllowed    func(discovery.PeerRecord) bool
	PrivateRecordKey []byte
	Logger           *slog.Logger
	// Android supplies underlying addresses because net.Interfaces is restricted.
	InterfaceAddresses func() ([]net.Addr, error)
}

// Backend implements discovery.Discovery.
type Backend struct {
	index      map[peer.ID]replica
	lastLookup discovery.LookupSummary
	opts       Options
	host       host.Host
	mdns       io.Closer
	cancel     context.CancelFunc

	mu          sync.RWMutex
	own         []byte
	bindings    map[string]peer.ID
	publicPeers map[peer.ID]bool
	publicHints map[peer.ID]bootstrapHint
	dialing     map[peer.ID]bool
	inbound     chan signaling.Inbound
	slots       chan struct{}
}

// Open starts the host.
func Open(ctx context.Context, opts Options) (*Backend, error) {
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	identity, err := loadOrCreateIdentity(filepath.Join(opts.StateDir, "libp2p.key"))
	if err != nil {
		return nil, err
	}
	hostOptions := []libp2p.Option{
		libp2p.Identity(identity),
		libp2p.ListenAddrStrings(fmt.Sprintf("/ip4/0.0.0.0/tcp/%d", opts.ListenPort), fmt.Sprintf("/ip6/::/tcp/%d", opts.ListenPort)),
		// This node never carries anyone else's bytes over libp2p.
		libp2p.DisableRelay(),
	}
	if opts.MapPorts {
		hostOptions = append(hostOptions, libp2p.NATPortMap())
	}
	created, err := libp2p.New(hostOptions...)
	if err != nil {
		return nil, fmt.Errorf("dht: start host: %w", err)
	}
	runCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	backend := &Backend{opts: opts, host: created, index: make(map[peer.ID]replica), cancel: cancel,
		bindings: make(map[string]peer.ID), publicPeers: make(map[peer.ID]bool), publicHints: make(map[peer.ID]bootstrapHint), dialing: make(map[peer.ID]bool), inbound: make(chan signaling.Inbound, 128), slots: make(chan struct{}, 16)}
	if !opts.ClientMode {
		created.SetStreamHandler(indexProtocol, backend.serveIndex)
	}
	if opts.RecordAllowed == nil {
		created.SetStreamHandler(RecordProtocol, backend.serveRecord)
	}
	created.SetStreamHandler(PrivateRecordProtocol, backend.servePrivateRecord)
	created.SetStreamHandler(SignalProtocol, backend.serveSignal)
	prune(created, opts.Logger)

	if opts.LANDiscovery {
		service := mdns.NewMdnsService(created, LANServiceName, &notifee{backend: backend, ctx: runCtx})
		if err := service.Start(); err == nil {
			backend.mdns = service
		} else {
			opts.Logger.Warn("LAN discovery unavailable", "component", "dht", "error", err)
		}
	}
	go backend.restoreBootstrapHints(runCtx)
	for _, address := range opts.BootstrapPeers {
		if info, err := parse(address); err == nil {
			go func(info peer.AddrInfo) {
				dialCtx, cancelDial := context.WithTimeout(runCtx, 15*time.Second)
				defer cancelDial()
				_ = created.Connect(dialCtx, info)
			}(info)
		}
	}
	return backend, nil
}

// DiscoveryStatus is local telemetry, never a count of the global network.
func (b *Backend) DiscoveryStatus() (int, int) {
	neighbors := b.host.Network().Peers()
	routes := 0
	for _, id := range neighbors {
		if supported, err := b.host.Peerstore().SupportsProtocols(id, indexProtocol, PrivateRecordProtocol); err == nil && len(supported) > 0 {
			routes++
		}
	}
	return len(neighbors), routes
}

// DiscoveryLANPeers counts each connected peer once, even with multiple links.
func (b *Backend) DiscoveryLANPeers() int {
	count := 0
	for _, id := range b.host.Network().Peers() {
		for _, conn := range b.host.Network().ConnsToPeer(id) {
			address := conn.RemoteMultiaddr()
			raw, err := address.ValueForProtocol(multiaddr.P_IP4)
			if err != nil {
				raw, err = address.ValueForProtocol(multiaddr.P_IP6)
			}
			if err != nil {
				continue
			}
			ip, err := netip.ParseAddr(raw)
			if err == nil && (ip.IsPrivate() || ip.IsLinkLocalUnicast()) {
				count++
				break
			}
		}
	}
	return count
}

func parse(address string) (peer.AddrInfo, error) {
	maddr, err := multiaddr.NewMultiaddr(strings.TrimSpace(address))
	if err != nil {
		return peer.AddrInfo{}, err
	}
	info, err := peer.AddrInfoFromP2pAddr(maddr)
	if err != nil {
		return peer.AddrInfo{}, err
	}
	return *info, nil
}

// LocalAddresses are signed into this node's peer record and introduced over
// NKN. Reachable peers can then bootstrap the private DHT without a VPS.
func (b *Backend) LocalAddresses() []string {
	addresses := b.host.Addrs()
	if b.opts.InterfaceAddresses != nil {
		if ips, err := b.opts.InterfaceAddresses(); err == nil {
			for _, listen := range b.host.Network().ListenAddresses() {
				port, err := listen.ValueForProtocol(multiaddr.P_TCP)
				if err != nil {
					continue
				}
				for _, entry := range ips {
					raw := strings.Split(entry.String(), "/")[0]
					ip, err := netip.ParseAddr(raw)
					if err != nil || !ip.IsGlobalUnicast() {
						continue
					}
					family := "ip6"
					if ip.Is4() {
						family = "ip4"
					}
					if _, err := listen.ValueForProtocol(map[string]int{"ip4": multiaddr.P_IP4, "ip6": multiaddr.P_IP6}[family]); err != nil {
						continue
					}
					if address, err := multiaddr.NewMultiaddr("/" + family + "/" + ip.String() + "/tcp/" + port); err == nil {
						addresses = append(addresses, address)
					}
				}
			}
		}
	}
	unique := make([]multiaddr.Multiaddr, 0, len(addresses))
	seen := map[string]bool{}
	for _, address := range addresses {
		if !seen[address.String()] {
			unique = append(unique, address)
			seen[address.String()] = true
		}
	}
	addresses = unique
	// Public addresses must not be crowded out by Docker or VPN interfaces.
	sort.SliceStable(addresses, func(i, j int) bool { return addressRank(addresses[i]) < addressRank(addresses[j]) })
	if len(addresses) > 8 {
		addresses = addresses[:8]
	}
	out := make([]string, 0, len(addresses))
	for _, address := range addresses {
		out = append(out, address.Encapsulate(multiaddr.StringCast("/p2p/"+b.host.ID().String())).String())
	}
	return out
}

// ConnectPeer dials a signed peer's libp2p addresses. It is bounded and best
// effort: DHT reachability cannot be guaranteed behind restrictive NATs.
func (b *Backend) ConnectPeer(ctx context.Context, addresses []string) {
	if len(addresses) > 8 {
		addresses = addresses[:8]
	}
	var target peer.AddrInfo
	for _, address := range addresses {
		info, err := parse(address)
		if err != nil || info.ID == b.host.ID() {
			continue
		}
		if target.ID == "" {
			target.ID = info.ID
		}
		if info.ID == target.ID {
			target.Addrs = append(target.Addrs, info.Addrs...)
		}
	}
	if target.ID == "" || b.host.Network().Connectedness(target.ID) == network.Connected {
		return
	}
	b.mu.Lock()
	if b.dialing[target.ID] {
		b.mu.Unlock()
		return
	}
	b.dialing[target.ID] = true
	b.mu.Unlock()
	defer func() { b.mu.Lock(); delete(b.dialing, target.ID); b.mu.Unlock() }()
	dialCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	_ = b.host.Connect(dialCtx, target)
}

func addressRank(address multiaddr.Multiaddr) int {
	raw, err := address.ValueForProtocol(multiaddr.P_IP4)
	if err != nil {
		raw, _ = address.ValueForProtocol(multiaddr.P_IP6)
	}
	ip, err := netip.ParseAddr(raw)
	if err != nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return 2
	}
	if ip.IsGlobalUnicast() && !ip.IsPrivate() {
		return 0
	}
	return 1
}

func loadOrCreateIdentity(path string) (crypto.PrivKey, error) {
	if raw, err := os.ReadFile(path); err == nil && len(raw) > 0 {
		return crypto.UnmarshalPrivateKey(raw)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	key, _, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		return nil, err
	}
	encoded, err := crypto.MarshalPrivateKey(key)
	if err != nil {
		return nil, err
	}
	return key, os.WriteFile(path, encoded, 0o600)
}

// prune removes any registered protocol not on the allowlist. A dependency
// bump can register a new service without anyone editing this file; reading
// the mux back is the only way to know what is really offered.
func prune(h host.Host, logger *slog.Logger) {
	allowed := map[string]bool{}
	for _, name := range allowedProtocols {
		allowed[name] = true
	}
	for _, id := range h.Mux().Protocols() {
		if !allowed[string(id)] {
			h.RemoveStreamHandler(id)
			logger.Warn("removed libp2p protocol this node does not offer", "component", "dht", "protocol", string(id))
		}
	}
}

func (b *Backend) serveRecord(stream network.Stream) {
	select {
	case b.slots <- struct{}{}:
	default:
		_ = stream.Reset()
		return
	}
	defer func() { <-b.slots }()
	defer stream.Close()
	if b.opts.RecordAllowed != nil {
		b.mu.RLock()
		allowed := false
		for _, id := range b.bindings {
			if id == stream.Conn().RemotePeer() {
				allowed = true
				break
			}
		}
		b.mu.RUnlock()
		if !allowed {
			_ = stream.Reset()
			return
		}
	}
	_ = stream.SetDeadline(time.Now().Add(10 * time.Second))
	b.mu.RLock()
	own := b.own
	b.mu.RUnlock()
	if len(own) > 0 {
		_, _ = stream.Write(own)
	}
}

// Publish refreshes a signed record and its encrypted replicas.
func (b *Backend) Publish(ctx context.Context, record discovery.PeerRecord) error {
	if err := b.StoreRecord(record); err != nil {
		return err
	}
	return b.publishReplicas(ctx)
}

// StoreRecord refreshes the standby record in memory without DHT traffic.
func (b *Backend) StoreRecord(record discovery.PeerRecord) error {
	raw, err := record.Marshal()
	if err != nil {
		return err
	}
	b.mu.Lock()
	b.own = raw
	b.mu.Unlock()
	return nil
}

func (b *Backend) fetch(ctx context.Context, info peer.AddrInfo) (discovery.PeerRecord, error) {
	if len(info.Addrs) > 0 {
		b.host.Peerstore().AddAddrs(info.ID, info.Addrs, 10*time.Minute)
	}
	fetchCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	stream, err := b.host.NewStream(fetchCtx, info.ID, PrivateRecordProtocol)
	private := err == nil
	if err != nil && b.opts.RecordAllowed == nil {
		stream, err = b.host.NewStream(fetchCtx, info.ID, RecordProtocol)
	}
	if err != nil {
		return discovery.PeerRecord{}, err
	}
	defer stream.Close()
	deadline, _ := fetchCtx.Deadline()
	_ = stream.SetDeadline(deadline)
	if private {
		b.mu.RLock()
		own := append([]byte(nil), b.own...)
		b.mu.RUnlock()
		if len(own) == 0 {
			return discovery.PeerRecord{}, errors.New("no local discovery record")
		}
		own, err = b.sealPrivate(own, b.host.ID(), info.ID, "request")
		if err != nil {
			return discovery.PeerRecord{}, err
		}
		if _, err = stream.Write(own); err != nil {
			return discovery.PeerRecord{}, err
		}
		if err = stream.CloseWrite(); err != nil {
			return discovery.PeerRecord{}, err
		}
	}
	raw, err := io.ReadAll(io.LimitReader(stream, discovery.MaxRecordBytes+65))
	if err != nil {
		return discovery.PeerRecord{}, err
	}
	if private {
		raw, err = b.openPrivate(raw, info.ID, b.host.ID(), "response")
		if err != nil {
			return discovery.PeerRecord{}, err
		}
	}
	record, err := discovery.UnmarshalRecord(raw)
	if err == nil && b.opts.RecordAllowed != nil && !b.opts.RecordAllowed(record) {
		return discovery.PeerRecord{}, errors.New("unapproved discovery record")
	}
	return record, err
}

// Watch is not supported by a DHT; the controller falls back to polling.
func (b *Backend) Watch(context.Context, string) (<-chan discovery.PeerRecord, error) {
	return nil, errors.ErrUnsupported
}

// Close shuts the host down.
func (b *Backend) Close() error {
	b.cancel()
	if b.mdns != nil {
		// Closed without waiting: the library's Close can block forever on a
		// host with no multicast interface (seen in NasSimHub's containers).
		closer := b.mdns
		go func() { _ = closer.Close() }()
	}
	return b.host.Close()
}

type notifee struct {
	backend *Backend
	ctx     context.Context
}

func (n *notifee) HandlePeerFound(info peer.AddrInfo) {
	if info.ID == "" || info.ID == n.backend.host.ID() {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(n.ctx, 15*time.Second)
		defer cancel()
		_ = n.backend.host.Connect(ctx, info)
	}()
}
