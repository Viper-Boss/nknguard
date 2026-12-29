//go:build libp2pdht

package dht

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"math/rand/v2"
	"sort"
	"sync"
	"time"

	"github.com/Viper-Boss/nknguard/pkg/discovery"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
)

const indexProtocol = protocol.ID("/nknguard/replica/1.0.0")
const maxReplica = discovery.MaxRecordBytes + 64
const maxResults = 8
const MaxLookupPeers = 16

type replica struct {
	bucket [32]byte
	data   []byte
	until  time.Time
}

// The remote identity can replace only its own entry. No third-party dialing,
// recursive searches, membership list, or durable storage on a public neighbor.
func (b *Backend) exchange(id peer.ID, bucket [32]byte, data []byte, now time.Time) [][]byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	var result [][]byte
	for sender, item := range b.index {
		if !item.until.After(now) {
			delete(b.index, sender)
			continue
		}
		if len(data) == 0 && item.bucket == bucket && sender != id && len(result) < maxResults {
			result = append(result, item.data)
		}
	}
	if len(data) > 0 && len(data) <= maxReplica && (len(b.index) < 128 || b.index[id].data != nil) {
		b.index[id] = replica{bucket, data, now.Add(2 * time.Minute)}
	}
	return result
}

func (b *Backend) serveIndex(s network.Stream) {
	select {
	case b.slots <- struct{}{}:
	default:
		_ = s.Reset()
		return
	}
	defer func() { <-b.slots }()
	defer s.Close()
	_ = s.SetDeadline(time.Now().Add(3 * time.Second))
	raw, err := io.ReadAll(io.LimitReader(s, maxReplica+33))
	if err != nil || len(raw) < 32 || len(raw) > maxReplica+32 {
		return
	}
	data := b.exchange(s.Conn().RemotePeer(), [32]byte(raw[:32]), raw[32:], time.Now())
	_ = json.NewEncoder(s).Encode(data)
}

func (b *Backend) ask(ctx context.Context, id peer.ID, data []byte) ([][]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	s, err := b.host.NewStream(network.WithNoDial(ctx, "replica"), id, indexProtocol)
	if err != nil {
		return nil, err
	}
	defer s.Close()
	end, _ := ctx.Deadline()
	_ = s.SetDeadline(end)
	bucket := sha256.Sum256([]byte("nknguard/replica/v1/" + b.opts.Rendezvous))
	if _, err = s.Write(append(bucket[:], data...)); err != nil {
		return nil, err
	}
	if err = s.CloseWrite(); err != nil {
		return nil, err
	}
	// Fixed array bounds memory even if a neighbor sends many empty entries.
	var records [maxResults][]byte
	if err = json.NewDecoder(io.LimitReader(s, maxResults*maxReplica*2)).Decode(&records); err != nil {
		return nil, err
	}
	return records[:], nil
}

func (b *Backend) neighbors() []peer.ID {
	ids := b.host.Network().Peers()
	rand.Shuffle(len(ids), func(i, j int) { ids[i], ids[j] = ids[j], ids[i] })
	b.mu.RLock()
	known := map[peer.ID]bool{}
	for _, p := range b.bindings {
		known[p] = true
	}
	b.mu.RUnlock()
	sort.SliceStable(ids, func(i, j int) bool { return known[ids[i]] && !known[ids[j]] })
	return ids[:min(len(ids), MaxLookupPeers)]
}

func (b *Backend) publishReplicas(ctx context.Context) error {
	if b.opts.RecordAllowed == nil {
		return nil
	}
	b.mu.RLock()
	raw := b.own
	b.mu.RUnlock()
	sealed, err := b.sealPrivate(raw, "", "", "replica-v1")
	if err != nil {
		return err
	}
	ids := b.neighbors()
	var group sync.WaitGroup
	for _, id := range ids[:min(len(ids), 8)] {
		group.Go(func() { _, _ = b.ask(ctx, id, sealed) })
	}
	group.Wait()
	return ctx.Err()
}

func (b *Backend) decodeReplica(data []byte) (discovery.PeerRecord, error) {
	raw, err := b.openPrivate(data, "", "", "replica-v1")
	if err != nil {
		return discovery.PeerRecord{}, err
	}
	r, err := discovery.UnmarshalRecord(raw)
	if err != nil || b.opts.RecordAllowed == nil || !b.opts.RecordAllowed(r) {
		return discovery.PeerRecord{}, errors.New("unapproved replica")
	}
	return r, nil
}

// Probe different neighbors concurrently. A stalled or invalid neighbor cannot
// consume the entire poll interval or suppress a higher signed sequence.
func (b *Backend) Lookup(ctx context.Context, _ string) ([]discovery.PeerRecord, error) {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	var mu sync.Mutex
	best := map[string]discovery.PeerRecord{}
	sources := map[peer.ID]bool{}
	via := map[string]peer.ID{}
	add := func(id peer.ID, r discovery.PeerRecord, err error) {
		if err != nil || r.DeviceID == "" {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if id != "" {
			sources[id] = true
		}
		if old, ok := best[r.DeviceID]; !ok || old.Sequence < r.Sequence || (old.Sequence == r.Sequence && id == "") {
			best[r.DeviceID] = r
			via[r.DeviceID] = id
		}
	}
	var group sync.WaitGroup
	neighbors := b.neighbors()
	for _, id := range neighbors {
		group.Go(func() {
			record, err := b.fetch(ctx, peer.AddrInfo{ID: id})
			add("", record, err)
		})
		if b.opts.RecordAllowed != nil {
			group.Go(func() {
				records, _ := b.ask(ctx, id, nil)
				for _, data := range records {
					if len(data) > 0 {
						record, err := b.decodeReplica(data)
						add(id, record, err)
					}
				}
			})
		}
	}
	group.Wait()
	out := make([]discovery.PeerRecord, 0, len(best))
	summary := discovery.LookupSummary{At: time.Now().UTC(), Asked: len(neighbors), Shared: len(sources)}
	for _, r := range best {
		out = append(out, r)
		if via[r.DeviceID] == "" {
			summary.Direct++
		} else {
			summary.Replicas++
		}
	}
	b.mu.Lock()
	b.lastLookup = summary
	b.mu.Unlock()
	return out, nil
}

func (b *Backend) LookupSummary() discovery.LookupSummary {
	connected := b.BootstrapNeighborCount()
	b.mu.RLock()
	defer b.mu.RUnlock()
	s := b.lastLookup
	s.Bootstrap, s.Hints = connected, len(b.publicHints)
	return s
}
