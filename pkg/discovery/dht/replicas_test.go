//go:build libp2pdht

package dht

import (
	"github.com/Viper-Boss/nknguard/pkg/discovery"
	"github.com/libp2p/go-libp2p/core/peer"
	"strings"
	"testing"
)

func TestSharedNeighborDiscovery(t *testing.T) {
	open := func(secret string) *Backend {
		b, err := Open(t.Context(), Options{StateDir: t.TempDir(), Rendezvous: "test", PrivateRecordKey: []byte(strings.Repeat(secret, 32)), RecordAllowed: func(r discovery.PeerRecord) bool { return r.NetworkID == "approved" }})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { b.Close() })
		return b
	}
	a, neighbor, b := open("x"), open("y"), open("x")
	if got, err := b.Lookup(t.Context(), ""); err != nil || len(got) != 0 || b.LookupSummary().Asked != 0 {
		t.Fatal("isolated device reported discovery")
	}
	for _, end := range []*Backend{a, b} {
		if err := end.host.Connect(t.Context(), peer.AddrInfo{ID: neighbor.host.ID(), Addrs: neighbor.host.Addrs()}); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.Publish(t.Context(), discovery.PeerRecord{NetworkID: "approved", DeviceID: "one", Sequence: 1}); err != nil {
		t.Fatal(err)
	}
	// Same private discovery key, but a separate and disjoint public neighbor.
	isolated, other := open("x"), open("z")
	if err := isolated.host.Connect(t.Context(), peer.AddrInfo{ID: other.host.ID(), Addrs: other.host.Addrs()}); err != nil {
		t.Fatal(err)
	}
	if found, err := isolated.Lookup(t.Context(), ""); err != nil || len(found) > 0 || isolated.LookupSummary().Asked != 1 || isolated.LookupSummary().Shared != 0 {
		t.Fatal("disjoint neighborhoods should not return each other's records")
	}
	got, err := b.Lookup(t.Context(), "")
	if err != nil || len(got) != 1 || got[0].DeviceID != "one" {
		t.Fatalf("lookup %v %v", got, err)
	}
	if s := b.LookupSummary(); s.Replicas != 1 || s.Shared != 1 || s.Direct != 0 || s.At.IsZero() || s.Asked != 1 {
		t.Fatalf("unexpected shared source summary: %+v", s)
	}
	neighbor.mu.RLock()
	item := neighbor.index[a.host.ID()]
	neighbor.mu.RUnlock()
	if _, err := neighbor.decodeReplica(item.data); err == nil {
		t.Fatal("public neighbor could read private record")
	}
	if len(neighbor.exchange(b.host.ID(), item.bucket, nil, item.until)) != 0 {
		t.Fatal("expired entry returned")
	}
	if err := a.Publish(t.Context(), discovery.PeerRecord{NetworkID: "other", DeviceID: "two"}); err != nil {
		t.Fatal(err)
	}
	if got, _ := b.Lookup(t.Context(), ""); len(got) != 0 {
		t.Fatal("accepted unauthorized record")
	}
	if s := b.LookupSummary(); s.Shared != 0 || s.Replicas != 0 {
		t.Fatal("stale or unauthorized records reported as current")
	}
}
