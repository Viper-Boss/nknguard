package relay

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"
)

// Measures local framing and UDP delivery only, never WAN throughput.
func BenchmarkLocalRelay(b *testing.B) {
	a, r := net.Pipe()
	defer r.Close()
	wg, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		b.Fatal(err)
	}
	defer wg.Close()
	bridge, err := NewBridge(a, wg.LocalAddr().(*net.UDPAddr).AddrPort())
	if err != nil {
		b.Fatal(err)
	}
	defer bridge.Close()
	go bridge.Run(b.Context())
	frame := make([]byte, 1282)
	binary.BigEndian.PutUint16(frame, 1280)
	out := make([]byte, 2048)
	b.SetBytes(1280)
	var sequence uint64
	for b.Loop() {
		sequence++
		binary.BigEndian.PutUint64(frame[2:], sequence)
		deadline := time.Now().Add(2 * time.Second)
		wg.SetReadDeadline(deadline)
		r.SetWriteDeadline(deadline)
		if _, err := r.Write(frame); err != nil {
			b.Fatal(err)
		}
		n, _, err := wg.ReadFromUDPAddrPort(out)
		if err != nil || !bytes.Equal(frame[2:], out[:n]) {
			b.Fatal("datagram mismatch", err)
		}
	}
}

func TestStandbyDiscardsInboundAndOutboundUntilActivated(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	wg, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer wg.Close()
	local, remote := net.Pipe()
	defer remote.Close()
	b, err := NewBridge(local, wg.LocalAddr().(*net.UDPAddr).AddrPort())
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	b.SetStandby(true)
	done := make(chan error, 1)
	go func() { done <- b.Run(ctx) }()
	frame := make([]byte, 6)
	binary.BigEndian.PutUint16(frame, 4)
	copy(frame[2:], "data")
	_ = remote.SetWriteDeadline(time.Now().Add(time.Second))
	if _, err := remote.Write(frame); err != nil {
		t.Fatal(err)
	}
	_ = wg.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if _, _, err := wg.ReadFromUDPAddrPort(make([]byte, 32)); err == nil {
		t.Fatal("standby packet reached WireGuard and could cause roaming")
	}
	_, _ = wg.WriteToUDPAddrPort([]byte("data"), b.LocalAddr())
	_ = remote.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if _, err := remote.Read(make([]byte, 32)); err == nil {
		t.Fatal("standby sent user traffic")
	}
	if b.Stats().BytesSent != 0 || b.Stats().BytesRecv != 0 {
		t.Fatal("standby forwarded data")
	}
	b.SetStandby(false)
	_ = remote.SetWriteDeadline(time.Now().Add(time.Second))
	if _, err := remote.Write(frame); err != nil {
		t.Fatal(err)
	}
	_ = wg.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 32)
	n, _, err := wg.ReadFromUDPAddrPort(buf)
	if err != nil || string(buf[:n]) != "data" {
		t.Fatalf("activation: %q %v", buf[:n], err)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("standby pump leaked")
	}
}

// Two fake "WireGuard" sockets talk to each other through two bridges joined
// by a hub stream — the full relay data path, minus NKN.
func TestBridgeCarriesDatagramsBothWays(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	wgA, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	wgB, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer wgA.Close()
	defer wgB.Close()

	hub := NewHub()
	a, b := hub.Endpoint("a"), hub.Endpoint("b")
	streamA, err := a.Open(ctx, Peer{DeviceID: "b"})
	if err != nil {
		t.Fatal(err)
	}
	session, err := b.Accept(ctx)
	if err != nil || session.DeviceID != "a" {
		t.Fatalf("accept: %+v %v", session, err)
	}

	bridgeA, _ := NewBridge(streamA, wgA.LocalAddr().(*net.UDPAddr).AddrPort())
	bridgeB, _ := NewBridge(session.Conn, wgB.LocalAddr().(*net.UDPAddr).AddrPort())
	doneA := make(chan error, 1)
	doneB := make(chan error, 1)
	go func() { doneA <- bridgeA.Run(ctx) }()
	go func() { doneB <- bridgeB.Run(ctx) }()

	// WireGuard A sends to its local bridge; WireGuard B receives it from its
	// local bridge. That is all WireGuard ever sees of the relay.
	if _, err := wgA.WriteToUDPAddrPort([]byte("handshake-init"), bridgeA.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, 64)
	_ = wgB.SetReadDeadline(time.Now().Add(2 * time.Second))
	read, from, err := wgB.ReadFromUDPAddrPort(buffer)
	if err != nil || string(buffer[:read]) != "handshake-init" || from != bridgeB.LocalAddr() {
		t.Fatalf("B got %q from %s: %v", buffer[:read], from, err)
	}
	if _, err := wgB.WriteToUDPAddrPort([]byte("handshake-resp"), bridgeB.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	_ = wgA.SetReadDeadline(time.Now().Add(2 * time.Second))
	read, _, err = wgA.ReadFromUDPAddrPort(buffer)
	if err != nil || string(buffer[:read]) != "handshake-resp" {
		t.Fatalf("A got %q: %v", buffer[:read], err)
	}
	// The reader can receive before the sender goroutine updates accounting.
	deadline := time.Now().Add(time.Second)
	for bridgeA.Stats().BytesSent != int64(len("handshake-init")) && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if bridgeA.Stats().BytesSent != int64(len("handshake-init")) {
		t.Fatalf("accounting: %+v", bridgeA.Stats())
	}

	cancel()
	for _, done := range []chan error{doneA, doneB} {
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("bridge did not stop on cancel")
		}
	}
}

func TestBridgeIgnoresStrangers(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	local, remote := net.Pipe()
	defer remote.Close()
	bridge, _ := NewBridge(local, netip.MustParseAddrPort("127.0.0.1:1"))
	go func() { _ = bridge.Run(ctx) }()
	stranger, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer stranger.Close()
	_, _ = stranger.WriteToUDPAddrPort([]byte("inject"), bridge.LocalAddr())
	_ = remote.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if n, err := remote.Read(make([]byte, 16)); err == nil {
		t.Fatalf("stranger's datagram reached the relay (%d bytes)", n)
	}
}

func TestHubDown(t *testing.T) {
	hub := NewHub()
	hub.Endpoint("b")
	hub.SetDown(true)
	if _, err := hub.Endpoint("a").Open(context.Background(), Peer{DeviceID: "b"}); err != ErrNoRelay {
		t.Fatalf("got %v", err)
	}
}
