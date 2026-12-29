package mobile

import (
	"errors"
	"net/netip"
	"os"
	"slices"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun/tuntest"
)

func sendPing(t *testing.T, from, to *tuntest.ChannelTUN, dst, src netip.Addr) {
	t.Helper()
	select {
	case from.Outbound <- tuntest.Ping(dst, src):
	case <-time.After(3 * time.Second):
		t.Fatal("TUN reader did not resume")
	}
	timer := time.NewTimer(4 * time.Second)
	defer timer.Stop()
	for {
		select {
		case packet := <-to.Inbound:
			if len(packet) >= 20 && netip.AddrFrom4([4]byte(packet[12:16])) == src && netip.AddrFrom4([4]byte(packet[16:20])) == dst {
				return
			}
		case <-timer.C:
			t.Fatal("no packet after TUN handover")
		}
	}
}

func TestLocalRoutesRequireExactNetwork(t *testing.T) {
	wifi := []netip.Prefix{netip.MustParsePrefix("192.168.1.50/24")}
	for _, tc := range []struct {
		route string
		local bool
	}{
		{"192.168.1.0/24", true},
		{"192.168.1.50/32", true},
		{"192.168.1.49/32", false},
		{"192.168.1.0/26", false},
		{"192.168.0.0/16", false},
		{"172.20.10.0/24", false},
	} {
		desired := []string{tc.route}
		got := planRoutes(desired, wifi)
		if slices.Equal(got.LocalSubnets, desired) != tc.local || slices.Equal(got.TunnelSubnets, desired) == tc.local {
			t.Errorf("%s -> %+v", tc.route, got)
		}
		if back := planRoutes(desired, nil); !slices.Equal(back.TunnelSubnets, desired) {
			t.Errorf("lost stored route %s", tc.route)
		}
	}
}

func TestSessionTUNShutdownDuringSwitch(t *testing.T) {
	first := tuntest.NewChannelTUN()
	tunnel := newSessionTUN(first.TUN())
	result := make(chan error, 1)
	go func() {
		_, err := tunnel.Read([][]byte{make([]byte, 128)}, []int{0}, 0)
		result <- err
	}()
	for range 50 {
		if err := tunnel.replace(tuntest.NewChannelTUN().TUN()); err != nil {
			t.Fatal(err)
		}
		select {
		case <-tunnel.Events():
			t.Fatal("device event stream interrupted between networks")
		default:
		}
	}
	if err := tunnel.Close(); err != nil {
		t.Fatal(err)
	}
	_ = tunnel.Close()
	select {
	case err := <-result:
		if !errors.Is(err, os.ErrClosed) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("blocked reader survived shutdown")
	}
	late := tuntest.NewChannelTUN().TUN()
	if err := tunnel.replace(late); !errors.Is(err, os.ErrClosed) {
		t.Fatal("late replacement accepted")
	}
	<-late.Events() // buffered EventUp
	select {
	case _, ok := <-late.Events():
		if ok {
			t.Fatal("late device not closed")
		}
	default:
		t.Fatal("late device leaked")
	}
}
