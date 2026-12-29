package mobile

import (
	"errors"
	"os"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/tun"
)

// sessionTUN gives wireguard-go a single device for the lifetime of a VPN.
// Android's unmonitored TUN has no link events. Android changes the route
// table by establishing a new TUN, then we close the old descriptor. Never
// hold a lock across a read or write: closing must interrupt blocked I/O.
type sessionTUN struct {
	mu      sync.Mutex
	device  tun.Device
	changed chan struct{}
	events  chan tun.Event
	batch   int
}

func newSessionTUN(d tun.Device) *sessionTUN {
	return &sessionTUN{device: d, changed: make(chan struct{}), events: make(chan tun.Event), batch: d.BatchSize()}
}

func (t *sessionTUN) snapshot() (tun.Device, <-chan struct{}) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.device, t.changed
}

func (t *sessionTUN) replace(next tun.Device) error {
	if next.BatchSize() != t.batch {
		_ = next.Close()
		return errors.New("incompatible TUN batch size")
	}
	t.mu.Lock()
	old := t.device
	if old == nil {
		t.mu.Unlock()
		_ = next.Close()
		return os.ErrClosed
	}
	t.device = next
	close(t.changed)
	t.changed = make(chan struct{})
	t.mu.Unlock()
	_ = old.Close()
	return nil
}

func (t *sessionTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	for {
		current, changed := t.snapshot()
		if current == nil {
			return 0, os.ErrClosed
		}
		n, err := current.Read(bufs, sizes, offset)
		select {
		case <-changed:
			// Drop a packet read against an obsolete routing policy.
			continue
		default:
		}
		if err == nil {
			return n, nil
		}
		// Some ROMs invalidate the old descriptor during establish(),
		// just before the Binder call returns a replacement to the app.
		select {
		case <-changed:
		case <-time.After(5 * time.Second):
			return n, err
		}
	}
}

func (t *sessionTUN) Write(bufs [][]byte, offset int) (int, error) {
	current, _ := t.snapshot()
	if current == nil {
		return 0, os.ErrClosed
	}
	return current.Write(bufs, offset)
}

func (t *sessionTUN) Close() error {
	t.mu.Lock()
	old := t.device
	if old == nil {
		t.mu.Unlock()
		return nil
	}
	t.device = nil
	close(t.changed)
	close(t.events)
	t.mu.Unlock()
	return old.Close()
}

func (t *sessionTUN) File() *os.File {
	if d, _ := t.snapshot(); d != nil {
		return d.File()
	}
	return nil
}

func (t *sessionTUN) MTU() (int, error) {
	if d, _ := t.snapshot(); d != nil {
		return d.MTU()
	}
	return 0, os.ErrClosed
}

func (t *sessionTUN) Name() (string, error) {
	if d, _ := t.snapshot(); d != nil {
		return d.Name()
	}
	return "", os.ErrClosed
}

func (t *sessionTUN) Events() <-chan tun.Event { return t.events }
func (t *sessionTUN) BatchSize() int           { return t.batch }
