package controlhub

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Viper-Boss/nknguard/pkg/identity"
	"github.com/Viper-Boss/nknguard/pkg/protocol"
	"github.com/Viper-Boss/nknguard/pkg/signaling"
)

func TestICEAnswerFollowsVerifiedFallbackOfferOnly(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	client, _ := identity.Generate()
	nas, _ := identity.Generate()
	fallback, primary := signaling.NewSwitch(), signaling.NewSwitch()
	remote, local := fallback.Attach(client.DeviceID()), fallback.Attach(nas.DeviceID())
	nknRemote, nknLocal := primary.Attach(client.DeviceID()), primary.Attach(nas.DeviceID())
	h := NewWithPolicy(ctx, local, nil, Policy{FailoverAfter: time.Hour})
	defer h.Close()
	if err := h.Attach(nknLocal, nil, nil); err != nil {
		t.Fatal(err)
	}
	approved := false
	dispatch := &signaling.Dispatcher{
		Acceptor:   &protocol.Acceptor{NetworkID: "n", LocalDeviceID: nas.DeviceID(), Replay: protocol.NewReplayCache(0, 0)},
		Authorized: func(id string) bool { return approved && id == client.DeviceID() },
	}
	dispatch.Handle(protocol.TypeICEOffer, func(call context.Context, e protocol.Envelope) error {
		if !approved || signaling.SecondaryOfferFrom(call, "another-device") {
			t.Fatal("wrong peer or unapproved reply")
		}
		for _, kind := range []protocol.MessageType{protocol.TypeICEAnswer, protocol.TypeKeepalive} {
			out, err := protocol.Seal(nas, "n", e.FromDeviceID, kind, nil)
			if err != nil {
				return err
			}
			if err := h.Send(call, e.FromDeviceID, out); err != nil {
				return err
			}
		}
		return nil
	})
	offer := func(from signaling.Transport) error {
		req, err := protocol.Seal(client, "n", nas.DeviceID(), protocol.TypeICEOffer, nil)
		if err != nil {
			return err
		}
		if err := from.Send(ctx, nas.DeviceID(), req); err != nil {
			return err
		}
		select {
		case msg := <-h.Receive():
			return dispatch.Dispatch(ctx, msg)
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	expect := func(from signaling.Transport, kind protocol.MessageType) {
		t.Helper()
		select {
		case msg := <-from.Receive():
			if msg.Envelope.Type != kind {
				t.Fatalf("got %s want %s", msg.Envelope.Type, kind)
			}
		case <-ctx.Done():
			t.Fatal("missing", kind)
		}
	}
	if err := offer(remote); !errors.Is(err, signaling.ErrNotAuthorized) {
		t.Fatalf("unapproved offer: %v", err)
	}
	approved = true
	if err := offer(remote); err != nil {
		t.Fatal(err)
	}
	expect(remote, protocol.TypeICEAnswer)
	expect(nknRemote, protocol.TypeKeepalive)
	if err := offer(nknRemote); err != nil {
		t.Fatal(err)
	}
	expect(nknRemote, protocol.TypeICEAnswer)
	expect(nknRemote, protocol.TypeKeepalive)
	if h.DiscoveryFallbackActive() {
		t.Fatal("reply changed global failover state")
	}
}
