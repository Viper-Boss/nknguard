package mobile

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/Viper-Boss/nknguard/internal/app"
	"github.com/Viper-Boss/nknguard/pkg/mesh"
	"github.com/Viper-Boss/nknguard/pkg/nknclient"
	"github.com/Viper-Boss/nknguard/pkg/relay"
	"github.com/Viper-Boss/nknguard/pkg/signaling"
)

func TestConnectionStagesUseObservedPath(t *testing.T) {
	for _, tc := range []struct {
		name  string
		input Status
		step  string
		hint  string
	}{
		{"unpaired", Status{Phase: PhaseNotPaired}, "not_paired", "配对"},
		{"idle", Status{Paired: true, Phase: PhaseIdle}, "idle", "VPN"},
		{"startup", Status{Connected: true, Phase: PhaseConnecting}, "starting", "路由"},
		{"nkn", Status{Connected: true, Phase: PhaseNKN}, "nkn", "回执"},
		{"dht", Status{Connected: true, DHTFallbackActive: true}, "nkn", "DHT"},
		{"cached IP only", Status{Connected: true, NKNConnected: true, NASVirtualIP: "10.88.2.1"}, "nas", "NAS 信息"},
		{"missing endpoint", Status{Connected: true, NKNConnected: true, PeerState: "DISCOVERED"}, "endpoint", "地址"},
		{"standby", Status{Connected: true, NKNConnected: true, PeerState: "DISCOVERED", DirectAttempting: true, RelayReady: true, RelayStandby: true}, "direct_probe", "直连"},
		{"sent but no answer", Status{Connected: true, NKNConnected: true, PeerState: "DISCOVERED", Endpoint: "192.168.1.1:4000", TxBytes: 148}, "handshake", "尚未收到"},
		{"unverified relay", Status{Connected: true, NKNConnected: true, PeerState: "RELAY", RelayReady: true}, "relay_handshake", "确认通路"},
		{"nkn down but WG up", Status{Connected: true, HandshakeOK: true, Path: string(mesh.PathDirectWG)}, "direct", "NKN"},
		{"fresh relay", Status{Connected: true, HandshakeOK: true, Path: string(mesh.PathNKNRelay)}, "relay", "加密"},
		{"stale WG", Status{Connected: true, NKNConnected: true, PeerState: "DIRECT", Phase: PhaseDirect, Path: string(mesh.PathDirectWG), Endpoint: "192.168.1.1:4000"}, "handshake", "握手"},
		{"recovering", Status{Connected: true, ConnectionPhase: "reconnecting", HandshakeOK: true, Path: string(mesh.PathDirectWG)}, "reconnecting", "倒计时"},
		{"expired", Status{Connected: true, ConnectionPhase: "disconnected", HandshakeOK: true, Path: string(mesh.PathNKNRelay)}, "error", "最近"},
		{"revoked", Status{Connected: true, Revoked: true, HandshakeOK: true, Path: string(mesh.PathDirectWG)}, "revoked", "授权"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stage := describeConnection(&tc.input)
			if stage.step != tc.step || stage.label == "" || !strings.Contains(stage.hint, tc.hint) {
				t.Fatalf("stage=%+v want %q with %q", stage, tc.step, tc.hint)
			}
		})
	}
}

func TestConnectionHistoryKeepsFirstHandshakeThroughHandoverAndStop(t *testing.T) {
	start := time.Now().Add(-time.Minute)
	a := &Agent{}
	s := &session{agent: a, started: start}
	a.session = s
	observe := func(at time.Duration, path mesh.PathType) Status {
		status := Status{Connected: true, NKNConnected: true, Path: string(path), HandshakeOK: path != mesh.PathNone}
		a.decorateStatus(s, start.Add(at), s.profile.PairedAt, &status)
		return status
	}
	before := observe(50*time.Millisecond, mesh.PathNone)
	raw, err := json.Marshal(before)
	if err != nil || strings.Contains(string(raw), "first_handshake_ms") {
		t.Fatalf("unobserved handshake in JSON: %s %v", raw, err)
	}
	observe(100*time.Millisecond, mesh.PathNone)
	relay := observe(375*time.Millisecond, mesh.PathNKNRelay)
	if relay.FirstHandshakeMS == nil || *relay.FirstHandshakeMS != 375 {
		t.Fatalf("handshake = %+v", relay)
	}
	// A late read of a pre-handshake snapshot must not reverse the timeline.
	observe(300*time.Millisecond, mesh.PathNone)
	*relay.FirstHandshakeMS = 1
	relay.ConnectionEvents[0].Step = "mutated"
	direct := observe(2*time.Second, mesh.PathDirectWG)
	if len(direct.ConnectionEvents) != 4 || direct.ConnectionEvents[0].Step != "starting" ||
		direct.ConnectionEvents[1].Step != "nas" || direct.ConnectionEvents[2].Step != "relay" ||
		direct.ConnectionEvents[3].Step != "direct" || direct.ConnectionEvents[3].ElapsedMS != 2000 ||
		direct.FirstHandshakeMS == nil || *direct.FirstHandshakeMS != 375 {
		t.Fatalf("handover history changed: %+v", direct)
	}
	s.finishConnectionHistory()
	a.session = nil
	after := Status{Paired: true, Phase: PhaseIdle}
	a.decorateStatus(nil, time.Now(), s.profile.PairedAt, &after)
	if after.ConnectionStep != "idle" || len(after.ConnectionEvents) != 5 || after.ConnectionEvents[4].Step != "stopped" || after.FirstHandshakeMS == nil || *after.FirstHandshakeMS != 375 {
		t.Fatalf("disconnect lost the last session: %+v", after)
	}
	forgotten := Status{Phase: PhaseNotPaired}
	a.decorateStatus(nil, time.Now(), s.profile.PairedAt, &forgotten)
	if len(forgotten.ConnectionEvents) != 0 || forgotten.FirstHandshakeMS != nil {
		t.Fatal("history crossed a forgotten pairing")
	}
}

func TestConnectionHistoryIsBoundedAndIsolated(t *testing.T) {
	start := time.Now().Add(-time.Minute)
	a := &Agent{}
	s := &session{agent: a, started: start}
	a.session = s
	for i := 0; i < maxConnectionEvents*2; i++ {
		status := Status{Connected: true, NKNConnected: i%2 == 0}
		a.decorateStatus(s, start.Add(time.Duration(i)*time.Second), s.profile.PairedAt, &status)
	}
	events := a.history.events
	if len(events) != maxConnectionEvents || events[0].ElapsedMS != maxConnectionEvents*1000 {
		t.Fatalf("retention: %+v", events)
	}
	next := &session{agent: a, phase: PhaseError, started: time.Now()}
	a.session = next
	next.finishConnectionHistory() // failed before the first tick
	s.finishConnectionHistory()
	a.decorateStatus(s, time.Now(), s.profile.PairedAt, &Status{Connected: true, HandshakeOK: true})
	events = a.history.events
	if len(events) != 3 || events[0].Step != "starting" || events[1].Step != "error" || events[2].Step != "stopped" || a.history.firstHandshake != nil {
		t.Fatalf("mixed sessions: %+v", events)
	}
}

func TestConcurrentConnectionSnapshotsAreIndependent(t *testing.T) {
	a := &Agent{StateDir: t.TempDir()}
	a.session = &session{agent: a, started: time.Now(), phase: PhaseWaiting}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 20 {
				s := a.status()
				if len(s.ConnectionEvents) != 2 || s.ConnectionEvents[0].Step != "starting" {
					t.Errorf("unexpected events: %+v", s.ConnectionEvents)
					return
				}
				s.ConnectionEvents[0].Step = "edited"
			}
		})
	}
	wg.Wait()
}

func TestStartupFailureClearsOldSuccessAndPreservesFinalEvents(t *testing.T) {
	for _, tc := range []string{"missing_tun", "invalid_profile"} {
		t.Run(tc, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			p := startPhoneWith(t, ctx, signaling.NewSwitch(), relay.NewHub(), func(a *Agent) {
				if tc == "missing_tun" {
					a.OpenTUN = func(context.Context, string) (tun.Device, error) {
						return nil, errors.New("private handoff error 192.168.5.26")
					}
				}
			})
			p.must("init", nil, nil)
			device, _, err := p.agent.identity()
			if err != nil {
				t.Fatal(err)
			}
			// An invalid stored membership fails while creating the controller,
			// before the one-second status sampler has a chance to run.
			invite := app.PairInvite{NetworkID: "invalid", NASID: "nkg_test", NASVirtualIP: "10.88.1.4"}
			if err := p.agent.savePairing(invite, device, "test", "incomplete"); err != nil {
				t.Fatal(err)
			}
			profile, err := p.agent.pairedProfile()
			if err != nil {
				t.Fatal(err)
			}
			ms := int64(500)
			p.agent.mu.Lock()
			p.agent.history = connectionHistory{
				started: time.Now().Add(-time.Minute), pairedAt: profile.PairedAt, firstHandshake: &ms,
				events: []ConnectionEvent{{Step: "direct"}}, finished: true,
			}
			p.agent.mu.Unlock()
			_, problem := p.call("connect", map[string]string{"token": "tun-token"})
			if tc == "invalid_profile" {
				if problem != "" {
					t.Fatalf("expected asynchronous failure, got %q", problem)
				}
				var terminal Status
				p.waitEvent("status", 3*time.Second, func(data json.RawMessage) bool {
					return json.Unmarshal(data, &terminal) == nil && terminal.Phase == PhaseError
				})
				if terminal.Connected || terminal.ConnectionStep != "error" || terminal.ConnectionPhase != "disconnected" {
					t.Fatalf("invalid terminal status: %+v", terminal)
				}
			} else if problem == "" {
				t.Fatal("TUN failure should fail the connect command")
			}
			p.must("disconnect", nil, nil)
			var status Status
			p.must("status", nil, &status)
			events := status.ConnectionEvents
			if status.FirstHandshakeMS != nil || status.Connected || len(events) != 3 ||
				events[0].Step != "starting" || events[1].Step != "error" || events[2].Step != "stopped" {
				t.Fatalf("unexpected startup history: %+v", status)
			}
			if report := p.agent.diagnostics(); !strings.Contains(report, "/stopped") || strings.Contains(report, "192.168.5.26") || strings.Contains(report, "nkg_test") {
				t.Fatal("failure details leaked or stop missing")
			}
			// Re-pairing in the same process must also clear an old timeline.
			profile.PairedAt = profile.PairedAt.Add(time.Second)
			if err := saveProfile(p.agent.StateDir, profile); err != nil {
				t.Fatal(err)
			}
			if got := p.agent.status(); len(got.ConnectionEvents) != 0 || got.FirstHandshakeMS != nil {
				t.Fatal("stale history after replacing the selected pairing")
			}
		})
	}
}

func TestConnectionReportDoesNotEchoIdentifiersOrRawErrors(t *testing.T) {
	const private = "nkg_1234secret5678"
	const address = "nknguard.abcdef0123456789abcdef0123456789"
	const ip = "192.168.10.23"
	const ip6 = "2001:db8:1::dead"
	const privateText = "John " + address + " " + private + " " + ip + " " + ip6 + " nknguard://pair/v1?data=hidden"
	now := time.Now()
	s := Status{
		Phase: PhaseWaiting, Connected: true, NKNConnected: true, PeerState: "DISCOVERED",
		NASID: private, NASAddress: address, NASName: privateText, NKNAddress: address, VirtualIP: ip,
		Endpoint: ip + ":5000", DirectEndpoint: "[" + ip6 + "]:3012", DirectTransport: "ice-udp", TxBytes: 148,
		NKNConnection: &nknclient.ConnectionStatus{
			State: "connected", LastSuccess: now.Add(-2 * time.Second), LatencyMS: 54, LastError: privateText,
			Nodes: []nknclient.NodeStatus{{Endpoint: ip + ":30002"}, {Endpoint: privateText, Closed: true}},
		},
		LastError:        "relay: context deadline exceeded " + privateText,
		ConnectionEvents: []ConnectionEvent{{Step: "nas", ElapsedMS: 512, Label: privateText}},
	}
	lines := []string{privateText, "read tcp " + privateText + ": i/o timeout", "connection reset by peer " + privateText}
	report := connectionReport(s, []netip.Addr{netip.MustParseAddr(ip), netip.MustParseAddr(ip6)}, lines, now)
	for _, want := range []string{"step: handshake", "ipv4=1 ipv6=1", "sockets_open=1/2", "latency_ms=54", "endpoint_kind=private-v4", "ice_endpoint_kind=ipv6", "last_issue: timeout", "+512ms/nas", "reset=1 timeout=1"} {
		if !strings.Contains(report, want) {
			t.Fatalf("missing %q in %s", want, report)
		}
	}
	s.PeerState, s.Path, s.Phase, s.NKNConnection.State = privateText, privateText, privateText, privateText
	s.ConnectionEvents[0].Step = privateText
	report += connectionReport(s, nil, nil, now)
	for _, forbidden := range []string{"John", "nkg_", "nknguard.", "secret", "nknguard://", ip, ip6, ":30002", "read tcp", "deadline exceeded", "i/o timeout", "data=hidden"} {
		if strings.Contains(report, forbidden) {
			t.Fatalf("diagnostic included %q", forbidden)
		}
	}
}
