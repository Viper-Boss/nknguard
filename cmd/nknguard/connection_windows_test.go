//go:build windows

package main

import (
	"strings"
	"testing"
	"time"

	"github.com/Viper-Boss/nknguard/internal/state"
	"github.com/Viper-Boss/nknguard/pkg/diagnostics"
	"github.com/Viper-Boss/nknguard/pkg/mesh"
	"github.com/Viper-Boss/nknguard/pkg/wireguard"
)

func TestWindowsConnectionRendersConfirmedOwnerOnly(t *testing.T) {
	current := state.Membership{Members: []string{"nas"}, NetworkID: "home"}
	for _, path := range []mesh.PathType{mesh.PathDirectWG, mesh.PathNKNRelay} {
		s := diagnostics.Status{
			NetworkID: "home", NKNConnected: true,
			Peers: []mesh.Snapshot{
				{DeviceID: "other", State: mesh.StateDirect, Path: mesh.PathDirectWG, VirtualIP: "10.88.9.9", WireGuardPublicKey: "other-key"},
				{DeviceID: "nas", State: mesh.StateDiscovered, Path: path, VirtualIP: "10.88.1.1", WireGuardPublicKey: "nas-key"},
			},
			WireGuard: wireguard.Status{State: wireguard.StateUp, Peers: []wireguard.PeerStats{
				{PublicKey: "nas-key", Current: true, LastHandshake: time.Now().Unix()},
			}},
		}
		view := map[string]any{}
		applyDaemonStatus(view, current, s)
		if stateText(view, "path") != string(path) || stateText(view, "wireguard_state") != "up" || stateText(view, "nas_ip") != "10.88.1.1" {
			t.Fatalf("confirmed typed path did not reach the UI: %+v", view)
		}
		s.WireGuard.Peers[0].Current = false
		view = map[string]any{}
		applyDaemonStatus(view, current, s)
		if stateText(view, "path") != "none" || stateText(view, "nas_ip") != "" {
			t.Fatalf("stale path enabled NAS actions: %+v", view)
		}
		s.WireGuard.Peers[0].Current = true
		s.NetworkID = "other"
		applyDaemonStatus(view, current, s)
		if stateText(view, "phase") != "error" || stateText(view, "path") != "none" {
			t.Fatalf("stale daemon selected wrong network: %+v", view)
		}
	}
}

func TestWindowsConnectionNoRecordAndRecovery(t *testing.T) {
	s := diagnostics.Status{NKNConnected: true}
	view := map[string]any{}
	current := state.Membership{Members: []string{"owner"}}
	applyDaemonStatus(view, current, s)
	if stateText(view, "phase") != "nas" || stateText(view, "connection_hint") == "" {
		t.Fatalf("missing NAS stage: %v", view)
	}
	ms := int64(3400)
	s.Connections = map[string]diagnostics.Connection{"owner": {Step: "reconnecting", FirstHandshakeMS: &ms, Remaining: 31}}
	applyDaemonStatus(view, current, s)
	if text := stateText(view, "timing"); !strings.Contains(text, "3.4 秒") || !strings.Contains(text, "31 秒") {
		t.Fatalf("missing recovery timing: %v", view)
	}
}
