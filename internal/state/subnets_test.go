package state

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Viper-Boss/nknguard/pkg/wireguard"
)

func TestGatewayPolicyFormats(t *testing.T) {
	dir := t.TempDir()
	store := New(dir)
	file := filepath.Join(dir, "subnets.json")
	read := func() string {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	// Written by 0.2.23 and 0.2.24: each device reaches every route.
	old := `{"grants":[{"device_id":"a","ip":"10.88.1.2","key":"k"}],"network_id":"n","device_id":"o","routes":["192.168.1.0/24","192.168.2.0/24"]}`
	if err := os.WriteFile(file, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	v, err := store.LoadGateway("n", "o")
	if err != nil || len(v.Grants) != 1 || !slices.Equal(v.Grants[0].Routes, v.Routes) {
		t.Fatalf("migration: %+v, %v", v, err)
	}
	// Unchanged policies stay readable for the previous release.
	if err := store.SaveGateway(v); err != nil {
		t.Fatal(err)
	}
	if raw := read(); strings.Contains(raw, "device_grants") || !strings.Contains(raw, `"grants"`) {
		t.Fatal(raw)
	}
	if !slices.Equal(v.Grants[0].Routes, v.Routes) {
		t.Fatal("saving changed the caller's policy")
	}
	// A narrower device must not be widened by an older release.
	v.Grants = append(v.Grants, wireguard.SubnetGrant{DeviceID: "b", IP: "10.88.1.3", Key: "l", Routes: []string{"192.168.2.0/24"}})
	if err := store.SaveGateway(v); err != nil {
		t.Fatal(err)
	}
	if raw := read(); strings.Contains(raw, `"grants"`) {
		t.Fatal("older releases would open every route:", raw)
	}
	again, err := store.LoadGateway("n", "o")
	if err != nil || len(again.Grants) != 2 || len(again.Grants[0].Routes) != 2 || !slices.Equal(again.Grants[1].Routes, []string{"192.168.2.0/24"}) {
		t.Fatalf("%+v, %v", again, err)
	}
}
