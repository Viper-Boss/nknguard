package app

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/Viper-Boss/nknguard/pkg/wireguard"
)

func TestSubnetClientRoutesArePerDeviceAndNonOverlapping(t *testing.T) {
	g := newRecoveryGateway(t, &flakyPolicy{})
	g.restore(t.Context())
	lan, printer := "192.168.120.0/24", "192.168.120.15/32"
	small, next := "192.168.123.0/25", "192.168.123.128/25"
	single := []string{printer}
	if err := g.save(t.Context(), []string{printer, small, next, lan}, []subnetAccess{
		{Device: "a", Routes: &single}, {Device: "b"},
	}); err != nil {
		t.Fatal(err)
	}
	state := g.status()
	for _, tc := range []struct {
		id, ip, key string
		want        []string
	}{
		{"a", "10.88.1.2", "one", []string{printer}},
		{"b", "10.88.1.3", "two", []string{lan, small, next}},
		{"a", "10.88.1.2", "two", nil},
		{"a", "10.88.1.3", "one", nil},
		{"unknown", "10.88.1.3", "two", nil},
	} {
		routes, ready := g.clientRoutes(tc.id, tc.ip, tc.key)
		if !ready || routes == nil || !slices.Equal(routes, tc.want) {
			t.Fatalf("%+v got %v ready=%v", tc, routes, ready)
		}
		if len(routes) == 0 {
			continue
		}
		if _, err := wireguard.ValidateSubnets(routes, g.overlay); err != nil {
			t.Fatal(err)
		}
		i := slices.IndexFunc(state.Devices, func(d subnetDevice) bool { return d.ID == tc.id })
		if i < 0 || !slices.Equal(state.Devices[i].ClientRoutes, routes) {
			t.Fatalf("dashboard and client disagree: %+v", state.Devices)
		}
		routes[0] = "192.168.0.0/16"
		if g.status().Revision != state.Revision {
			t.Fatal("the returned routes alias a live grant")
		}
	}
	if len(g.grants[1].Routes) != 4 {
		t.Fatal("copy changed the saved grants")
	}
	if routes := g.clientPrefixes([]string{"192.168.121.0/24"}); len(routes) != 0 {
		t.Fatal("returned a range outside the shared set")
	}
}

func TestSubnetSuggestionsDistinguishEmptyAndUnavailable(t *testing.T) {
	p := &flakyPolicy{down: true}
	g := newRecoveryGateway(t, p)
	g.restore(t.Context())
	read := func() ([]string, bool) { return g.clientRoutes("a", "10.88.1.2", "one") }
	if routes, ok := read(); ok || routes != nil {
		t.Fatal("LAN failure reported as an empty policy")
	}
	for _, d := range g.status().Devices {
		if !d.Selected || len(d.ClientRoutes) != 0 {
			t.Fatal("an inactive grant must stay editable but not copyable")
		}
	}
	p.down = false
	g.maintain(t.Context())
	if routes, ok := read(); !ok || len(routes) != 1 {
		t.Fatal("available grant hidden after recovery")
	}
	g.mu.Lock()
	routes, ok := read()
	g.mu.Unlock()
	if ok || routes != nil {
		t.Fatal("a busy gateway must not return stale routes")
	}
	if err := g.remove(t.Context(), "a"); err != nil {
		t.Fatal(err)
	}
	if routes, ok := read(); !ok || routes == nil || len(routes) != 0 {
		t.Fatal("removed device still had a suggestion")
	}
	if err := g.save(t.Context(), nil, nil); err != nil {
		t.Fatal(err)
	}
	if routes, ok := read(); !ok || routes == nil || len(routes) != 0 {
		t.Fatal("closing sharing should explicitly clear suggestions")
	}
}

func TestSubnetDashboardStaleEditsCannotOverwriteGrants(t *testing.T) {
	p := &flakyPolicy{}
	g := newRecoveryGateway(t, p)
	g.restore(t.Context())
	d := &Daemon{Pairing: &Pairing{}, subnets: g}
	mux := http.NewServeMux()
	d.registerSubnetRoutes(mux)
	get := httptest.NewRecorder()
	mux.ServeHTTP(get, httptest.NewRequest(http.MethodGet, "/api/subnets", nil))
	var snapshot subnetStatus
	if err := json.Unmarshal(get.Body.Bytes(), &snapshot); err != nil || snapshot.Revision == "" ||
		strings.Contains(get.Body.String(), "\"key\"") || strings.Contains(get.Body.String(), "\"one\"") {
		t.Fatalf("invalid dashboard response %v", err)
	}
	send := func(body string) int {
		req := httptest.NewRequest(http.MethodPost, "/api/subnets", strings.NewReader(body))
		req.Header.Set("X-NKNGuard-UI", "1")
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		return w.Code
	}
	if code := send(`{"routes": ""}`); code != http.StatusPreconditionRequired {
		t.Fatalf("unversioned editor: %d", code)
	}
	// Two editors submit against the same grants. Exactly one wins. The
	// other must not remove the winner's permission, even by disabling all.
	results := make(chan int, 2)
	for _, id := range []string{"a", "b"} {
		go func() {
			results <- send(`{"revision":"` + snapshot.Revision + `","routes":"192.168.120.0/24","grants":[{"device":"` + id + `","routes":["192.168.120.0/24"]}]}`)
		}()
	}
	codes := []int{<-results, <-results}
	slices.Sort(codes)
	if !slices.Equal(codes, []int{http.StatusOK, http.StatusConflict}) || len(p.open) != 1 {
		t.Fatalf("concurrent saves returned %v, active grants %d", codes, len(p.open))
	}
	closeBody := func(revision string) string { return `{"revision":"` + revision + `","routes":""}` }
	if code := send(closeBody(snapshot.Revision)); code != http.StatusConflict || len(p.open) != 1 {
		t.Fatal("stale editor closed sharing")
	}
	revision := g.status().Revision
	g.counters = map[string]uint64{"a 192.168.120.0/24": 7}
	if revision == snapshot.Revision || g.status().Revision != revision {
		t.Fatal("bad revision after a policy change or packet counter update")
	}
	g.grants[0].Key = "new pin"
	if code := send(closeBody(revision)); code != http.StatusConflict || len(p.open) != 1 {
		t.Fatal("editor silently accepted a changed pin")
	}
	if code := send(closeBody(g.status().Revision)); code != http.StatusOK || g.active {
		t.Fatal("fresh editor could not close sharing")
	}
}
