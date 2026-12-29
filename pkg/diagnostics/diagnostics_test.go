package diagnostics

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"io"
	"strings"
	"testing"

	"github.com/Viper-Boss/nknguard/pkg/mesh"
	"github.com/Viper-Boss/nknguard/pkg/nknclient"
	"github.com/Viper-Boss/nknguard/pkg/wireguard"
)

func TestRedact(t *testing.T) {
	inputs := []string{
		"PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=",
		"join_secret: abcdefghijklmnopqrstuvwxyz",
		"wallet_seed=00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
		"token: Bearer.eyJhbGciOi",
	}
	for _, input := range inputs {
		out := Redact(input)
		if !strings.Contains(out, "[redacted]") {
			t.Errorf("not redacted: %q -> %q", input, out)
		}
	}
	if Redact("peer=nkg_abc state=DIRECT") != "peer=nkg_abc state=DIRECT" {
		t.Fatal("redactor mangled ordinary text")
	}
	for _, raw := range []string{
		"yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=",
		`{"password":"two words should be hidden"}`,
		"Authorization: Bearer private.value",
	} {
		if out := Redact(raw); !strings.Contains(out, "[redacted]") || strings.Contains(out, "hidden") || strings.Contains(out, "private.value") || strings.Contains(out, "yAnz5TF") {
			t.Fatalf("redactor retained a value: %q", out)
		}
	}
}

func TestBundleUsesOnlyAnonymousSummaries(t *testing.T) {
	const private = "unique-private"
	const endpoint = "[2001:db8::54]:3888"
	const name = "nkg_abc"
	ms := int64(1803)
	input := BundleInput{
		Status: Status{
			Version: "v0.2.27-rc.1", NetworkID: private, DeviceID: name, Device: private, NKNAddress: private,
			NKNConnection: nknclient.ConnectionStatus{Nodes: []nknclient.NodeStatus{{Endpoint: endpoint}}},
			WireGuard:     wireguard.Status{State: wireguard.State(private), PublicKey: private, Interface: private, Error: private},
			Peers:         []mesh.Snapshot{{Name: private, LastError: private, VirtualIP: "10.88.4.55", DeviceID: name}},
			Connections: map[string]Connection{
				name:    {Step: "handshake", Label: private, Hint: private, Issue: "no_reply", ElapsedMS: &ms},
				private: {Step: private, Issue: private},
			},
		},
		Config: "password: " + private,
		Logs:   []string{"nkn-sdk read tcp " + endpoint + " timeout " + name, "level=WARN msg=" + private},
	}
	input.Report.Add(private, Level(private), private)
	input.Status.Peers[0].Endpoint = endpoint
	input.Status.Peers[0].History = []mesh.Transition{{To: mesh.PeerState(private)}, {To: mesh.StateWGConnecting}}
	var buffer bytes.Buffer
	if err := WriteBundle(&buffer, input); err != nil {
		t.Fatal(err)
	}
	gz, err := gzip.NewReader(&buffer)
	if err != nil {
		t.Fatal(err)
	}
	defer gz.Close()
	archive := tar.NewReader(gz)
	var all strings.Builder
	for {
		_, err := archive.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.Copy(&all, archive); err != nil {
			t.Fatal(err)
		}
	}
	for _, forbidden := range []string{private, endpoint, name, "10.88.4.55", "nkn-sdk", "read tcp", "password"} {
		if strings.Contains(all.String(), forbidden) {
			t.Fatalf("export contains %q", forbidden)
		}
	}
	for _, required := range []string{"v0.2.27-rc.1", "handshake", "1803", "no_reply", "timeout=1", "other=1", "ipv6", "WG_CONNECTING"} {
		if !strings.Contains(all.String(), required) {
			t.Fatalf("export missing %q", required)
		}
	}
}

func TestBundleIsRedacted(t *testing.T) {
	var buffer bytes.Buffer
	err := WriteBundle(&buffer, BundleInput{
		Config: "device:\n  name: x\n",
		Logs:   []string{"debug private_key=yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="},
	})
	if err != nil {
		t.Fatal(err)
	}
	gz, err := gzip.NewReader(&buffer)
	if err != nil {
		t.Fatal(err)
	}
	archive := tar.NewReader(gz)
	for {
		header, err := archive.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(archive)
		if strings.Contains(string(body), "yAnz5TF") {
			t.Fatalf("%s leaked a key", header.Name)
		}
	}
}
