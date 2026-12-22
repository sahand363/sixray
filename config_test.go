package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// Set SIXRAY_TEST_XRAY=/path/to/xray (and SIXRAY_TEST_CERT=dir with
// fullchain.pem/privkey.pem) to validate the generated configs with xray.

func testState(certDir string) *State {
	n1 := &Node{ID: "n1", Name: "tr", IPv6: "2001:db8::10", LinkPort: 31000, TestPort: 15000, State: "ready", Created: 1}
	newNodeLink(n1)
	n2 := &Node{ID: "n2", Name: "de", IPv6: "node.example.com", LinkPort: 32000, TestPort: 15001, Transport: "xhttp", State: "ready", Created: 2}
	newNodeLink(n2)
	n2.Transport = "xhttp"
	st := &State{Nodes: []*Node{n1, n2}, StatsPort: 10085, AllToken: "x"}
	add := func(id, preset, proto, network, sec, exit string, port int) *Inbound {
		ib := &Inbound{ID: id, Tag: "in-" + id, Preset: preset, Protocol: proto, Network: network, Security: sec, Port: port, Exit: exit, Enabled: true, Path: "/p" + id}
		if sec == "reality" {
			ib.SNI, ib.Dest = "www.microsoft.com", "www.microsoft.com:443"
			ib.RealityPriv, ib.RealityPub = genX25519()
			ib.ShortID = "abcd1234"
		}
		if sec == "tls" {
			ib.SNI, ib.CertFile, ib.KeyFile = "ex.com", certDir+"/fullchain.pem", certDir+"/privkey.pem"
		}
		if proto == "shadowsocks" {
			ib.SSMethod = "chacha20-ietf-poly1305"
		}
		st.Inbounds = append(st.Inbounds, ib)
		return ib
	}
	add("a", "reality", "vless", "tcp", "reality", "n1", 40001)
	add("b", "ws-tls", "vless", "ws", "tls", "n2", 40002)
	add("c", "xhttp-tls", "vless", "xhttp", "tls", "", 40003)
	add("d", "trojan", "trojan", "tcp", "tls", "n1", 40004)
	add("e", "vmess", "vmess", "ws", "none", "n1", 40005)
	add("f", "ss", "shadowsocks", "tcp", "none", "n2", 40006)
	add("g", "reality", "vless", "tcp", "reality", "gone", 40007)
	st.Clients = []*Client{
		{ID: "c1", Name: "alice", UUID: newUUID(), Password: randHex(12), SubToken: randHex(16), Enabled: true, Inbounds: []string{"a", "b", "c", "d", "e", "f", "g"}},
		{ID: "c2", Name: "bob", UUID: newUUID(), Password: randHex(12), SubToken: randHex(16), Enabled: true, Reason: "expired", Inbounds: []string{"a"}},
	}
	return st
}

func TestIranConfig(t *testing.T) {
	cert := os.Getenv("SIXRAY_TEST_CERT")
	st := testState(cert)
	cfg := BuildIranConfig(st)
	b, _ := json.Marshal(cfg)
	s := string(b)
	if strings.Contains(s, "bob") {
		t.Fatal("expired client must not be in the config")
	}
	if !strings.Contains(s, `"ForceIPv6"`) || !strings.Contains(s, `"address":"2001:db8::10"`) {
		t.Fatal("node outbound must dial IPv6")
	}
	if bin := os.Getenv("SIXRAY_TEST_XRAY"); bin != "" && cert != "" {
		if err := testXrayConfig(bin, mustJSON(cfg)); err != nil {
			t.Fatal(err)
		}
	}
	a := &App{cfg: PanelConfig{PublicHost: "1.2.3.4", Port: 2000, BasePath: "/x/"}}
	for _, l := range a.clientLinks(st, st.Clients[0]) {
		t.Log(l.Link)
	}
}

func TestNodeConfig(t *testing.T) {
	priv, _ := genX25519()
	wp, _ := wgKeyPair()
	c := &NodeConf{LinkPort: 31000, ProbePort: 15555,
		Link: &LinkConfig{Transport: "reality", UUID: newUUID(), RealityPriv: priv, ShortID: "abcd", SNI: "www.microsoft.com", Dest: "www.microsoft.com:443"},
		Warp: &WarpAccount{PrivateKey: wp, PeerPublic: warpPeerPub, AddrV4: "172.16.0.2", AddrV6: "2606:4700:110:8a36::1", Reserved: []int{1, 2, 3}, Endpoint: warpEndpointV6}}
	for _, tr := range []string{"reality", "xhttp"} {
		c.Link.Transport = tr
		c.Link.XHTTPPath = "/abc"
		b := mustJSON(BuildNodeConfig(c))
		if bin := os.Getenv("SIXRAY_TEST_XRAY"); bin != "" {
			if err := testXrayConfig(bin, b); err != nil {
				t.Fatalf("%s: %v", tr, err)
			}
		}
	}
	c.Warp = nil
	if bin := os.Getenv("SIXRAY_TEST_XRAY"); bin != "" {
		if err := testXrayConfig(bin, mustJSON(BuildNodeConfig(c))); err != nil {
			t.Fatal(err)
		}
	}
}

func TestX25519(t *testing.T) {
	priv, pub := genX25519()
	if pubFromPriv(priv) != pub || len(pub) != 43 {
		t.Fatal("bad key pair")
	}
}
