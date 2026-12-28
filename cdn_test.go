package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

func testCert(t *testing.T, names ...string) (string, string) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalECPrivateKey(k)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}))
}

func TestCDNHelpers(t *testing.T) {
	a, err := parseCDNAddrs(" 104.16.1.1, 104.17.2.2\nfast.example.com ، 104.16.1.1 [2606:4700::1]")
	if err != nil || strings.Join(a, " ") != "104.16.1.1 104.17.2.2 fast.example.com 2606:4700::1" {
		t.Fatalf("addrs %v %v", a, err)
	}
	if _, err := parseCDNAddrs("bad_host!"); err == nil {
		t.Fatal("bad address accepted")
	}
	c, k := testCert(t, "*.example.com")
	if err := checkNodeCert(c, k, "cdn.example.com"); err != nil {
		t.Fatal(err)
	}
	if err := checkNodeCert(c, k, "other.org"); err == nil {
		t.Fatal("wrong domain accepted")
	}
	if !cfPortOK(2053) || cfPortOK(80) {
		t.Fatal("cf ports")
	}
}

func cdnState(t *testing.T) *State {
	c, k := testCert(t, "cdn.example.com")
	n := &Node{ID: "n1", Name: "de", IPv6: "2001:db8::1", LinkPort: 32000, LinkUUID: "11111111-1111-1111-1111-111111111111",
		RealityPub: "pub", RealityPriv: "priv", SNI: "a.com", ShortID: "ab", APIPort: 31000, APIFP: "x", State: "ready"}
	ib := &Inbound{ID: "c1", Tag: "in-c1", Remark: "CDN", Preset: "cdn", Protocol: "vless", Network: "xhttp", Security: "tls",
		Port: 443, Path: "/p", SNI: "cdn.example.com", Exit: "n1", Egress: egressWarp, Enabled: true, OnNode: true,
		CDNAddrs: []string{"104.16.1.1", "104.17.2.2"}, NodeCert: c, NodeKey: k}
	ib2 := &Inbound{ID: "r1", Tag: "in-r1", Preset: "reality", Protocol: "vless", Network: "tcp", Security: "reality", Port: 443,
		SNI: "a.com", Dest: "a.com:443", Exit: "n1", Enabled: true}
	return &State{Nodes: []*Node{n}, Inbounds: []*Inbound{ib, ib2}, Clients: []*Client{
		{ID: "1", Name: "alice", UUID: "22222222-2222-2222-2222-222222222222", Inbounds: []string{"c1", "r1"}, Enabled: true},
		{ID: "2", Name: "bob", UUID: "33333333-3333-3333-3333-333333333333", Inbounds: []string{"c1"}, Enabled: true, Reason: "expired"},
	}}
}

func TestCDNIranAndNode(t *testing.T) {
	st := cdnState(t)
	// Iran: the CDN inbound is not on the Iran Xray, its port is free here
	cfg := BuildIranConfig(st)
	b, _ := json.Marshal(cfg)
	if strings.Contains(string(b), "in-c1") {
		t.Fatal("CDN inbound on the Iran Xray")
	}
	if st.UsedPorts(2053)[443] != true { // the reality inbound still uses 443 here
		t.Fatal("reality port")
	}
	list := cdnInboundsFor(st, st.Nodes[0])
	if len(list) != 1 || len(list[0].Users) != 1 || list[0].Users[0].Email != "alice" {
		t.Fatalf("cdn list %+v", list)
	}
	// node
	nc := &NodeConf{LinkPort: 32000, StatsPort: 21000, Link: &LinkConfig{UUID: "u", RealityPriv: "p", SNI: "a.com", Inbounds: list}, Warp: nil}
	ncfg := BuildNodeConfig(nc)
	nb, _ := json.Marshal(ncfg)
	s := string(nb)
	for _, want := range []string{`"tag":"cdn-in-c1"`, `"port":443`, `"network":"xhttp"`, `"security":"tls"`, `"email":"alice"`, `"level":1`, `"StatsService"`, `"-----BEGIN CERTIFICATE-----"`} {
		if !strings.Contains(s, want) {
			t.Fatalf("node config lacks %s", want)
		}
	}
	if strings.Contains(s, "bob") {
		t.Fatal("expired client on the node")
	}
	// no CDN inbounds: no API on the node
	nc.Link.Inbounds = nil
	if _, ok := BuildNodeConfig(nc)["api"]; ok {
		t.Fatal("api without CDN inbounds")
	}
	if cdnHash(nil) != "" || cdnHash(list) == "" {
		t.Fatal("hash")
	}
}

func TestCDNLinks(t *testing.T) {
	st := cdnState(t)
	a := &App{cfg: PanelConfig{PublicHost: "1.2.3.4"}}
	links := a.clientLinks(st, st.Clients[0])
	if len(links) != 3 {
		t.Fatalf("links %+v", links)
	}
	l := links[0].Link
	for _, want := range []string{"vless://22222222-2222-2222-2222-222222222222@104.16.1.1:443?", "sni=cdn.example.com", "host=cdn.example.com", "type=xhttp", "security=tls", "path=%2Fp"} {
		if !strings.Contains(l, want) {
			t.Fatalf("link %s lacks %s", l, want)
		}
	}
	if !strings.Contains(links[1].Link, "@104.17.2.2:443") || !strings.HasSuffix(links[1].Remark, "#2") {
		t.Fatalf("second link %+v", links[1])
	}
	st.Inbounds[0].CDNAddrs = nil
	if l := a.clientLinks(st, st.Clients[0])[0].Link; !strings.Contains(l, "@cdn.example.com:443") {
		t.Fatalf("domain link %s", l)
	}
}

func TestCheckNodeInbounds(t *testing.T) {
	c, k := testCert(t, "cdn.example.com")
	nc := &NodeConf{APIPort: 31000, LinkPort: 32000}
	if err := checkNodeInbounds(nc, []CDNInbound{{Tag: "a", Port: 32000, Path: "/x", Cert: c, Key: k}}); err == nil {
		t.Fatal("link port accepted")
	}
	if err := checkNodeInbounds(nc, []CDNInbound{{Tag: "a", Port: 2053, Path: "/x", Cert: c, Key: "bad"}}); err == nil {
		t.Fatal("bad key accepted")
	}
}

func TestCDNPortScanAndReach(t *testing.T) {
	nc := &NodeConf{APIPort: 2053, Link: &LinkConfig{Inbounds: []CDNInbound{{Port: 2083}}}}
	ps := cdnPortScan(nc)
	if len(ps) != len(cfHTTPSPorts) {
		t.Fatal("scan size")
	}
	for _, p := range ps {
		if (p.Port == 2053 || p.Port == 2083) && (p.Free || p.By != "sixray") {
			t.Fatalf("own port %+v", p)
		}
	}
	// a TLS listener on ::1 answers, a closed port does not
	c, k := testCert(t, "cdn.example.com")
	pair, _ := tls.X509KeyPair([]byte(c), []byte(k))
	ln, err := tls.Listen("tcp6", "[::1]:0", &tls.Config{Certificates: []tls.Certificate{pair}})
	if err != nil {
		t.Skip("no IPv6 loopback")
	}
	defer ln.Close()
	go func() {
		for {
			cn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = cn.(*tls.Conn).Handshake()
			cn.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	n := &Node{IPv6: "::1"}
	if err := cdnReach(n, &Inbound{Port: port, SNI: "cdn.example.com"}); err != nil {
		t.Fatal(err)
	}
	ln2, _ := net.Listen("tcp6", "[::1]:0")
	closed := ln2.Addr().(*net.TCPAddr).Port
	ln2.Close()
	if cdnReach(n, &Inbound{Port: closed, SNI: "cdn.example.com"}) == nil {
		t.Fatal("closed port answered")
	}
}

func TestCDNCountries(t *testing.T) {
	st := cdnState(t)
	n := st.Nodes[0]
	n.Countries = []string{"DE"}
	n.Agent = &AgentStatus{Paths: []string{"warp", "v6", cfonPrefix + "DE"}}
	list := cdnInboundsFor(st, n)
	if len(list[0].Countries) != 1 || len(list[0].Users) != 2 || list[0].Users[1].Email != "alice~DE" {
		t.Fatalf("country copies %+v", list[0])
	}
	nc := &NodeConf{LinkPort: 32000, StatsPort: 21000, Warp: &WarpAccount{PrivateKey: "k", PeerPublic: "p", AddrV4: "172.16.0.2", AddrV6: "2606::1", Endpoint: "[2606::2]:2408"},
		Cfon: map[string]*CfonInst{"DE": {Port: 40001}},
		Link: &LinkConfig{UUID: "u", RealityPriv: "p", SNI: "a.com", Paths: []LinkPath{{Name: cfonPrefix + "DE", UUID: "x"}}, Inbounds: list}}
	b, _ := json.Marshal(BuildNodeConfig(nc))
	s := string(b)
	if !strings.Contains(s, `"inboundTag":["cdn-in-c1"],"network":"tcp","outboundTag":"cfon-DE","type":"field","user":["alice~DE"]`) {
		t.Fatalf("no country rule: %s", s)
	}
	a := &App{cfg: PanelConfig{PublicHost: "1.2.3.4"}}
	links := a.clientLinks(st, st.Clients[0])
	found := false
	for _, l := range links {
		if l.Country == "DE" && strings.Contains(l.Link, derivedUUID(st.Clients[0].UUID, cfonPrefix+"DE")+"@104.16.1.1:443") {
			found = true
		}
	}
	if !found {
		t.Fatalf("no DE link %+v", links)
	}
}

func TestSocksForm(t *testing.T) {
	setXrayForms("26.12.22")
	if s := socksTo("127.0.0.1", 9); s["port"] != 9 || s["servers"] != nil {
		t.Fatalf("flat %v", s)
	}
	setXrayForms("25.9.11")
	if s := socksTo("127.0.0.1", 9); s["servers"] == nil || xrayNestedVLESS {
		t.Fatalf("nested %v", s)
	}
	setXrayForms("")
}
