package main

import (
	"strings"
	"testing"
)

func TestCDNWSAndOpAddrs(t *testing.T) {
	cert, key := hyCert(t, "cdn.test")
	ib := &Inbound{ID: "w1", Tag: "in-w1", Protocol: "vless", Network: "ws", Security: "tls", Path: "/p1", OnNode: true,
		SNI: "cdn.test", NodeCert: cert, NodeKey: key, CDNAddrs: []string{"104.16.0.1"}, Port: 2053, Exit: "n1", Enabled: true,
		Client: &ClientOpts{ALPN: "h2"}}
	n := &Node{ID: "n1", Name: "N", IPv6: "2001:db8::5", APIPort: 9001, LinkPort: 9000}
	bob := &Client{ID: "c1", Name: "bob", UUID: "e8e5c8ed-f73c-4f51-a084-ad7fce3e2621", Inbounds: []string{"w1"}, Enabled: true, Op: "mci"}
	ann := &Client{ID: "c2", Name: "ann", UUID: "e8e5c8ed-f73c-4f51-a084-ad7fce3e2622", Inbounds: []string{"w1"}, Enabled: true}
	st := &State{Inbounds: []*Inbound{ib}, Nodes: []*Node{n}, Clients: []*Client{bob, ann}}
	a := &App{cfg: PanelConfig{PublicHost: "203.0.113.7"}}

	// node config: WebSocket + TLS http/1.1
	list := cdnInboundsFor(st, n)
	if len(list) != 1 || list[0].Network != "ws" {
		t.Fatalf("%+v", list)
	}
	if err := checkNodeInbounds(&NodeConf{}, list); err != nil {
		t.Fatal(err)
	}
	ins, _ := cdnNodeParts(list, "warp", map[string]string{})
	ss := ins[0]["streamSettings"].(M)
	if ss["network"] != "ws" || ss["wsSettings"].(M)["path"] != "/p1" {
		t.Fatalf("%v", ss)
	}
	if !nodeHasCDNWS(st, n) {
		t.Fatal("nodeHasCDNWS")
	}
	// upload through Iran is refused for WS
	p := 0
	if err := setUpIran(st, ib, 1, true, &p, nil); err == nil {
		t.Fatal("ws + upload through Iran accepted")
	}
	l := a.clientLinks(st, bob)
	if len(l) != 1 || !strings.Contains(l[0].Link, "type=ws") || !strings.Contains(l[0].Link, "alpn=http%2F1.1") || !strings.Contains(l[0].Link, "@104.16.0.1:") {
		t.Fatalf("%v", l)
	}
	// per-operator addresses
	s1, s2 := "104.17.1.1\n104.17.1.2", ""
	if err := setOpAddrs(ib, map[string]*string{"mci": &s1, "irancell": &s2}); err != nil {
		t.Fatal(err)
	}
	if bad := "x"; setOpAddrs(ib, map[string]*string{"nope": &bad}) == nil {
		t.Fatal("unknown operator accepted")
	}
	// since 0.5.13 every address is used: main list + the operator's
	l = a.clientLinks(st, bob)
	if len(l) != 3 || !strings.Contains(l[0].Link, "@104.16.0.1:") || !strings.Contains(l[1].Link, "@104.17.1.1:") || !strings.Contains(l[2].Link, "@104.17.1.2:") {
		t.Fatalf("mci links %v", l)
	}
	if l[1].Remark != "in-w1-bob (N) MCI #1" && !strings.HasSuffix(l[1].Remark, " MCI #1") {
		t.Fatalf("name %q", l[1].Remark)
	}
	if strings.Contains(l[0].Remark, "#") {
		t.Fatalf("single main address numbered: %q", l[0].Remark)
	}
	// "all operators" (default) gets every list, "main" only the main one
	s3 := "104.18.0.9\n104.17.1.1"
	setOpAddrs(ib, map[string]*string{"tci": &s3})
	if l = a.clientLinks(st, ann); len(l) != 4 || !strings.HasSuffix(l[3].Remark, " TCI") {
		t.Fatalf("all-operator links %v", l)
	}
	ann.Op = opMain
	if l = a.clientLinks(st, ann); len(l) != 1 || !strings.Contains(l[0].Link, "@104.16.0.1:") {
		t.Fatalf("main-only links %v", l)
	}
	s4 := ""
	setOpAddrs(ib, map[string]*string{"tci": &s4})
	if err := setOpAddrs(ib, map[string]*string{"mci": &s2}); err != nil || ib.OpAddrs != nil {
		t.Fatalf("clear: %v %v", err, ib.OpAddrs)
	}
}

func TestCDNUpOnly(t *testing.T) {
	cert, key := hyCert(t, "cdn.test")
	ib := &Inbound{ID: "h1", Tag: "in-h1", Protocol: "vless", Network: "xhttp", Security: "tls", Path: "/p1", OnNode: true,
		SNI: "cdn.test", NodeCert: cert, NodeKey: key, CDNAddrs: []string{"104.16.0.1", "104.16.0.2"}, Port: 2053, Exit: "n1", Enabled: true}
	n := &Node{ID: "n1", Name: "N", IPv6: "2001:db8::5", APIPort: 9001, LinkPort: 9000}
	c := &Client{ID: "c1", Name: "bob", UUID: "e8e5c8ed-f73c-4f51-a084-ad7fce3e2621", Inbounds: []string{"h1"}, Enabled: true}
	st := &State{Inbounds: []*Inbound{ib}, Nodes: []*Node{n}, Clients: []*Client{c}}
	a := &App{cfg: PanelConfig{PublicHost: "203.0.113.7"}}
	p := 0
	if err := setUpIran(st, ib, 1, true, &p, nil); err != nil {
		t.Fatal(err)
	}
	if l := a.clientLinks(st, c); len(l) != 4 {
		t.Fatalf("both: %d", len(l))
	}
	ib.UpOnly = true
	l := a.clientLinks(st, c)
	if len(l) != 2 {
		t.Fatalf("up only: %d", len(l))
	}
	for _, x := range l {
		if !strings.Contains(x.Remark, "⬆IR") {
			t.Fatalf("normal link left: %v", x)
		}
	}
	if err := setUpIran(st, ib, 1, false, nil, nil); err != nil || ib.UpOnly {
		t.Fatal("upOnly kept after upload off")
	}
}

func TestCountryAll(t *testing.T) {
	cert, key := hyCert(t, "cdn.test")
	ib := &Inbound{ID: "h1", Tag: "in-h1", Protocol: "vless", Network: "xhttp", Security: "tls", Path: "/p1", OnNode: true,
		SNI: "cdn.test", NodeCert: cert, NodeKey: key, CDNAddrs: []string{"104.16.0.1", "104.16.0.2"}, Port: 2053, Exit: "n1", Enabled: true}
	n := &Node{ID: "n1", Name: "N", IPv6: "2001:db8::5", APIPort: 9001, LinkPort: 9000, LinkUUID: "x", RealityPub: "y", Countries: []string{"DE"}, Agent: &AgentStatus{Paths: []string{cfonPrefix + "DE"}}}
	c := &Client{ID: "c1", Name: "bob", UUID: "e8e5c8ed-f73c-4f51-a084-ad7fce3e2621", Inbounds: []string{"h1"}, Enabled: true}
	st := &State{Inbounds: []*Inbound{ib}, Nodes: []*Node{n}, Clients: []*Client{c}}
	a := &App{cfg: PanelConfig{PublicHost: "203.0.113.7"}}
	cnt := func() int {
		k := 0
		for _, l := range a.clientLinks(st, c) {
			if l.Country != "" {
				k++
			}
		}
		return k
	}
	if k := cnt(); k != 1 {
		t.Fatalf("country links %d", k)
	}
	ib.CountryAll = true
	if k := cnt(); k != 2 {
		t.Fatalf("country links for all %d", k)
	}
}
