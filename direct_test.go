package main

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"
)

func TestDirectInbound(t *testing.T) {
	priv, pub := genX25519()
	ib := &Inbound{ID: "dd1", Tag: "in-dd1", Protocol: "vless", Network: "xhttp", Security: "reality", Path: "/dl", OnNode: true, Direct: true,
		SNI: "addons.mozilla.org", Dest: "addons.mozilla.org:443", RealityPriv: priv, RealityPub: pub, ShortID: "abcd1234", Port: 41001, Exit: "n1", Enabled: true}
	n := &Node{ID: "n1", Name: "N", IPv6: "2001:db8::5", LinkPort: 9000, LinkUUID: "x", RealityPub: "y"}
	c := &Client{ID: "c1", Name: "bob", UUID: "e8e5c8ed-f73c-4f51-a084-ad7fce3e2621", Inbounds: []string{"dd1"}, Enabled: true}
	st := &State{Inbounds: []*Inbound{ib}, Nodes: []*Node{n}, Clients: []*Client{c}}

	if !st.UsedPorts(1)[41001] {
		t.Error("the relay port on the Iran server is not counted as used")
	}
	list := cdnInboundsFor(st, n)
	if len(list) != 1 || list[0].Security != "reality" || list[0].Cert != "" {
		t.Fatalf("node gets %+v", list)
	}
	if err := checkNodeInbounds(&NodeConf{}, list); err != nil {
		t.Fatal(err)
	}
	ins, _ := cdnNodeParts(list, "warp", map[string]string{})
	ss := ins[0]["streamSettings"].(M)
	if ss["security"] != "reality" {
		t.Errorf("node inbound %v", ss)
	}
	// Iran: a dokodemo relay to the node's IPv6, on the same port, straight out
	cfg := BuildIranConfig(st)
	b, _ := json.Marshal(cfg)
	if !strings.Contains(string(b), `"address":"2001:db8::5","network":"tcp","port":41001`) || !strings.Contains(string(b), `"ddl-in-dd1"`) {
		t.Errorf("no relay in the Iran config: %s", b)
	}
	if strings.Contains(string(b), `"tag":"in-dd1"`) {
		t.Error("the direct inbound itself must not run on the Iran server")
	}
	// link: to this server, download straight from the node
	a := &App{cfg: PanelConfig{PublicHost: "203.0.113.7"}}
	links := a.clientLinks(st, c)
	if len(links) != 1 {
		t.Fatalf("links %v", links)
	}
	u, err := url.Parse(links[0].Link)
	if err != nil {
		t.Fatal(err)
	}
	if u.Host != "203.0.113.7:41001" {
		t.Errorf("link host %s", u.Host)
	}
	var extra map[string]any
	if err := json.Unmarshal([]byte(u.Query().Get("extra")), &extra); err != nil {
		t.Fatal(err)
	}
	dl, _ := extra["downloadSettings"].(map[string]any)
	if dl == nil || dl["address"] != "2001:db8::5" || dl["security"] != "reality" || dl["port"].(float64) != 41001 {
		t.Errorf("downloadSettings %v", extra)
	}
	// client settings: link port is not allowed to move the relay
	o, _ := normClientOpts(ib, &ClientOpts{LinkPort: 443, Xmux: "4-6"})
	if o.LinkPort != 0 {
		t.Error("link port kept on a direct inbound")
	}
	ib.Client = o
	links = a.clientLinks(st, c)
	u, _ = url.Parse(links[0].Link)
	if e := u.Query().Get("extra"); !strings.Contains(e, "xmux") || !strings.Contains(e, "downloadSettings") {
		t.Errorf("extra %s", e)
	}
}
