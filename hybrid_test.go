package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

func hyCert(t *testing.T, name string) (string, string) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalECPrivateKey(k)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}))
}

func TestHybridInbound(t *testing.T) {
	cert, key := hyCert(t, "cdn.test")
	ib := &Inbound{ID: "h1", Tag: "in-h1", Protocol: "vless", Network: "xhttp", Security: "tls", Path: "/p1", OnNode: true,
		SNI: "cdn.test", NodeCert: cert, NodeKey: key, CDNAddrs: []string{"104.16.0.1"}, Port: 2053, Exit: "n1", Enabled: true}
	n := &Node{ID: "n1", Name: "N", IPv6: "2001:db8::5", APIPort: 9001, LinkPort: 9000, LinkUUID: "x", RealityPub: "y"}
	c := &Client{ID: "c1", Name: "bob", UUID: "e8e5c8ed-f73c-4f51-a084-ad7fce3e2621", Inbounds: []string{"h1"}, Enabled: true}
	st := &State{Inbounds: []*Inbound{ib}, Nodes: []*Node{n}, Clients: []*Client{c}}
	a := &App{cfg: PanelConfig{PublicHost: "203.0.113.7"}}

	if l := a.clientLinks(st, c); len(l) != 1 {
		t.Fatalf("off: links %v", l)
	}
	p := 0
	if err := setUpIran(st, ib, 1, true, &p, nil); err != nil {
		t.Fatal(err)
	}
	if ib.UpPort == 0 || ib.UpSNI != defaultSNI || ib.RealityPriv == "" || !st.UsedPorts(1)[ib.UpPort] {
		t.Fatalf("setUpIran %+v", ib)
	}
	if os.Getenv("SIXRAY_HYBRID_PORT") != "" { // fixed port for the e2e run
		ib.UpPort = 18443
	}
	list := cdnInboundsFor(st, n)
	if len(list) != 1 || list[0].UpPort != ib.UpPort || list[0].Security != "" {
		t.Fatalf("node gets %+v", list)
	}
	if err := checkNodeInbounds(&NodeConf{}, list); err != nil {
		t.Fatal(err)
	}
	ins, _ := cdnNodeParts(list, "warp", map[string]string{})
	if len(ins) != 3 || ins[0]["tag"] != "cdn-in-h1" || ins[0]["listen"] != "@sixray-xh-in-h1" || ins[1]["port"] != 2053 || ins[2]["port"] != ib.UpPort {
		b, _ := json.Marshal(ins)
		t.Fatalf("node inbounds %s", b)
	}
	b, _ := json.Marshal(BuildIranConfig(st))
	if !strings.Contains(string(b), `"dup-in-h1"`) {
		t.Errorf("no upload relay on the Iran server")
	}
	links := a.clientLinks(st, c)
	if len(links) != 2 || !strings.Contains(links[1].Remark, "⬆IR") {
		t.Fatalf("links %v", links)
	}
	u, _ := url.Parse(links[1].Link)
	q := u.Query()
	if u.Hostname() != "203.0.113.7" || q.Get("security") != "reality" || q.Get("sni") != defaultSNI || q.Get("pbk") != ib.RealityPub {
		t.Errorf("hybrid link %s", links[1].Link)
	}
	var extra map[string]any
	_ = json.Unmarshal([]byte(q.Get("extra")), &extra)
	dl, _ := extra["downloadSettings"].(map[string]any)
	if dl == nil || dl["address"] != "104.16.0.1" || dl["security"] != "tls" || dl["port"].(float64) != 2053 {
		t.Errorf("downloadSettings %v", extra)
	}
	if out := os.Getenv("SIXRAY_HYBRID_OUT"); out != "" {
		cfg := M{"log": M{"loglevel": "warning"}, "inbounds": ins, "outbounds": []M{{"protocol": "freedom", "tag": "direct"}}}
		j, _ := json.MarshalIndent(cfg, "", " ")
		_ = os.WriteFile(out+"/node.json", j, 0o644)
		_ = os.WriteFile(out+"/link.txt", []byte(links[1].Link+"\n"+ib.RealityPub+"\n"), 0o644)
	}
	// Psiphon country: a usual and an upload-through-Iran link, same copy UUID
	n.Countries = []string{"DE"}
	n.Agent = &AgentStatus{Paths: []string{"warp", "v6", cfonPrefix + "DE"}}
	if len(countriesFor(st, ib)) == 1 {
		links = a.clientLinks(st, c)
		var plain, up string
		for _, l := range links {
			if l.Country == "DE" && strings.Contains(l.Remark, "⬆IR") {
				up = l.Link
			} else if l.Country == "DE" {
				plain = l.Link
			}
		}
		want := derivedUUID(c.UUID, cfonPrefix+"DE")
		if plain == "" || up == "" || !strings.Contains(up, want+"@203.0.113.7:") || !strings.Contains(up, "security=reality") {
			t.Errorf("country links %v", links)
		}
	} else {
		t.Log("node not ready for countries in this test")
	}
	// off again: back to one inbound on the node, one link
	if err := setUpIran(st, ib, 1, false, nil, nil); err != nil {
		t.Fatal(err)
	}
	if ins, _ := cdnNodeParts(cdnInboundsFor(st, n), "warp", nil); len(ins) != 1 || ins[0]["port"] != 2053 {
		t.Error("turning it off does not give the plain CDN inbound back")
	}
}
