package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// Tests for 0.2.0: egress per inbound, Psiphon countries, routing fix,
// state from 0.1.1. With SIXRAY_TEST_XRAY set, the generated configs are
// also checked with `xray run -test`; SIXRAY_TEST_OUT=dir keeps them.

func keepConfig(t *testing.T, name string, b []byte) {
	if d := os.Getenv("SIXRAY_TEST_OUT"); d != "" {
		_ = os.MkdirAll(d, 0o755)
		_ = os.WriteFile(filepath.Join(d, name), b, 0o644)
	}
}

func loadOld(t *testing.T) *State {
	t.Helper()
	dir := t.TempDir()
	b, err := os.ReadFile("testdata/state-v0.1.1.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "state.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := s.Get()
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func TestStateFromV011(t *testing.T) {
	st := loadOld(t)
	if len(st.Nodes) != 2 || len(st.Inbounds) != 7 || len(st.Clients) != 2 {
		t.Fatalf("lost data: %d nodes %d inbounds %d clients", len(st.Nodes), len(st.Inbounds), len(st.Clients))
	}
	for _, ib := range st.Inbounds {
		if ib.Egress != egressWarp {
			t.Fatalf("old inbound %s must load as warp, got %q", ib.ID, ib.Egress)
		}
	}
	if st.Clients[0].Up != 1000 || st.Nodes[0].Agent == nil || st.Nodes[0].Agent.Version != "0.1.1" {
		t.Fatal("fields not kept")
	}
	// the Iran config of an unchanged 0.1.1 state is exactly what 0.1.1 made
	var got, want any
	_ = json.Unmarshal(mustJSON(BuildIranConfig(st)), &got)
	b, _ := os.ReadFile("testdata/iran-v0.1.1.json")
	_ = json.Unmarshal(b, &want)
	if !reflect.DeepEqual(got, want) {
		keepConfig(t, "iran-from-v011.json", mustJSON(BuildIranConfig(st)))
		t.Fatal("Iran config of a 0.1.1 state changed")
	}
}

func v020State() *State {
	st := testState(os.Getenv("SIXRAY_TEST_CERT"))
	st.Nodes[0].Countries = []string{"DE", "US", "FR"} // FR not confirmed by the node yet
	st.Nodes[1].Countries = []string{"JP"}
	st.Nodes[0].Agent = &AgentStatus{Version: "0.2.0", Paths: []string{"warp", "v6", "cf-DE", "cf-US"}}
	st.Nodes[1].Agent = &AgentStatus{Version: "0.2.0", Paths: []string{"warp", "v6", "cf-JP"}}
	for _, ib := range st.Inbounds {
		ib.Egress = egressWarp
	}
	st.Inbound("e").Egress = egressV6 // vmess via n1, IPv6 only
	// an inbound only some clients use, to check per-country user lists
	st.Inbounds = append(st.Inbounds, &Inbound{ID: "h", Tag: "in-h", Preset: "ss", Protocol: "shadowsocks", Network: "tcp", Security: "none",
		SSMethod: "chacha20-ietf-poly1305", Port: 40008, Exit: "n1", Egress: egressWarp, Enabled: true})
	st.Clients = append(st.Clients, &Client{ID: "c3", Name: "carol", UUID: newUUID(), Password: randHex(12), SubToken: randHex(16), Enabled: true, Inbounds: []string{"h"}})
	return st
}

func TestIranConfigV020(t *testing.T) {
	st := v020State()
	cfg := BuildIranConfig(st)
	b := mustJSON(cfg)
	keepConfig(t, "iran-v020.json", b)
	s := string(b)
	for _, want := range []string{`"node-n1"`, `"node-n1-v6"`, `"node-n1-cf-DE"`, `"node-n1-cf-US"`, `"node-n2-cf-JP"`, `"alice~DE"`, `"alice~JP"`, `"carol~US"`} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %s", want)
		}
	}
	if strings.Contains(s, "cf-FR") || strings.Contains(s, "~FR") {
		t.Error("unconfirmed country in the config")
	}
	if strings.Contains(s, `"node-n2-v6"`) {
		t.Error("v6 path for a node without v6 inbounds")
	}
	if strings.Contains(s, "bob~") {
		t.Error("expired client got country copies")
	}
	// v6 inbound: no country copies, routed to the v6 path
	var c struct {
		Inbounds []struct {
			Tag      string `json:"tag"`
			Settings struct {
				Clients []struct {
					Email string `json:"email"`
					ID    string `json:"id"`
				} `json:"clients"`
			} `json:"settings"`
		} `json:"inbounds"`
		Routing struct {
			Rules []struct {
				InboundTag  []string `json:"inboundTag"`
				User        []string `json:"user"`
				OutboundTag string   `json:"outboundTag"`
			} `json:"rules"`
		} `json:"routing"`
	}
	_ = json.Unmarshal(b, &c)
	for _, ib := range c.Inbounds {
		if ib.Tag == "in-e" {
			for _, u := range ib.Settings.Clients {
				if strings.Contains(u.Email, "~") {
					t.Error("v6 inbound must not have country users")
				}
			}
		}
	}
	seenV6, seenDE := false, false
	for i, r := range c.Routing.Rules {
		if r.OutboundTag == "node-n1-v6" && reflect.DeepEqual(r.InboundTag, []string{"in-e"}) {
			seenV6 = true
		}
		if r.OutboundTag == "node-n1-cf-DE" {
			seenDE = true
			if !reflect.DeepEqual(r.User, []string{"alice~DE", "carol~DE"}) {
				t.Errorf("DE users: %v", r.User)
			}
			// must come before the plain exit rule of the same inbounds
			for _, r2 := range c.Routing.Rules[:i] {
				if r2.OutboundTag == "node-n1" && len(r2.InboundTag) > 0 && strings.HasPrefix(r2.InboundTag[0], "in-") {
					t.Error("country rule after the inbound's exit rule")
				}
			}
		}
	}
	if !seenV6 || !seenDE {
		t.Errorf("rules missing: v6 %v DE %v", seenV6, seenDE)
	}
	if bin := os.Getenv("SIXRAY_TEST_XRAY"); bin != "" && os.Getenv("SIXRAY_TEST_CERT") != "" {
		if err := testXrayConfig(bin, b); err != nil {
			t.Fatal(err)
		}
	}
	// links: country copies named "🇩🇪 DE - <inbound>", own credentials
	a := &App{cfg: PanelConfig{PublicHost: "1.2.3.4", Port: 2000, BasePath: "/x/"}}
	alice := st.Client("c1")
	links := a.clientLinks(st, alice)
	n := 0
	for _, l := range links {
		if l.Country != "" {
			n++
			if !strings.HasPrefix(l.Remark, flagEmoji(l.Country)+" "+l.Country+" - ") {
				t.Errorf("bad remark %q", l.Remark)
			}
			if strings.Contains(l.Link, alice.UUID) {
				t.Error("country link must not use the client's own UUID")
			}
		}
		if l.Inbound == "e" && l.Country != "" {
			t.Error("v6 inbound got a country link")
		}
	}
	// a (n1: DE US), b (n2: JP), d (n1), f (n2), g gone, e v6 -> a:2 b:1 d:2 f:1 = 6
	if n != 6 {
		t.Errorf("country links: %d, want 6", n)
	}
	for _, l := range a.clientLinks(st, alice, true) {
		if l.Country != "" && !strings.HasSuffix(l.Remark, "(alice)") {
			t.Errorf("all-configs remark %q", l.Remark)
		}
	}
	// node link config carries the paths
	lc := linkConfigOf(st.Node("n1"))
	if len(lc.Paths) != 4 || lc.Paths[0].Name != "v6" || lc.Paths[1].Name != "cf-DE" || !reflect.DeepEqual(lc.Countries, []string{"DE", "FR", "US"}) {
		t.Errorf("link config paths: %+v", lc.Paths)
	}
	if lc.Paths[1].UUID != nodePathUUID(st.Node("n1"), "cf-DE") {
		t.Error("path uuid mismatch")
	}
}

func TestNodeConfigV020(t *testing.T) {
	priv, _ := genX25519()
	wp, _ := wgKeyPair()
	id := newUUID()
	c := &NodeConf{LinkPort: 31000, ProbePort: 15555, APIPort: 31001,
		Link: &LinkConfig{Transport: "reality", UUID: id, RealityPriv: priv, ShortID: "abcd", SNI: "www.microsoft.com", Dest: "www.microsoft.com:443",
			Paths:     []LinkPath{{"v6", derivedUUID(id, "v6")}, {"cf-DE", derivedUUID(id, "cf-DE")}, {"cf-US", derivedUUID(id, "cf-US")}, {"bogus", newUUID()}},
			Countries: []string{"DE", "US"}},
		Warp: &WarpAccount{PrivateKey: wp, PeerPublic: warpPeerPub, AddrV4: "172.16.0.2", AddrV6: "2606:4700:110:8a36::1", Reserved: []int{1, 2, 3}, Endpoint: warpEndpointV6},
		Cfon: map[string]*CfonInst{"DE": {Port: 41000}}} // US has no port yet -> blocked
	for _, tr := range []string{"reality", "xhttp"} {
		c.Link.Transport, c.Link.XHTTPPath = tr, "/abc"
		b := mustJSON(BuildNodeConfig(c))
		keepConfig(t, "node-v020-"+tr+".json", b)
		s := string(b)
		for _, want := range []string{`"IPOnDemand"`, `"cfon-DE"`, `"email": "v6"`, `"email": "cf-DE"`, `"port": 41000`} {
			if !strings.Contains(s, want) {
				t.Errorf("%s: missing %s", tr, want)
			}
		}
		if strings.Contains(s, "bogus") || strings.Contains(s, `"cfon-US"`) {
			t.Errorf("%s: unexpected path", tr)
		}
		if bin := os.Getenv("SIXRAY_TEST_XRAY"); bin != "" {
			if err := testXrayConfig(bin, b); err != nil {
				t.Fatalf("%s: %v", tr, err)
			}
		}
	}
	// a 0.1.x node.json (no paths, no countries) still gives a valid config
	old := &NodeConf{LinkPort: 31000, ProbePort: 15555, Link: &LinkConfig{Transport: "reality", UUID: id, RealityPriv: priv, ShortID: "abcd", SNI: "www.microsoft.com"}, Warp: c.Warp}
	b := mustJSON(BuildNodeConfig(old))
	keepConfig(t, "node-v011-conf.json", b)
	if bin := os.Getenv("SIXRAY_TEST_XRAY"); bin != "" {
		if err := testXrayConfig(bin, b); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCfonAllocate(t *testing.T) {
	c := &NodeConf{APIPort: 1, LinkPort: 2, ProbePort: 3}
	if r := cfonAllocate(c, []string{"DE", "US"}); len(r) != 0 || c.Cfon["DE"] == nil || c.Cfon["US"] == nil || c.Cfon["DE"].Port == c.Cfon["US"].Port {
		t.Fatalf("allocate: %v %+v", r, c.Cfon)
	}
	p := c.Cfon["DE"].Port
	if r := cfonAllocate(c, []string{"DE"}); !reflect.DeepEqual(r, []string{"US"}) || c.Cfon["DE"].Port != p {
		t.Fatalf("remove: %v", r)
	}
}

func TestCountryHelpers(t *testing.T) {
	if flagEmoji("DE") != "🇩🇪" || flagEmoji("GB") != "🇬🇧" {
		t.Fatal("flag")
	}
	if !reflect.DeepEqual(normCountries([]string{"us", "DE", "xx", "DE", " jp"}), []string{"DE", "JP", "US"}) {
		t.Fatal("normCountries")
	}
	if len(cfonCountries) != 31 {
		t.Fatal("31 countries expected")
	}
	u1, u2 := derivedUUID("a", "cf-DE"), derivedUUID("a", "cf-US")
	if u1 == u2 || u1 != derivedUUID("a", "cf-DE") || len(u1) != 36 || u1[14] != '4' {
		t.Fatal("derivedUUID")
	}
	for _, c := range []struct {
		a, b string
		less bool
	}{{"0.1.1", "0.2.0", true}, {"0.2.0", "0.2.0", false}, {"", "0.2.0", true}, {"0.10.0", "0.2.0", false}, {"v0.1.9", "0.2", true}} {
		if versionLess(c.a, c.b) != c.less {
			t.Errorf("versionLess(%q,%q)", c.a, c.b)
		}
	}
}

func TestSplitStats(t *testing.T) {
	uu, ud, nu, nd := splitStats(map[string]int64{
		"user>>>alice>>>traffic>>>uplink": 10, "user>>>alice~DE>>>traffic>>>uplink": 5, "user>>>alice~US>>>traffic>>>downlink": 7,
		"outbound>>>node-n1>>>traffic>>>uplink": 3, "outbound>>>node-n1-cf-DE>>>traffic>>>uplink": 4, "outbound>>>node-n1-v6>>>traffic>>>downlink": 9,
		"outbound>>>direct>>>traffic>>>uplink": 100,
	})
	if uu["alice"] != 15 || ud["alice"] != 7 || nu["n1"] != 7 || nd["n1"] != 9 || len(nu) != 1 {
		t.Fatalf("%v %v %v %v", uu, ud, nu, nd)
	}
}

// warp-plus loads <cache>/primary/wgcf-identity.json into its Identity
// struct (warp/api.go, v1.2.6) and needs: private_key, config.peers[0]
// public_key + endpoint.host, config.client_id (3 bytes), and parseable
// interface addresses v4 + v6.
func TestWarpPlusIdentity(t *testing.T) {
	wp, _ := wgKeyPair()
	b := warpPlusIdentity(&WarpAccount{ID: "id1", Token: "tok", PrivateKey: wp, PeerPublic: warpPeerPub, AddrV4: "172.16.0.2", AddrV6: "2606:4700:110:8a36::1", Reserved: []int{1, 2, 3}, Endpoint: warpEndpointV6})
	var id struct {
		PrivateKey string `json:"private_key"`
		Token      string `json:"token"`
		ID         string `json:"id"`
		Account    struct {
			License string `json:"license"`
		} `json:"account"`
		Config struct {
			ClientID string `json:"client_id"`
			Peers    []struct {
				PublicKey string `json:"public_key"`
				Endpoint  struct {
					Host string `json:"host"`
				} `json:"endpoint"`
			} `json:"peers"`
			Interface struct {
				Addresses struct {
					V4 string `json:"v4"`
					V6 string `json:"v6"`
				} `json:"addresses"`
			} `json:"interface"`
		} `json:"config"`
	}
	if err := json.Unmarshal(b, &id); err != nil {
		t.Fatal(err)
	}
	if id.PrivateKey != wp || id.ID != "id1" || id.Token != "tok" || id.Account.License != "" || len(id.Config.Peers) != 1 ||
		id.Config.Peers[0].PublicKey != warpPeerPub || id.Config.ClientID != "AQID" ||
		id.Config.Interface.Addresses.V4 != "172.16.0.2" || id.Config.Interface.Addresses.V6 == "" {
		t.Fatalf("%s", b)
	}
}

func TestNginxWebrootParse(t *testing.T) {
	conf := `# configuration file /etc/nginx/sites-enabled/a:
server {
    listen 80;
    listen [::]:80;
    server_name panel.example.com www.example.com;
    root /var/www/site;
    location / { try_files $uri $uri/ =404; root /var/www/other; }
}
server {
    listen 443 ssl;
    server_name panel.example.com;
    root /var/www/ssl;
}
server {
    listen 80 default_server;
    server_name *.wild.org;
    root /srv/wild;
}
`
	got := ""
	for _, blk := range nginxServerBlocks(conf) {
		if nginxNameMatch(blk, "panel.example.com") {
			if r := nginxRoot.FindStringSubmatch(stripLocations(blk)); r != nil && got == "" {
				got = r[1]
			}
		}
	}
	if got != "/var/www/site" {
		t.Fatalf("root %q", got)
	}
	if n := len(nginxServerBlocks(conf)); n != 3 {
		t.Fatalf("blocks %d", n)
	}
	if !nginxNameMatch(nginxServerBlocks(conf)[2], "a.wild.org") || nginxNameMatch(nginxServerBlocks(conf)[2], "wild.org") {
		t.Fatal("wildcard")
	}
}
