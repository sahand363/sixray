package main

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// Tests for 0.2.2: countries run on Psiphon (built in) through a local
// SOCKS inbound of the node's Xray into WARP.

func TestNodeConfigPsiphonUpstream(t *testing.T) {
	priv, _ := genX25519()
	wp, _ := wgKeyPair()
	id := newUUID()
	c := &NodeConf{LinkPort: 31000, ProbePort: 15555, APIPort: 31001, PsiUpPort: 41002,
		Link: &LinkConfig{Transport: "reality", UUID: id, RealityPriv: priv, ShortID: "abcd", SNI: "www.microsoft.com",
			Paths: []LinkPath{{"v6", derivedUUID(id, "v6")}, {"cf-DE", derivedUUID(id, "cf-DE")}}, Countries: []string{"DE"}},
		Warp: &WarpAccount{PrivateKey: wp, PeerPublic: warpPeerPub, AddrV4: "172.16.0.2", AddrV6: "2606:4700:110:8a36::1", Reserved: []int{1, 2, 3}, Endpoint: warpEndpointV6},
		Cfon: map[string]*CfonInst{"DE": {Port: 41000, HTTPPort: 41001}}}
	cfg := BuildNodeConfig(c)
	b := mustJSON(cfg)
	keepConfig(t, "node-v022-psiphon.json", b)
	var up M
	for _, in := range cfg["inbounds"].([]M) {
		if in["tag"] == "psiphon-up" {
			up = in
		}
	}
	if up == nil || up["listen"] != "127.0.0.1" || up["port"] != 41002 || up["protocol"] != "socks" {
		t.Fatalf("psiphon-up inbound: %v", up)
	}
	rules := cfg["routing"].(M)["rules"].([]M)
	if !reflect.DeepEqual(rules[0]["inboundTag"], []string{"psiphon-up"}) || rules[0]["outboundTag"] != "warp" {
		t.Fatalf("first rule must send psiphon-up into WARP: %v", rules[0])
	}
	// the country path still goes to the Psiphon SOCKS port, UDP 443 blocked
	s := string(b)
	for _, want := range []string{`"cfon-DE"`, `"port": 41000`, `"port": "443"`} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %s", want)
		}
	}
	if bin := os.Getenv("SIXRAY_TEST_XRAY"); bin != "" {
		if err := testXrayConfig(bin, b); err != nil {
			t.Fatal(err)
		}
	}
	// no WARP account yet: Psiphon's way out is blocked, never direct
	c.Warp = nil
	rules = BuildNodeConfig(c)["routing"].(M)["rules"].([]M)
	if rules[0]["outboundTag"] != "block" {
		t.Fatalf("without WARP: %v", rules[0])
	}
	// no countries: no upstream inbound
	c.Cfon = nil
	if strings.Contains(string(mustJSON(BuildNodeConfig(c))), "psiphon-up") {
		t.Fatal("psiphon-up without countries")
	}
}

func TestCfonAllocatePorts(t *testing.T) {
	c := &NodeConf{APIPort: 1, LinkPort: 2, ProbePort: 3, Cfon: map[string]*CfonInst{"DE": {Port: 45555}}} // 0.2.1 node.json
	cfonAllocate(c, []string{"DE", "US"})
	if c.PsiUpPort == 0 || c.Cfon["DE"].Port != 45555 || c.Cfon["DE"].HTTPPort == 0 || c.Cfon["US"].HTTPPort == 0 {
		t.Fatalf("%+v %+v %+v", c, c.Cfon["DE"], c.Cfon["US"])
	}
	seen := map[int]bool{c.PsiUpPort: true}
	for _, in := range c.Cfon {
		for _, p := range []int{in.Port, in.HTTPPort} {
			if seen[p] {
				t.Fatalf("port %d used twice", p)
			}
			seen[p] = true
		}
	}
	up := c.PsiUpPort
	cfonAllocate(c, []string{"US"})
	if c.PsiUpPort != up || c.Cfon["DE"] != nil {
		t.Fatal("upstream port must stay, DE must go")
	}
}

func TestPsiphonUnitAndEnv(t *testing.T) {
	u := psiUnitText("/usr/local/bin/sixray")
	for _, want := range []string{"ExecStart=/usr/local/bin/sixray psiphon run --country %i --dir /etc/sixray-node/psiphon/%i --socks ${PSI_SOCKS} --http ${PSI_HTTP} --upstream ${PSI_UPSTREAM}",
		"EnvironmentFile=/etc/sixray-node/psiphon/%i.env", "ReadWritePaths=/etc/sixray-node/psiphon/%i", "Restart=always"} {
		if !strings.Contains(u, want) {
			t.Errorf("unit missing %q", want)
		}
	}
	e := psiEnv(&CfonInst{Port: 41000, HTTPPort: 41001}, 41002)
	if e != "PSI_SOCKS=41000\nPSI_HTTP=41001\nPSI_UPSTREAM=socks5://127.0.0.1:41002\nPSI_AGENT="+version+"\n" {
		t.Fatalf("%q", e)
	}
}

// The tunnel-core config must commit (validates IDs, keys, ports) without
// touching the network.
func TestPsiphonConfigCommits(t *testing.T) {
	d := t.TempDir()
	cfg := psiphonConfig("de", d, 41000, 41001, "socks5://127.0.0.1:41002")
	if err := cfg.Commit(false); err != nil {
		t.Fatal(err)
	}
	if cfg.EgressRegion != "DE" || cfg.UpstreamProxyURL != "socks5://127.0.0.1:41002" || cfg.PropagationChannelId != psiPropagationChannel ||
		cfg.SponsorId != psiSponsor || cfg.LocalSocksProxyPort != 41000 || cfg.LocalHttpProxyPort != 41001 || *cfg.EstablishTunnelTimeoutSeconds != 0 {
		t.Fatalf("%+v", cfg)
	}
	if c2 := psiphonConfig("US", d, 1, 0, "socks5://127.0.0.1:2"); !c2.DisableLocalHTTPProxy {
		t.Fatal("http 0 must disable the HTTP proxy")
	}
}

func TestCfonExplain(t *testing.T) {
	refused := errors.New("proxyconnect tcp: dial tcp 127.0.0.1:41000: connect: connection refused")
	cases := []struct {
		active bool
		ps     *PsiStatus
		warp   bool
		phase  string
		has    string
	}{
		{false, nil, true, "down", "not running"},
		{true, nil, true, "starting", "starting"},
		{true, &PsiStatus{State: "connecting", Message: "x"}, true, "connecting", "Psiphon connecting"},
		{true, &PsiStatus{State: "connecting", Regions: []string{"US", "NL"}}, true, "connecting", "no Psiphon server in DE"},
		{true, &PsiStatus{State: "connecting"}, false, "connecting", "WARP on this node is down"},
		{true, &PsiStatus{State: "connected"}, true, "error", "local port does not answer"},
		{true, &PsiStatus{State: "error", Message: "port 41000 is already in use"}, true, "error", "already in use"},
	}
	for i, c := range cases {
		ph, m := cfonExplain("DE", c.active, c.ps, refused, c.warp, "")
		if ph != c.phase || !strings.Contains(m, c.has) || (strings.Contains(m, "connection refused")) {
			t.Errorf("case %d: %s %q", i, ph, m)
		}
	}
}

func TestPsiNoticeText(t *testing.T) {
	if s := psiNoticeText("Tunnels", map[string]any{"count": 1.0}); s != "tunnels: 1" {
		t.Fatal(s)
	}
	if s := psiNoticeText("ConnectedServerRegion", map[string]any{"serverRegion": "DE"}); !strings.Contains(s, "DE") {
		t.Fatal(s)
	}
	if psiNoticeText("Info", map[string]any{"message": "chatty"}) != "" {
		t.Fatal("Info notices must be dropped")
	}
}

// cfonMigrate removes 0.2.0/0.2.1 warp-plus leftovers (test mode: files only).
func TestCfonMigrate(t *testing.T) {
	d := t.TempDir()
	t.Setenv("SIXRAY_NODE_DIR", d)
	_ = os.MkdirAll(filepath.Join(d, "cfon", "DE", "primary"), 0o700)
	_ = os.WriteFile(filepath.Join(d, "cfon", "DE.env"), []byte("CFON_PORT=1\n"), 0o600)
	cfonMigrate()
	if _, err := os.Stat(filepath.Join(d, "cfon")); err == nil {
		t.Fatal("old cfon dir left behind")
	}
	cfonMigrate() // nothing to do, no error
}

func TestCleanPsiMsg(t *testing.T) {
	in := `failed to fetch common remote server list: psiphon.(*Controller).remoteServerListFetcher#604: psiphon.FetchCommonRemoteServerList#80: failed to download common remote server list: psiphon.FetchCommonRemoteServerList#80: psiphon.downloadRemoteServerListFile#504: psiphon.ResumeDownload#814: Get "[redacted]": proxyconnect tcp: dial tcp 127.0.0.1:21099: connect: connection refused`
	got := cleanPsiMsg(in)
	if strings.Contains(got, "#") || !strings.Contains(got, "connection refused") || strings.Count(got, "failed to download common remote server list") != 1 {
		t.Fatal(got)
	}
}
