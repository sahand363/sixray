package main

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestLiveIranToAgent: the Iran panel pushes countries to a real node
// agent API on [::1] (TLS, pinned cert): the link config gets its paths,
// the countries get their Psiphon ports and env files, the node's Xray gets
// the psiphon-up inbound, and unticking removes it all. Needs
// SIXRAY_LIVE_XRAY.
func TestLiveIranToAgent(t *testing.T) {
	bin := os.Getenv("SIXRAY_LIVE_XRAY")
	if bin == "" {
		t.Skip("set SIXRAY_LIVE_XRAY")
	}
	nd := t.TempDir()
	t.Setenv("SIXRAY_NODE_DIR", nd)
	fp, err := ensureAgentCert()
	if err != nil {
		t.Fatal(err)
	}
	apiPort := freePort(20000, 30000, nil)
	linkPort := freePort(30000, 31000, nil)
	wp, _ := wgKeyPair()
	nc := &NodeConf{Token: "tok123", APIPort: apiPort, LinkPort: linkPort, ProbePort: freePort(31000, 32000, nil), CertFP: fp, XrayBin: bin,
		Warp: &WarpAccount{PrivateKey: wp, PeerPublic: warpPeerPub, AddrV4: "172.16.0.2", Reserved: []int{0, 0, 0}, Endpoint: warpEndpointV6}}
	if err := saveNodeConf(nc); err != nil {
		t.Fatal(err)
	}
	ag := &nodeAgent{conf: nc, cfon: map[string]CfonStatus{}}
	cert, err := tls.LoadX509KeyPair(nodePath("agent.crt"), nodePath("agent.key"))
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp6", fmt.Sprintf("[::1]:%d", apiPort))
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: ag.routes(), TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}}}
	go srv.ServeTLS(ln, "", "")
	defer srv.Close()

	app, err := NewApp(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	n := &Node{ID: "n1", Name: "test", IPv6: "::1", APIPort: apiPort, APIFP: fp, LinkPort: linkPort, State: "ready", Countries: []string{"DE"}}
	newNodeLink(n)
	n.APIToken = "tok123"
	_ = app.store.Update(func(st *State) error { st.Nodes = append(st.Nodes, n); return nil })

	if err := app.pushNode("n1"); err != nil {
		t.Fatal(err)
	}
	st, _ := app.store.Get()
	got := st.Node("n1")
	if got.Agent == nil || got.Agent.Version != version {
		t.Fatalf("agent %+v", got.Agent)
	}
	if !slices.Contains(got.Agent.Paths, "v6") || !slices.Contains(got.Agent.Paths, "cf-DE") {
		t.Fatalf("paths %v", got.Agent.Paths)
	}
	c, _ := loadNodeConf()
	if c.Cfon["DE"] == nil || c.Cfon["DE"].Port == 0 || c.Cfon["DE"].HTTPPort == 0 || c.PsiUpPort == 0 || len(c.Link.Paths) != 2 {
		t.Fatalf("node conf %+v", c)
	}
	time.Sleep(300 * time.Millisecond) // reconcile runs in the background
	env, _ := os.ReadFile(nodePath("psiphon/DE.env"))
	if !strings.Contains(string(env), fmt.Sprintf("PSI_UPSTREAM=socks5://127.0.0.1:%d", c.PsiUpPort)) {
		t.Fatalf("env %q", env)
	}
	xj, _ := os.ReadFile(nodePath("xray.json"))
	if !strings.Contains(string(xj), `"psiphon-up"`) {
		t.Fatal("node xray has no psiphon-up inbound")
	}
	// untick removes the country
	_ = app.store.Update(func(st *State) error { st.Node("n1").Countries = nil; return nil })
	if err := app.pushNode("n1"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(500 * time.Millisecond)
	c, _ = loadNodeConf()
	if len(c.Cfon) != 0 {
		t.Fatalf("country not removed: %+v", c.Cfon)
	}
	if _, err := os.Stat(cfonDir("DE")); err == nil {
		t.Fatal("country dir left behind")
	}
	t.Logf("node log:\n%s", got.Log)
}
