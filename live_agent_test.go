package main

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"os"
	"slices"
	"testing"
	"time"
)

// TestLiveIranToAgent: the Iran panel pushes countries to a real node
// agent API on [::1] (TLS, pinned cert): warp-plus is uploaded (checksum
// and `warp-plus version` checked on the node), the link config gets its
// paths, ports are given to the countries. Needs SIXRAY_LIVE_XRAY and
// SIXRAY_WARPPLUS_URL (a local warp-plus zip for this machine's arch).
func TestLiveIranToAgent(t *testing.T) {
	bin := os.Getenv("SIXRAY_LIVE_XRAY")
	if bin == "" || os.Getenv("SIXRAY_WARPPLUS_URL") == "" {
		t.Skip("set SIXRAY_LIVE_XRAY and SIXRAY_WARPPLUS_URL")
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
	sum, _ := fileSHA(nodePath("warp-plus"))
	if sum == "" || got.Agent == nil || got.Agent.WarpPlus != sum {
		t.Fatalf("warp-plus not on the node (sha %q, agent %+v)", sum, got.Agent)
	}
	if !slices.Contains(got.Agent.Paths, "v6") || !slices.Contains(got.Agent.Paths, "cf-DE") {
		t.Fatalf("paths %v", got.Agent.Paths)
	}
	c, _ := loadNodeConf()
	if c.Cfon["DE"] == nil || c.Cfon["DE"].Port == 0 || len(c.Link.Paths) != 2 {
		t.Fatalf("node conf %+v", c)
	}
	// a second push does not upload warp-plus again; untick removes the country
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
