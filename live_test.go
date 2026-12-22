package main

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestLiveNodePaths runs a real node Xray and an Iran-side Xray on ::1
// (SIXRAY_LIVE_XRAY=/path/to/xray) and checks, from the node's access log,
// where each egress path sends traffic: WARP path, IPv6-only path and a
// country path (its "warp-plus" is played by a third Xray socks server).
func TestLiveNodePaths(t *testing.T) {
	bin := os.Getenv("SIXRAY_LIVE_XRAY")
	if bin == "" {
		t.Skip("set SIXRAY_LIVE_XRAY")
	}
	dir := t.TempDir()
	hs := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "hello-from-local") })}
	hl, _ := net.Listen("tcp", "127.0.0.1:0")
	go hs.Serve(hl)
	defer hs.Close()
	webPort := hl.Addr().(*net.TCPAddr).Port

	ports := []int{}
	for i := 0; i < 7; i++ {
		ports = append(ports, freePort(20000, 30000, map[int]bool{}))
	}
	linkPort, probePort, fakePsiphon, sockWarp, sockV6, sockDE, sockUS := ports[0], ports[1], ports[2], ports[3], ports[4], ports[5], ports[6]

	n := &Node{ID: "n1", IPv6: "::1", LinkPort: linkPort, SNI: "www.microsoft.com", Transport: "reality", Countries: []string{"DE", "US"}}
	newNodeLink(n)
	lc := linkConfigOf(n)
	wp, _ := wgKeyPair()
	nc := &NodeConf{LinkPort: linkPort, ProbePort: probePort, Link: &lc,
		Warp: &WarpAccount{PrivateKey: wp, PeerPublic: warpPeerPub, AddrV4: "172.16.0.2", AddrV6: "2606:4700:110:8a36::1", Reserved: []int{0, 0, 0}, Endpoint: "[::1]:9"},
		Cfon: map[string]*CfonInst{"DE": {Port: fakePsiphon}, "US": {Port: 9}}}
	ncfg := BuildNodeConfig(nc)
	ncfg["log"] = M{"loglevel": "debug", "access": filepath.Join(dir, "access.log")}
	// fixed answers (the test box may have no IPv6 DNS): one name with A +
	// AAAA, one with A only
	ncfg["dns"] = M{"hosts": M{"dual.test": []string{"2001:db8::80", "192.0.2.80"}, "v4only.test": []string{"192.0.2.81"}},
		"servers": []string{"localhost"}, "queryStrategy": "UseIP"}
	start := func(name string, cfg M) *exec.Cmd {
		f := filepath.Join(dir, name+".json")
		_ = os.WriteFile(f, mustJSON(cfg), 0o600)
		cmd := exec.Command(bin, "run", "-config", f)
		lf, _ := os.Create(filepath.Join(dir, name+".out"))
		cmd.Stdout, cmd.Stderr = lf, lf
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		return cmd
	}
	fake := start("fake-psiphon", M{"inbounds": []M{{"listen": "127.0.0.1", "port": fakePsiphon, "protocol": "socks", "settings": M{"udp": true}}},
		"outbounds": []M{{"protocol": "freedom"}}})
	defer fake.Process.Kill()
	node := start("node", ncfg)
	defer node.Process.Kill()
	iran := start("iran", M{"log": M{"loglevel": "warning"},
		"inbounds": []M{
			{"tag": "w", "listen": "127.0.0.1", "port": sockWarp, "protocol": "socks", "settings": M{"udp": false}},
			{"tag": "6", "listen": "127.0.0.1", "port": sockV6, "protocol": "socks", "settings": M{"udp": false}},
			{"tag": "de", "listen": "127.0.0.1", "port": sockDE, "protocol": "socks", "settings": M{"udp": false}},
			{"tag": "us", "listen": "127.0.0.1", "port": sockUS, "protocol": "socks", "settings": M{"udp": false}}},
		"outbounds": []M{nodeOutbound(n, ""), nodeOutbound(n, pathV6), nodeOutbound(n, cfonPrefix+"DE"), nodeOutbound(n, cfonPrefix+"US")},
		"routing": M{"rules": []M{
			{"type": "field", "inboundTag": []string{"w"}, "outboundTag": nodeOutboundTag("n1", "")},
			{"type": "field", "inboundTag": []string{"6"}, "outboundTag": nodeOutboundTag("n1", pathV6)},
			{"type": "field", "inboundTag": []string{"de"}, "outboundTag": nodeOutboundTag("n1", cfonPrefix+"DE")},
			{"type": "field", "inboundTag": []string{"us"}, "outboundTag": nodeOutboundTag("n1", cfonPrefix+"US")}}}})
	defer iran.Process.Kill()
	time.Sleep(2 * time.Second)

	get := func(sock int, u string) string {
		pu, _ := url.Parse(fmt.Sprintf("socks5h://127.0.0.1:%d", sock))
		c := &http.Client{Timeout: 6 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(pu)}}
		resp, err := c.Get(u)
		if err != nil {
			return "ERR " + err.Error()
		}
		defer resp.Body.Close()
		b := make([]byte, 100)
		k, _ := resp.Body.Read(b)
		return string(b[:k])
	}
	local := fmt.Sprintf("http://127.0.0.1:%d/", webPort)
	// country path: TCP goes to its warp-plus SOCKS port (here: reaches the local web server)
	if got := get(sockDE, local); got != "hello-from-local" {
		t.Errorf("DE path: %q", got)
	}
	// same request on the WARP path is a private address: blocked
	if got := get(sockWarp, local); got == "hello-from-local" {
		t.Error("WARP path reached a private address")
	}
	get(sockWarp, "http://v4only.test/") // A only -> warp
	get(sockWarp, "http://dual.test/")   // A + AAAA -> direct (the 0.1.1 bug sent it to warp)
	get(sockV6, "http://v4only.test/")   // A only on the v6 path -> blocked
	get(sockV6, "http://dual.test/")     // AAAA -> direct
	get(sockUS, local)                   // US: warp-plus port 9 (down) -> fails, but routed to cfon-US
	time.Sleep(time.Second)
	b, _ := os.ReadFile(filepath.Join(dir, "access.log"))
	logs := string(b)
	t.Log(logs)
	want := []string{
		"v4only.test:80 [link -> warp] email: iran",
		"dual.test:80 [link -> direct] email: iran",
		"v4only.test:80 [link -> block] email: v6",
		"dual.test:80 [link -> direct] email: v6",
		fmt.Sprintf("127.0.0.1:%d [link -> cfon-DE] email: cf-DE", webPort),
		fmt.Sprintf("127.0.0.1:%d [link -> block] email: iran", webPort),
		fmt.Sprintf("127.0.0.1:%d [link -> cfon-US] email: cf-US", webPort),
	}
	for _, w := range want {
		if !strings.Contains(logs, w) {
			t.Errorf("access log lacks %q", w)
		}
	}
}
