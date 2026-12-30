package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestRouteChoices(t *testing.T) {
	st := cdnState(t)
	cdn, r := st.Inbounds[0], st.Inbounds[1]
	n := st.Nodes[0]
	// Iran: reality inbound with YouTube via WARP goes in with user "g"
	r.GoogleWarp = true
	b, _ := json.Marshal(BuildIranConfig(st))
	s := string(b)
	if !strings.Contains(s, `"inboundTag":["in-r1"],"outboundTag":"`+nodeOutboundTag("n1", pathG)+`"`) || !strings.Contains(s, nodePathUUID(n, pathG)) {
		t.Fatalf("iran g path: %s", s)
	}
	r.GoogleWarp, r.Egress = false, egressWarpAll
	b, _ = json.Marshal(BuildIranConfig(st))
	if !strings.Contains(string(b), `"outboundTag":"`+nodeOutboundTag("n1", pathW4)+`"`) {
		t.Fatal("iran w4 path")
	}
	r.Egress, r.GoogleWarp = egressV6, true
	b, _ = json.Marshal(BuildIranConfig(st))
	if !strings.Contains(string(b), `"outboundTag":"`+nodeOutboundTag("n1", pathV6G)+`"`) {
		t.Fatal("iran v6g path")
	}
	// node: link users and rules
	cdn.GoogleWarp = true
	l := linkConfigOf(n)
	l.Inbounds = cdnInboundsFor(st, n)
	nc := &NodeConf{LinkPort: 32000, Warp: &WarpAccount{PrivateKey: "k", PeerPublic: "p", AddrV4: "172.16.0.2", Endpoint: "[2606::2]:2408"}, Link: &l}
	b, _ = json.Marshal(BuildNodeConfig(nc))
	s = string(b)
	for _, want := range []string{
		`"email":"w4"`, `"email":"g"`, `"email":"v6g"`,
		`"domain":["domain:youtube.com"`,
		`"outboundTag":"warp","type":"field","user":["w4"]`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("node config misses %s: %s", want, s)
		}
	}
	if !strings.Contains(s, `"domain":["domain:youtube.com","domain:youtu.be","domain:googlevideo.com","domain:ytimg.com","domain:ggpht.com","domain:youtube-nocookie.com","domain:youtubei.googleapis.com","domain:google.com","domain:googleapis.com","domain:gstatic.com","domain:googleusercontent.com"],"inboundTag":["cdn-in-c1"],"outboundTag":"warp"`) {
		t.Errorf("cdn google rule: %s", s)
	}
	if strings.Contains(s, `{"inboundTag":["cdn-in-c1"],"outboundTag":"warp","type":"field"}`) {
		t.Errorf("cdn inbound sends everything to WARP: %s", s)
	}
	// CDN everything via WARP
	cdn.Egress = egressWarpAll
	l.Inbounds = cdnInboundsFor(st, n)
	b, _ = json.Marshal(BuildNodeConfig(nc))
	s = string(b)
	if !strings.Contains(s, `{"inboundTag":["cdn-in-c1"],"outboundTag":"warp","type":"field"}`) {
		t.Errorf("cdn warpall: %s", s)
	}
	// no WARP account: no google rule (blocking Google would be worse)
	nc.Warp = nil
	b, _ = json.Marshal(BuildNodeConfig(nc))
	if strings.Contains(string(b), "domain:youtube.com") {
		t.Error("google rule without WARP")
	}
	if !nodeHasRoute(st, n) || normEgress("x") != egressWarp {
		t.Error("helpers")
	}
}

func TestSelfPath(t *testing.T) {
	if p := selfPath(); p == "" || !strings.HasPrefix(p, "/") {
		t.Fatalf("selfPath %q", p)
	}
}
