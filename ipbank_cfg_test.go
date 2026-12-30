package main

import (
	"encoding/json"
	"testing"
	"time"
)

func TestIBCfgClean(t *testing.T) {
	c := cleanCfg(&IBCfg{Mode: "Packet-Up", ALPN: "h2", FP: "Firefox", Xmux: "16-32", Frag: &IBFrag{"tlshello", "10-20", "10-20"}}, "xhttp")
	if c == nil || c.Mode != "packet-up" || c.FP != "firefox" || c.Xmux != "16-32" || c.Frag == nil {
		t.Fatalf("%+v", c)
	}
	c = cleanCfg(&IBCfg{Mode: "gun", Xmux: "4", FP: "evil<script>", Frag: &IBFrag{"x;rm", "1", "1"}}, "grpc")
	if c == nil || c.Mode != "gun" || c.Xmux != "" || c.FP != "" || c.Frag != nil {
		t.Fatalf("grpc %+v", c)
	}
	if cleanCfg(&IBCfg{Mode: "packet-up"}, "ws") != nil {
		t.Fatal("ws has no mode")
	}
	if cleanHost("a.b.com") != "a.b.com" || cleanHost("x y") != "" || cleanNet("XHTTP") != "xhttp" || cleanNet("quic") != "" {
		t.Fatal("net/host")
	}
}

func TestIBCfgStoredAndSuggested(t *testing.T) {
	b := &IPBank{}
	now := time.Now().Unix()
	fx := &IBCfg{Mode: "packet-up", FP: "firefox", ALPN: "h2", Xmux: "16-32"}
	ch := &IBCfg{Mode: "auto", FP: "chrome", ALPN: "h2"}
	u := &IBUpload{Net: "xhttp", Host: "cdn.example.com", Results: []IBResult{
		{IP: "104.16.1.1", Port: 2053, Mbps: 20, PingMs: 200, OK: true, Cfg: fx},
		{IP: "104.16.1.2", Port: 2053, Mbps: 15, PingMs: 200, OK: true, Cfg: fx},
		{IP: "104.16.1.3", Port: 2053, Mbps: 10, PingMs: 200, OK: true, Cfg: ch},
		{IP: "104.16.1.4", Port: 2053, OK: false, Cfg: fx},
	}}
	if _, err := b.addResults("c1", true, "mci", u, now); err != nil {
		t.Fatal(err)
	}
	e := b.entry(ibKey("mci", "104.16.1.1", 2053))
	c, n, h := e.bestCfg(now, "", "")
	if c == nil || c.FP != "firefox" || n != "xhttp" || h != "cdn.example.com" {
		t.Fatalf("best %+v %s %s", c, n, h)
	}
	s := b.Suggest("mci", now)
	if len(s) != 1 || s[0].IPs != 3 || s[0].Cfg.FP != "firefox" || s[0].Agree.FP != 2 || s[0].Cfg.Mode != "packet-up" || s[0].Cfg.Xmux != "16-32" {
		j, _ := json.Marshal(s)
		t.Fatalf("suggest %s", j)
	}
	// a pending IP of a new contributor does not vote
	b.addResults("c2", false, "irancell", &IBUpload{Net: "xhttp", Results: []IBResult{{IP: "104.16.2.1", Port: 443, Mbps: 9, OK: true, Cfg: ch}}}, now)
	if s := b.Suggest("irancell", now); len(s) != 0 {
		t.Fatalf("pending voted: %+v", s)
	}
	// a suspicious run's settings do not count
	b2 := &IPBank{}
	b2.addResults("c1", true, "tci", &IBUpload{Scanned: 100, Passed: 90, Net: "xhttp", Results: []IBResult{{IP: "104.16.3.1", Port: 443, Mbps: 9, OK: true, Cfg: ch}}}, now)
	if s := b2.Suggest("tci", now); len(s) != 0 {
		t.Fatalf("suspicious voted: %+v", s)
	}
	// old uploads without settings still work
	b3 := &IPBank{}
	var u3 IBUpload
	json.Unmarshal([]byte(`{"v":1,"op":"mci","results":[{"ip":"104.16.4.1","port":443,"mbps":5,"pingMs":100,"ok":true}]}`), &u3)
	if _, err := b3.addResults("c1", true, "mci", &u3, now); err != nil || len(b3.Suggest("", now)) != 0 {
		t.Fatal("old upload", err)
	}
}
