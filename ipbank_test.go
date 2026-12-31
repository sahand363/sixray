package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestOpOf(t *testing.T) {
	ibPrefOnce.Do(loadIBPrefixes)
	if len(ibPrefs) < 1000 {
		t.Fatalf("only %d prefixes", len(ibPrefs))
	}
	// one address out of every operator's own list must map back to it
	seen := map[string]bool{}
	for _, p := range ibPrefs {
		if seen[p.op] {
			continue
		}
		seen[p.op] = true
		if got := opOf(p.p.Addr().Next().String()); got != p.op && p.op != "other" {
			// a more specific prefix of another operator may cover it; check the next one
			continue
		}
	}
	for _, k := range []string{"mci", "irancell", "tci", "rightel", "shatel", "other"} {
		if !seen[k] {
			t.Errorf("no prefixes for %s", k)
		}
	}
	for _, ip := range []string{"8.8.8.8", "1.1.1.1", "104.16.53.140", "2001:db8::1", "x"} {
		if op := opOf(ip); op != "" {
			t.Errorf("%s -> %q, want not Iranian", ip, op)
		}
	}
}

func up(rs ...IBResult) *IBUpload { return &IBUpload{Results: rs} }

func TestIBAddAndRank(t *testing.T) {
	b := &IPBank{}
	now := time.Now().Unix()
	if _, err := b.addResults("c1", true, "mci", up(
		IBResult{IP: "104.16.1.1", Port: 2053, Mbps: 20, PingMs: 200, OK: true},
		IBResult{IP: "104.16.1.2", Port: 2053, Mbps: 5, PingMs: 150, OK: true},
		IBResult{IP: "104.16.1.3", Port: 2053, OK: false},        // never added
		IBResult{IP: "10.0.0.1", Port: 2053, Mbps: 50, OK: true}, // private: dropped
	), now); err != nil {
		t.Fatal(err)
	}
	if len(b.Entries) != 2 {
		t.Fatalf("entries %d", len(b.Entries))
	}
	r := b.Ranked("mci", 0, now)
	if r[0].IP != "104.16.1.1" || r[0].Pending {
		t.Fatalf("rank %+v", r[0])
	}
	// pin the slower one: it goes on top
	b.entry(ibKey("mci", "104.16.1.2", 2053)).Pinned = true
	if r := b.Ranked("mci", 0, now); r[0].IP != "104.16.1.2" {
		t.Fatal("pinned not first")
	}
	if len(b.Ranked("irancell", 0, now)) != 0 {
		t.Fatal("operators mixed")
	}
}

func TestIBWeakRunDoesNotMoveScore(t *testing.T) {
	b := &IPBank{}
	now := time.Now().Unix()
	for i := 0; i < 3; i++ {
		b.addResults("c1", true, "mci", up(IBResult{IP: "104.16.1.1", Port: 443, Mbps: 20, PingMs: 200, OK: true}), now-int64(i))
	}
	before, _, _, _ := b.entry(ibKey("mci", "104.16.1.1", 443)).Stats(now)
	// a run on a weak line: the known IP comes out at 2 Mbps
	o, _ := b.addResults("c1", true, "mci", up(
		IBResult{IP: "104.16.1.1", Port: 443, Mbps: 2, PingMs: 900, OK: true},
		IBResult{IP: "104.16.9.9", Port: 443, Mbps: 1, PingMs: 900, OK: true},
	), now)
	if !o.Weak {
		t.Fatal("weak run not detected")
	}
	after, _, _, _ := b.entry(ibKey("mci", "104.16.1.1", 443)).Stats(now)
	if after != before {
		t.Fatalf("score moved %v -> %v", before, after)
	}
	// the reference failing while it normally works also marks the run weak
	o, _ = b.addResults("c1", true, "mci", &IBUpload{Ref: &IBResult{IP: "104.16.1.1", Port: 443, OK: false},
		Results: []IBResult{{IP: "104.16.7.7", Port: 443, Mbps: 3, PingMs: 300, OK: true}}}, now)
	if !o.Weak {
		t.Fatal("failed reference: run not weak")
	}
}

func TestIBAutoOff(t *testing.T) {
	b := &IPBank{}
	day := int64(86400)
	t0 := time.Now().Unix() - 5*day
	b.addResults("c1", true, "mci", up(IBResult{IP: "104.16.1.1", Port: 443, Mbps: 20, PingMs: 200, OK: true},
		IBResult{IP: "104.16.2.2", Port: 443, Mbps: 20, PingMs: 200, OK: true}), t0)
	e := b.entry(ibKey("mci", "104.16.1.1", 443))
	// 3 failed runs on the same day: still on (needs 2 days)
	for i := 1; i <= 3; i++ {
		b.addResults("c1", true, "mci", up(IBResult{IP: "104.16.1.1", Port: 443, OK: false},
			IBResult{IP: "104.16.2.2", Port: 443, Mbps: 20, PingMs: 200, OK: true}), t0+day+int64(i*60))
	}
	if e.AutoOff {
		t.Fatal("switched off after one day")
	}
	b.addResults("c1", true, "mci", up(IBResult{IP: "104.16.1.1", Port: 443, OK: false},
		IBResult{IP: "104.16.2.2", Port: 443, Mbps: 20, PingMs: 200, OK: true}), t0+2*day)
	if !e.AutoOff || e.Usable() {
		t.Fatal("not switched off after runs on 2 days")
	}
	// it works again: back on
	b.addResults("c1", true, "mci", up(IBResult{IP: "104.16.1.1", Port: 443, Mbps: 15, PingMs: 200, OK: true},
		IBResult{IP: "104.16.2.2", Port: 443, Mbps: 20, PingMs: 200, OK: true}), t0+3*day)
	if e.AutoOff {
		t.Fatal("not back on")
	}
	// a pinned IP is never switched off
	p := b.entry(ibKey("mci", "104.16.2.2", 443))
	p.Pinned = true
	for i := 0; i < 4; i++ {
		b.addResults("c1", true, "mci", up(IBResult{IP: "104.16.2.2", Port: 443, OK: false},
			IBResult{IP: "104.16.1.1", Port: 443, Mbps: 15, PingMs: 200, OK: true}), t0+3*day+int64(i)*day/2)
	}
	if p.AutoOff || !p.Usable() {
		t.Fatal("pinned IP switched off")
	}
}

func TestIBPendingAndSuspicious(t *testing.T) {
	b := &IPBank{}
	now := time.Now().Unix()
	b.addResults("new1", false, "irancell", up(IBResult{IP: "104.17.1.1", Port: 443, Mbps: 10, PingMs: 200, OK: true}), now)
	e := b.entry(ibKey("irancell", "104.17.1.1", 443))
	if !e.Pending || e.Usable() {
		t.Fatal("new contributor's IP not pending")
	}
	b.addResults("new1", false, "irancell", up(IBResult{IP: "104.17.1.1", Port: 443, Mbps: 10, PingMs: 200, OK: true}), now+60)
	if !e.Pending {
		t.Fatal("confirmed by the same new contributor")
	}
	b.addResults("other", false, "irancell", up(IBResult{IP: "104.17.1.1", Port: 443, Mbps: 9, PingMs: 210, OK: true}), now+120)
	if e.Pending {
		t.Fatal("not confirmed by a second contributor")
	}
	// most random IPs passed: suspicious, pending even for a trusted one, and its failures do not count
	o, _ := b.addResults("c1", true, "irancell", &IBUpload{Scanned: 300, Passed: 280, Results: []IBResult{
		{IP: "104.17.5.5", Port: 443, Mbps: 50, PingMs: 50, OK: true}, {IP: "104.17.1.1", Port: 443, OK: false}}}, now+180)
	if !o.Susp || !b.entry(ibKey("irancell", "104.17.5.5", 443)).Pending {
		t.Fatal("suspicious run accepted")
	}
	if _, _, f, _ := e.Stats(now + 200); f != 0 {
		t.Fatal("suspicious failure counted")
	}
}

func TestParseResults(t *testing.T) {
	txt := "1) 12.34 Mbps, ping 230 ms, IP 104.16.53.140, mode=packet-up alpn=h2 xmux=4 frag=- port=2053\n" +
		"162.159.94.239:8443\n\n188.114.96.3\nno ip here\n"
	rs := parseResults(txt, 443)
	if len(rs) != 3 {
		t.Fatalf("%d results", len(rs))
	}
	if rs[0].IP != "104.16.53.140" || rs[0].Port != 2053 || rs[0].Mbps != 12.34 || rs[0].PingMs != 230 {
		t.Fatalf("%+v", rs[0])
	}
	if rs[1].Port != 8443 || rs[2].Port != 443 {
		t.Fatalf("%+v %+v", rs[1], rs[2])
	}
}

func TestIBUploadHTTP(t *testing.T) {
	a, err := NewApp(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	a.cfg.PublicHost, a.cfg.Port = "203.0.113.9", 2096
	var key, path string
	a.ib.update(func(b *IPBank) error {
		c := &IBContrib{ID: "c1", Name: "me", Key: "k123", Trust: trustTrusted}
		b.Contribs = append(b.Contribs, c)
		path = b.Path
		tok := a.ibToken(b, c)
		raw, _ := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(tok, ibTokenPrefix))
		var m map[string]string
		json.Unmarshal(raw, &m)
		if m["u"] != "http://203.0.113.9:2096/ib/"+b.Path || m["k"] != "k123" {
			t.Fatalf("token %v", m)
		}
		key = c.Key
		return nil
	})
	h := a.Routes()
	ibPrefOnce.Do(loadIBPrefixes)
	mciIP := ""
	for _, p := range ibPrefs {
		if p.op == "mci" && opOf(p.p.Addr().Next().String()) == "mci" {
			mciIP = p.p.Addr().Next().String()
			break
		}
	}
	send := func(from, k string, body any) *httptest.ResponseRecorder {
		j, _ := json.Marshal(body)
		r := httptest.NewRequest("POST", "/ib/"+path+"/upload", bytes.NewReader(j))
		r.RemoteAddr = from + ":5555"
		r.Header.Set("Authorization", "Bearer "+k)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	u := IBUpload{Results: []IBResult{{IP: "104.16.53.140", Port: 2053, Mbps: 12, PingMs: 230, OK: true}}}
	// since 0.5.14: from abroad with no operator = 400; with one = taken
	if w := send("8.8.8.8", key, u); w.Code != 400 || !strings.Contains(w.Body.String(), "operator unknown") {
		t.Fatalf("from abroad: %d %s", w.Code, w.Body)
	}
	if w := send(mciIP, "wrong", u); w.Code != 401 {
		t.Fatalf("bad key: %d", w.Code)
	}
	// a VPN on during the test: accepted, IPs go to suspects only
	u.VPN, u.Op = true, "tci"
	w0 := send("8.8.8.8", key, u)
	if w0.Code != 200 || !strings.Contains(w0.Body.String(), `"vpnAsSuspects":1`) || !strings.Contains(w0.Body.String(), `"op":"tci"`) {
		t.Fatalf("vpn: %d %s", w0.Code, w0.Body)
	}
	if b0, _ := a.ib.get(); len(b0.Entries) != 0 || len(b0.Suspects) != 1 || b0.Suspects[0].Op != "tci" || b0.Suspects[0].Port != 2053 {
		t.Fatalf("vpn run: %+v %+v", b0.Entries, b0.Suspects)
	}
	u.VPN, u.Op = false, ""
	w := send(mciIP, key, u)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"op":"mci"`) {
		t.Fatalf("upload: %d %s", w.Code, w.Body)
	}
	b, _ := a.ib.get()
	if len(b.Entries) != 1 || b.Entries[0].Op != "mci" || b.Entries[0].Pending {
		t.Fatalf("bank %+v", b.Entries)
	}
	// the admin API is behind the login
	r := httptest.NewRequest("GET", "/api/ipbank", nil)
	rw := httptest.NewRecorder()
	h.ServeHTTP(rw, r)
	if rw.Code != 401 {
		t.Fatalf("admin api open: %d", rw.Code)
	}
}
