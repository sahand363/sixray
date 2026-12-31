package main

import (
	"testing"
	"time"
)

func TestParseResultsStuckNumbers(t *testing.T) {
	rs := parseResults("12\t104.19.133.33\txhttp packet-up frag tlshello,10-20,10-2018.70 Mbps210 ms\n"+
		"1) 18.70 Mbps, ping 201 ms, IP 104.18.151.55, xhttp auto\n"+
		"3\t104.25.126.143\tws\tناموفق (EOF)\n", 443)
	if len(rs) != 3 {
		t.Fatalf("%+v", rs)
	}
	if rs[0].Mbps != 0 {
		t.Errorf("stuck number read: %+v", rs[0])
	}
	if rs[1].Mbps != 18.7 || rs[1].PingMs != 201 {
		t.Errorf("sixspeed line: %+v", rs[1])
	}
	if rs[2].OK {
		t.Errorf("failed line taken as ok")
	}
}

func TestFixBadPaste(t *testing.T) {
	now := time.Now().Unix()
	b := &IPBank{}
	b.addResults("admin", true, "mci", up(
		IBResult{IP: "104.19.133.33", Port: 443, Mbps: 2018.7, OK: true},
		IBResult{IP: "104.25.126.143", Port: 443, Mbps: 209.9, OK: true},
		IBResult{IP: "104.16.1.1", Port: 443, Mbps: 12, OK: true},
	), now)
	b.addResults("c1", true, "mci", up(IBResult{IP: "104.16.9.9", Port: 443, Mbps: 300, OK: true}), now)
	b.fixBadPaste()
	if len(b.Entries) != 2 || b.entry(ibKey("mci", "104.16.1.1", 443)) == nil || b.entry(ibKey("mci", "104.16.9.9", 443)) == nil {
		t.Fatalf("%d entries", len(b.Entries))
	}
	b.addResults("admin", true, "mci", up(IBResult{IP: "104.19.133.33", Port: 443, Mbps: 500, OK: true}), now)
	b.fixBadPaste() // runs only once
	if len(b.Entries) != 3 {
		t.Fatal("ran twice")
	}
}

func TestSuspects(t *testing.T) {
	b := &IPBank{}
	day := int64(86400)
	now := time.Now().Unix() - 5*day
	o, err := b.addResults("c1", true, "mci", &IBUpload{Port: 2053, Suspects: []string{"104.16.5.1", "104.16.5.2", "10.0.0.1", "bad"}}, now)
	if err != nil || o.Suspect != 2 || len(b.Suspects) != 2 || len(b.Entries) != 0 {
		t.Fatalf("%v %+v %d", err, o, len(b.Suspects))
	}
	if b.Suspects[0].Port != 2053 {
		t.Fatal("port")
	}
	// a suspicious run adds none
	b.addResults("c1", true, "mci", &IBUpload{Scanned: 100, Passed: 90, Suspects: []string{"104.16.5.3"}, Results: []IBResult{{IP: "104.16.7.7", OK: true, Mbps: 5}}}, now)
	if len(b.Suspects) != 2 {
		t.Fatal("suspicious run added suspects")
	}
	// a working result moves it to the bank
	b.addResults("c1", true, "mci", &IBUpload{Port: 2053, Results: []IBResult{{IP: "104.16.5.1", OK: true, Mbps: 8, PingMs: 100}}}, now)
	if len(b.Suspects) != 1 || b.entry(ibKey("mci", "104.16.5.1", 2053)) == nil {
		t.Fatalf("not promoted: %d", len(b.Suspects))
	}
	// 3 failures on one day keep it, the 4th run on another day deletes it
	for i := 0; i < 3; i++ {
		b.addResults("c1", true, "mci", &IBUpload{Port: 2053, Results: []IBResult{{IP: "104.16.5.2", OK: false}, {IP: "104.16.5.1", OK: true, Mbps: 8, PingMs: 100}}}, now+int64(i))
	}
	if len(b.Suspects) != 1 || len(b.Suspects[0].Fails) != 3 {
		t.Fatalf("after 3: %d", len(b.Suspects))
	}
	b.addResults("c1", true, "mci", &IBUpload{Port: 2053, Results: []IBResult{{IP: "104.16.5.2", OK: false}, {IP: "104.16.5.1", OK: true, Mbps: 8, PingMs: 100}}}, now+2*day)
	if len(b.Suspects) != 0 {
		t.Fatal("not deleted after 4 runs on 2 days")
	}
	// a suspect already in the bank is not listed
	b.addResults("c1", true, "mci", &IBUpload{Port: 2053, Suspects: []string{"104.16.5.1"}}, now)
	if len(b.Suspects) != 0 {
		t.Fatal("bank IP listed as suspect")
	}
}
