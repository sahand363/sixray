package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestParseCPUAndMem(t *testing.T) {
	b1, t1, ok := parseCPULine([]byte("cpu  100 0 100 700 100 0 0 0 0 0\ncpu0 1 2 3\n"))
	if !ok || b1 != 200 || t1 != 1000 {
		t.Fatalf("cpu1 %v %v %v", b1, t1, ok)
	}
	b2, t2, _ := parseCPULine([]byte("cpu  150 0 150 750 150 0 0 0 0 0\n"))
	if p := cpuPercent(b1, t1, b2, t2); p != 50 {
		t.Fatalf("cpu%% %v", p)
	}
	m, ok := parseMeminfo([]byte("MemTotal: 1000 kB\nMemFree: 100 kB\nMemAvailable: 400 kB\nSwapTotal: 200 kB\nSwapFree: 50 kB\n"))
	if !ok || m.Total != 1000*1024 || m.Used != 600*1024 || m.SwapTotal != 200*1024 || m.SwapUsed != 150*1024 {
		t.Fatalf("mem %+v", m)
	}
}

func TestParseNetDev(t *testing.T) {
	in := `Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 9999 1 0 0 0 0 0 0 9999 1 0 0 0 0 0 0
  eth0: 1000 1 0 0 0 0 0 0 2000 1 0 0 0 0 0 0
  ens4: 10 1 0 0 0 0 0 0 20 1 0 0 0 0 0 0
docker0: 5000 1 0 0 0 0 0 0 5000 1 0 0 0 0 0 0
  wgcf: 5000 1 0 0 0 0 0 0 5000 1 0 0 0 0 0 0
`
	rx, tx, ok := parseNetDevWith([]byte(in), nil)
	if !ok || rx != 1010 || tx != 2020 {
		t.Fatalf("net %v %v %v", rx, tx, ok)
	}
	// 0.4.1: with the NICs known, a tunnel with any name is left out
	in2 := in + "6to4tun_IR: 300 1 0 0 0 0 0 0 400 1 0 0 0 0 0 0\n he-ipv6: 7 1 0 0 0 0 0 0 7 1 0 0 0 0 0 0\n"
	if rx, tx, _ := parseNetDevWith([]byte(in2), nil); rx != 1317 || tx != 2427 {
		t.Fatalf("name filter only: %v %v", rx, tx)
	}
	if rx, tx, _ := parseNetDevWith([]byte(in2), map[string]bool{"eth0": true, "ens4": true}); rx != 1010 || tx != 2020 {
		t.Fatalf("physical only: %v %v", rx, tx)
	}
}

func TestUsageLog(t *testing.T) {
	u := openUsageLog(t.TempDir())
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.Local)
	u.add(now, 100, 10)
	u.add(now, 50, 5)
	u.add(now.AddDate(0, 0, -1), 1, 1)
	u.add(now, -5, 0)
	v := u.daily("", 7, now)
	if v["rx"].(uint64) != 151 || v["tx"].(uint64) != 16 {
		t.Fatalf("usage %v", v)
	}
	if b, err := os.ReadFile(u.file); err != nil || len(b) == 0 {
		t.Fatalf("usage file not written: %v", err)
	}
}

func TestDailyTotals(t *testing.T) {
	s := &sysSampler{file: filepath.Join(t.TempDir(), "d.json"), days: map[string]*dayTotal{}}
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.Local)
	s.days["2026-12-23"] = &dayTotal{Rx: 5, Tx: 7}
	s.days["2026-12-01"] = &dayTotal{Rx: 1, Tx: 1}
	w := s.daily("", 7, now)
	var wj struct{ Days []any }
	b, _ := json.Marshal(w)
	if json.Unmarshal(b, &wj) != nil || len(wj.Days) != 7 {
		t.Fatalf("7 days: %s", b)
	}
	if w["rx"].(uint64) != 5 || w["tx"].(uint64) != 7 {
		t.Fatalf("week sums %v %v", w["rx"], w["tx"])
	}
	m := s.daily("2026-12", 0, now)
	if m["rx"].(uint64) != 6 || m["month"] != "2026-12" {
		t.Fatalf("month %v %v", m["rx"], m["month"])
	}
	s.dirty = true
	s.save(true)
	s2 := &sysSampler{file: s.file, days: map[string]*dayTotal{}}
	s2.load()
	if s2.days["2026-12-23"] == nil || s2.days["2026-12-23"].Tx != 7 {
		t.Fatalf("reload %+v", s2.days)
	}
}

func TestServerEndpoint(t *testing.T) {
	a := &App{dir: t.TempDir()}
	rec := httptest.NewRecorder()
	a.handleServer(rec, httptest.NewRequest(http.MethodGet, "/api/server", nil))
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"points", "cores", "uptime", "load", "disk", "diskT", "memT", "tcp"} {
		if _, ok := out[k]; !ok {
			t.Errorf("missing %s in %v", k, out)
		}
	}
	rec = httptest.NewRecorder()
	a.handleDaily(rec, httptest.NewRequest(http.MethodGet, "/api/traffic/daily?days=7", nil))
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || len(out["days"].([]any)) != 7 {
		t.Fatalf("daily %v %v", err, out)
	}
}
