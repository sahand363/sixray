package main

// Server status for the dashboard (since 0.2.3): CPU, RAM, swap, disk,
// load, uptime, network speed and totals, all read from /proc and statfs
// (no extra dependencies). A sampler takes a reading every 2 seconds and
// keeps the last 90 for the live charts; network bytes are also summed per
// day into traffic-daily.json (62 days) for the daily chart.

import (
	"bufio"
	"bytes"
	"encoding/json"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// ---------- /proc parsers ----------

// parseCPULine reads the first "cpu" line of /proc/stat: busy and total
// jiffies since boot.
func parseCPULine(b []byte) (busy, total uint64, ok bool) {
	line, _, _ := bytes.Cut(b, []byte("\n"))
	f := strings.Fields(string(line))
	if len(f) < 5 || f[0] != "cpu" {
		return 0, 0, false
	}
	// user nice system idle iowait irq softirq steal (guest is inside user)
	var idle uint64
	for i, s := range f[1:] {
		if i >= 8 {
			break
		}
		v, err := strconv.ParseUint(s, 10, 64)
		if err != nil {
			return 0, 0, false
		}
		total += v
		if i == 3 || i == 4 { // idle, iowait
			idle += v
		}
	}
	return total - idle, total, total > 0
}

// cpuPercent turns two readings into a busy share, 0..100, one decimal.
func cpuPercent(pb, pt, b, t uint64) float64 {
	if t <= pt || b < pb {
		return 0
	}
	p := float64(b-pb) / float64(t-pt) * 100
	return math.Round(math.Min(100, math.Max(0, p))*10) / 10
}

type memInfo struct {
	Used, Total, SwapUsed, SwapTotal uint64
}

// parseMeminfo: used = total - available; swap used = total - free.
func parseMeminfo(b []byte) (m memInfo, ok bool) {
	var avail, free, buf, cached, swapFree uint64
	haveAvail := false
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		k, rest, found := strings.Cut(sc.Text(), ":")
		if !found {
			continue
		}
		f := strings.Fields(rest)
		if len(f) == 0 {
			continue
		}
		v, err := strconv.ParseUint(f[0], 10, 64)
		if err != nil {
			continue
		}
		v *= 1024 // kB
		switch k {
		case "MemTotal":
			m.Total = v
		case "MemAvailable":
			avail, haveAvail = v, true
		case "MemFree":
			free = v
		case "Buffers":
			buf = v
		case "Cached":
			cached = v
		case "SwapTotal":
			m.SwapTotal = v
		case "SwapFree":
			swapFree = v
		}
	}
	if m.Total == 0 {
		return m, false
	}
	if !haveAvail { // very old kernels
		avail = free + buf + cached
	}
	if avail > m.Total {
		avail = m.Total
	}
	m.Used = m.Total - avail
	if swapFree <= m.SwapTotal {
		m.SwapUsed = m.SwapTotal - swapFree
	}
	return m, true
}

// skipIface: loopback and virtual links (tunnels, WARP, containers) are
// not the server's own traffic.
func skipIface(name string) bool {
	n := strings.ToLower(name)
	for _, p := range []string{"lo", "docker", "veth", "br-", "virbr", "tun", "tap", "wg", "warp", "zt", "tailscale", "cni", "flannel", "kube", "ip6tnl", "sit", "gre", "gretap", "erspan", "ip_vti", "ip6_vti", "dummy", "ifb", "bond-slave"} {
		if n == p || strings.HasPrefix(n, p) {
			return true
		}
	}
	return false
}

// physicalIfaces lists the interfaces backed by a device (a real or a
// paravirtual NIC: /sys/class/net/X/device exists). Tunnels (6to4/sit with
// any name, GRE, WireGuard, WARP), bridges, VLANs, veth and the like have
// no device, so traffic that crosses them is not counted a second time on
// top of the NIC it really leaves through (since 0.4.1; before, only a
// list of names was skipped, and e.g. an IPv6 tunnel called "6to4tun_IR"
// or "he-ipv6" was added to eth0). Read again once a minute.
var physCache struct {
	mu sync.Mutex
	at time.Time
	m  map[string]bool
}

func physicalIfaces() map[string]bool {
	physCache.mu.Lock()
	defer physCache.mu.Unlock()
	if time.Since(physCache.at) < time.Minute && physCache.m != nil {
		return physCache.m
	}
	m := map[string]bool{}
	if ents, err := os.ReadDir("/sys/class/net"); err == nil {
		for _, e := range ents {
			if _, err := os.Stat(filepath.Join("/sys/class/net", e.Name(), "device")); err == nil {
				m[e.Name()] = true
			}
		}
	}
	physCache.m, physCache.at = m, time.Now()
	return m
}

// parseNetDev sums receive and transmit bytes of the server's own NICs in
// /proc/net/dev.
func parseNetDev(b []byte) (rx, tx uint64, ok bool) {
	return parseNetDevWith(b, physicalIfaces())
}

// parseNetDevWith: with a non-empty phys set only those interfaces count;
// with none known (no /sys, odd containers) every interface whose name is
// not a known virtual one counts.
func parseNetDevWith(b []byte, phys map[string]bool) (rx, tx uint64, ok bool) {
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		name, rest, found := strings.Cut(sc.Text(), ":")
		if !found {
			continue
		}
		name = strings.TrimSpace(name)
		if skipIface(name) || (len(phys) > 0 && !phys[name]) {
			continue
		}
		f := strings.Fields(rest)
		if len(f) < 9 {
			continue
		}
		r, err1 := strconv.ParseUint(f[0], 10, 64)
		t, err2 := strconv.ParseUint(f[8], 10, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		rx += r
		tx += t
		ok = true
	}
	return
}

// countSockets counts lines (minus the header) of /proc/net/{tcp,tcp6,udp,udp6}.
func countSockets(files ...string) int {
	n := 0
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		if c := bytes.Count(b, []byte("\n")); c > 1 {
			n += c - 1
		}
	}
	return n
}

func readLoad() []float64 {
	b, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return nil
	}
	f := strings.Fields(string(b))
	if len(f) < 3 {
		return nil
	}
	out := make([]float64, 3)
	for i := 0; i < 3; i++ {
		out[i], _ = strconv.ParseFloat(f[i], 64)
	}
	return out
}

func readUptime() int64 {
	b, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	var up float64
	if f := strings.Fields(string(b)); len(f) > 0 {
		up, _ = strconv.ParseFloat(f[0], 64)
	}
	return int64(up)
}

func diskUsage(path string) (used, total uint64) {
	var s syscall.Statfs_t
	if err := syscall.Statfs(path, &s); err != nil {
		return 0, 0
	}
	bs := uint64(s.Bsize)
	total = s.Blocks * bs
	free := s.Bfree * bs
	if free > total {
		free = total
	}
	return total - free, total
}

func cpuModel() string {
	b, err := os.ReadFile("/proc/cpuinfo")
	if err != nil {
		return ""
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case "model name", "Model", "cpu model", "Hardware":
			if v = strings.TrimSpace(v); v != "" {
				return v
			}
		}
	}
	return ""
}

// ---------- sampler ----------

// livePoint is one 2-second reading: CPU %, RAM bytes and network speed
// in bytes per second.
type livePoint struct {
	T    int64   `json:"t"`
	CPU  float64 `json:"cpu"`
	Mem  uint64  `json:"mem"`
	MemT uint64  `json:"memT"`
	Rx   uint64  `json:"rx"`
	Tx   uint64  `json:"tx"`
}

type dayTotal struct {
	Rx uint64 `json:"rx"`
	Tx uint64 `json:"tx"`
}

type sysSampler struct {
	mu     sync.Mutex
	pts    []livePoint
	pb, pt uint64 // last cpu
	prx    uint64 // last net counters
	ptx    uint64
	pat    time.Time
	have   bool

	file  string
	days  map[string]*dayTotal
	since string
	dirty bool
	saved time.Time
}

var sampler *sysSampler
var samplerOnce sync.Once

// startSampler starts the 2-second reader once (panel only).
func startSampler(dir string) *sysSampler {
	samplerOnce.Do(func() {
		s := &sysSampler{file: filepath.Join(dir, "traffic-daily.json"), days: map[string]*dayTotal{}}
		s.load()
		s.tick(time.Now())
		sampler = s
		go func() {
			for now := range time.Tick(2 * time.Second) {
				s.tick(now)
			}
		}()
	})
	return sampler
}

func (s *sysSampler) load() {
	b, err := os.ReadFile(s.file)
	if err != nil {
		return
	}
	var f struct {
		Since string               `json:"since"`
		Days  map[string]*dayTotal `json:"days"`
	}
	if json.Unmarshal(b, &f) == nil && f.Days != nil {
		s.days, s.since = f.Days, f.Since
	}
}

// save writes the daily file (at most once a minute unless forced) and
// keeps 62 days.
func (s *sysSampler) save(force bool) {
	if !s.dirty || (!force && time.Since(s.saved) < time.Minute) {
		return
	}
	keys := make([]string, 0, len(s.days))
	for k := range s.days {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for len(keys) > 62 {
		delete(s.days, keys[0])
		keys = keys[1:]
	}
	b, _ := json.Marshal(map[string]any{"since": s.since, "days": s.days})
	tmp := s.file + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil && os.Rename(tmp, s.file) == nil {
		s.dirty, s.saved = false, time.Now()
	}
}

func (s *sysSampler) tick(now time.Time) {
	var p livePoint
	p.T = now.Unix()
	b, cb, ct := []byte(nil), uint64(0), uint64(0)
	okCPU := false
	if b, _ = os.ReadFile("/proc/stat"); b != nil {
		cb, ct, okCPU = parseCPULine(b)
	}
	var mi memInfo
	if b, _ = os.ReadFile("/proc/meminfo"); b != nil {
		mi, _ = parseMeminfo(b)
	}
	var rx, tx uint64
	okNet := false
	if b, _ = os.ReadFile("/proc/net/dev"); b != nil {
		rx, tx, okNet = parseNetDev(b)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.have {
		if okCPU {
			p.CPU = cpuPercent(s.pb, s.pt, cb, ct)
		}
		dt := now.Sub(s.pat).Seconds()
		if okNet && dt > 0 {
			var drx, dtx uint64
			if rx >= s.prx { // counters restart after a reboot or a link reset
				drx = rx - s.prx
			}
			if tx >= s.ptx {
				dtx = tx - s.ptx
			}
			p.Rx, p.Tx = uint64(float64(drx)/dt), uint64(float64(dtx)/dt)
			if drx+dtx > 0 {
				day := now.Format("2006-01-02")
				d := s.days[day]
				if d == nil {
					d = &dayTotal{}
					s.days[day] = d
				}
				d.Rx += drx
				d.Tx += dtx
				if s.since == "" {
					s.since = day
				}
				s.dirty = true
			}
		}
		p.Mem, p.MemT = mi.Used, mi.Total
		s.pts = append(s.pts, p)
		if len(s.pts) > 90 {
			s.pts = s.pts[len(s.pts)-90:]
		}
	}
	s.pb, s.pt, s.prx, s.ptx, s.pat, s.have = cb, ct, rx, tx, now, true
	s.save(false)
}

func (s *sysSampler) points(after int64) []livePoint {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []livePoint{}
	for _, p := range s.pts {
		if p.T > after {
			out = append(out, p)
		}
	}
	return out
}

// daily returns one row per day: the last n days, or a whole month
// ("2006-01"), in server time.
func (s *sysSampler) daily(month string, n int, now time.Time) map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	return dailyView(s.days, s.since, month, n, now)
}

// dailyView: the rows of one week or month out of a per-day map.
func dailyView(days map[string]*dayTotal, since, month string, n int, now time.Time) map[string]any {
	type row struct {
		Date string `json:"date"`
		Day  int    `json:"day"`
		Rx   uint64 `json:"rx"`
		Tx   uint64 `json:"tx"`
	}
	rows := []row{}
	var srx, stx uint64
	add := func(d time.Time) {
		k := d.Format("2006-01-02")
		r := row{Date: k, Day: d.Day()}
		if v := days[k]; v != nil {
			r.Rx, r.Tx = v.Rx, v.Tx
		}
		srx += r.Rx
		stx += r.Tx
		rows = append(rows, r)
	}
	if n > 0 {
		for i := n - 1; i >= 0; i-- {
			add(now.AddDate(0, 0, -i))
		}
	} else {
		m, err := time.ParseInLocation("2006-01", month, now.Location())
		if err != nil {
			m = time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, now.Location())
		}
		month = m.Format("2006-01")
		for d := m; d.Month() == m.Month(); d = d.AddDate(0, 0, 1) {
			add(d)
		}
	}
	return map[string]any{"month": month, "today": now.Format("2006-01-02"), "since": since, "days": rows, "rx": srx, "tx": stx}
}

// ---------- SixRay's own traffic per day (since 0.4.1) ----------

// usageLog sums what SixRay's clients moved through SixRay's Xray (the
// per-user uplink/downlink Xray counts, country copies included), per
// day, in /etc/sixray/usage-daily.json (62 days). Rx = download (to the
// clients), Tx = upload (from the clients). It is fed by statsLoop.
type usageLog struct {
	mu    sync.Mutex
	file  string
	days  map[string]*dayTotal
	since string
	dirty bool
	saved time.Time
}

func openUsageLog(dir string) *usageLog {
	u := &usageLog{file: filepath.Join(dir, "usage-daily.json"), days: map[string]*dayTotal{}}
	if b, err := os.ReadFile(u.file); err == nil {
		var f struct {
			Since string               `json:"since"`
			Days  map[string]*dayTotal `json:"days"`
		}
		if json.Unmarshal(b, &f) == nil && f.Days != nil {
			u.days, u.since = f.Days, f.Since
		}
	}
	return u
}

func (u *usageLog) add(now time.Time, down, up int64) {
	if down < 0 {
		down = 0
	}
	if up < 0 {
		up = 0
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if down+up > 0 {
		day := now.Format("2006-01-02")
		d := u.days[day]
		if d == nil {
			d = &dayTotal{}
			u.days[day] = d
		}
		d.Rx += uint64(down)
		d.Tx += uint64(up)
		if u.since == "" {
			u.since = day
		}
		u.dirty = true
	}
	if !u.dirty || time.Since(u.saved) < time.Minute {
		return
	}
	keys := make([]string, 0, len(u.days))
	for k := range u.days {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for len(keys) > 62 {
		delete(u.days, keys[0])
		keys = keys[1:]
	}
	b, _ := json.Marshal(map[string]any{"since": u.since, "days": u.days})
	tmp := u.file + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil && os.Rename(tmp, u.file) == nil {
		u.dirty, u.saved = false, time.Now()
	}
}

func (u *usageLog) daily(month string, n int, now time.Time) map[string]any {
	u.mu.Lock()
	defer u.mu.Unlock()
	return dailyView(u.days, u.since, month, n, now)
}

func (a *App) handleUsageDaily(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.URL.Query().Get("days"))
	if n < 0 || n > 62 {
		n = 7
	}
	writeJSON(w, a.usage.daily(r.URL.Query().Get("month"), n, time.Now()))
}

// ---------- server addresses ----------

var ipCache struct {
	mu   sync.Mutex
	v4   string
	at   time.Time
	busy bool
}

// serverIPv4 is the server's public IPv4: a global address on an
// interface, else (NAT) asked once from an echo service in the
// background and cached for 30 minutes. Never blocks a request.
func serverIPv4() string {
	for _, ip := range ifaceIPs(true) {
		return ip
	}
	ipCache.mu.Lock()
	defer ipCache.mu.Unlock()
	if !ipCache.busy && time.Since(ipCache.at) > 30*time.Minute {
		ipCache.busy = true
		go func() {
			v := lookupOwnIP("tcp4")
			ipCache.mu.Lock()
			ipCache.v4, ipCache.at, ipCache.busy = v, time.Now(), false
			ipCache.mu.Unlock()
		}()
	}
	return ipCache.v4
}

func ifaceIPs(v4 bool) []string {
	out := []string{}
	ifs, _ := net.Interfaces()
	for _, ifc := range ifs {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 || skipIface(ifc.Name) {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok || (ipn.IP.To4() != nil) != v4 || !ipn.IP.IsGlobalUnicast() || ipn.IP.IsPrivate() {
				continue
			}
			if v4 && ipn.IP.To4()[0] == 100 && ipn.IP.To4()[1]&0xc0 == 64 {
				continue // 100.64/10 carrier NAT
			}
			out = append(out, ipn.IP.String())
		}
	}
	return out
}

// ---------- handlers ----------

// handleServer: the server status snapshot plus the live points newer
// than ?after= (all 90 on the first call).
func (a *App) handleServer(w http.ResponseWriter, r *http.Request) {
	s := startSampler(a.dir)
	after, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
	out := map[string]any{"points": s.points(after), "now": time.Now().Unix()}
	if r.URL.Query().Get("only") == "points" {
		writeJSON(w, out)
		return
	}
	if b, err := os.ReadFile("/proc/meminfo"); err == nil {
		if m, ok := parseMeminfo(b); ok {
			out["mem"], out["memT"], out["swap"], out["swapT"] = m.Used, m.Total, m.SwapUsed, m.SwapTotal
		}
	}
	du, dt := diskUsage("/")
	out["disk"], out["diskT"] = du, dt
	out["load"] = readLoad()
	out["uptime"] = readUptime()
	out["cores"] = runtime.NumCPU()
	if m := cpuModel(); m != "" {
		out["cpuModel"] = m
	} else {
		out["cpuModel"] = runtime.GOARCH
	}
	if b, err := os.ReadFile("/proc/net/dev"); err == nil {
		if rx, tx, ok := parseNetDev(b); ok {
			out["netRx"], out["netTx"] = rx, tx
		}
	}
	out["tcp"] = countSockets("/proc/net/tcp", "/proc/net/tcp6")
	out["udp"] = countSockets("/proc/net/udp", "/proc/net/udp6")
	out["ipv4"] = serverIPv4()
	out["ipv6"] = globalIPv6()
	h, _ := os.Hostname()
	out["host"] = h
	out["os"] = osName()
	writeJSON(w, out)
}

func (a *App) handleDaily(w http.ResponseWriter, r *http.Request) {
	s := startSampler(a.dir)
	n, _ := strconv.Atoi(r.URL.Query().Get("days"))
	if n < 0 || n > 62 {
		n = 7
	}
	writeJSON(w, s.daily(r.URL.Query().Get("month"), n, time.Now()))
}

// osName is PRETTY_NAME from /etc/os-release.
func osName() string {
	b, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return runtime.GOOS
	}
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, "PRETTY_NAME="); ok {
			return strings.Trim(v, `"'`)
		}
	}
	return runtime.GOOS
}
