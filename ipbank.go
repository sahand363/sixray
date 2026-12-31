package main

// Clean IP bank (since 0.5.9). Cloudflare IPs that work well from inside
// Iran, kept per operator (MCI, Irancell, TCI, ...) and port, ranked by
// recent speed and ping. Results come from SixSpeed runs of people the
// admin gave a contributor token, or are added by hand in the panel.
//
// Guards so a bad run never spoils the bank:
//   - an upload must come from an Iranian address (the operator is read
//     from it); a run behind a VPN is refused
//   - a run where far more random IPs pass than is normal is "suspicious"
//     (filtering was not in the way, e.g. a VPN on the device): its new IPs
//     wait in Pending and its results do not count against anything
//   - a run on a weak line ("weak": the reference IP or IPs already in the
//     bank came out much slower than their usual) does not move scores
//   - the score is the median of the last few tests, newest first
//   - an IP is switched off automatically only when it does not connect at
//     all in 3 separate runs over at least 2 days since it last worked;
//     a pinned IP is never switched off
//   - IPs from a "new" contributor wait in Pending until someone else (or
//     a trusted contributor) confirms them, or the admin approves them
//
// Saved in /etc/sixray/ipbank.json, apart from state.json.

import (
	"bufio"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---------- operators ----------

//go:embed ipbank_ops.txt
var ibOpsData string

type ibOp struct{ Key, Name string }

// Operators the panel knows, in the order the panel lists them.
var ibOps = []ibOp{
	{"mci", "MCI (Hamrah-e Aval)"}, {"irancell", "Irancell"}, {"tci", "TCI (Mokhaberat)"},
	{"rightel", "Rightel"}, {"shatel", "Shatel"}, {"asiatech", "Asiatech"}, {"respina", "Respina"},
	{"mobinnet", "MobinNet"}, {"afranet", "Afranet"}, {"parsonline", "ParsOnline"}, {"hiweb", "HiWeb"},
	{"other", "Other Iranian network"},
}

func validOp(k string) bool {
	for _, o := range ibOps {
		if o.Key == k {
			return true
		}
	}
	return false
}

type ibPrefix struct {
	p  netip.Prefix
	op string
}

var (
	ibPrefOnce sync.Once
	ibPrefs    []ibPrefix
)

func loadIBPrefixes() {
	sc := bufio.NewScanner(strings.NewReader(ibOpsData))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) != 2 || strings.HasPrefix(f[0], "#") {
			continue
		}
		p, err := netip.ParsePrefix(f[1])
		if err != nil {
			continue
		}
		op := f[0]
		if op == "ir" {
			op = "other"
		}
		ibPrefs = append(ibPrefs, ibPrefix{p, op})
	}
	// longest prefix first, so the first match is the most specific
	sort.SliceStable(ibPrefs, func(i, j int) bool { return ibPrefs[i].p.Bits() > ibPrefs[j].p.Bits() })
}

// opOf returns the operator of an IPv4 address, or "" when it is not an
// Iranian address (abroad, a VPN, a data centre outside Iran, IPv6).
func opOf(ip string) string {
	ibPrefOnce.Do(loadIBPrefixes)
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ""
	}
	a = a.Unmap()
	if !a.Is4() {
		return ""
	}
	for _, p := range ibPrefs {
		if p.p.Contains(a) {
			return p.op
		}
	}
	return ""
}

// ---------- data ----------

type IBTest struct {
	At      int64   `json:"at"`
	Session string  `json:"session"`
	By      string  `json:"by"` // contributor id, "admin" for the panel
	PingMs  float64 `json:"pingMs"`
	Mbps    float64 `json:"mbps"`
	Loss    float64 `json:"loss,omitempty"`
	OK      bool    `json:"ok"`
	Weak    bool    `json:"weak,omitempty"` // weak line: does not move the score
	Susp    bool    `json:"susp,omitempty"` // suspicious run: does not count
	// since 0.5.10: the client settings SixSpeed tested with, and the link
	// they are for (transport, domain); see ipbank_cfg.go
	Cfg  *IBCfg `json:"cfg,omitempty"`
	Net  string `json:"net,omitempty"`
	Host string `json:"host,omitempty"`
}

type IBEntry struct {
	IP      string   `json:"ip"`
	Port    int      `json:"port"`
	Op      string   `json:"op"`
	Enabled bool     `json:"enabled"`           // the admin's tick
	Pinned  bool     `json:"pinned,omitempty"`  // always on top, never switched off
	Pending bool     `json:"pending,omitempty"` // waits for a second source or the admin
	AutoOff bool     `json:"autoOff,omitempty"` // switched off: stopped connecting
	Note    string   `json:"note,omitempty"`
	By      string   `json:"by"`
	Added   int64    `json:"added"`
	LastOK  int64    `json:"lastOk,omitempty"`
	Tests   []IBTest `json:"tests"`
}

func (e *IBEntry) Key() string { return ibKey(e.Op, e.IP, e.Port) }

func ibKey(op, ip string, port int) string { return op + "|" + ip + "|" + strconv.Itoa(port) }

// Usable: the panel may put it in links.
func (e *IBEntry) Usable() bool { return e.Enabled && !e.Pending && (!e.AutoOff || e.Pinned) }

const (
	trustTrusted = "trusted"
	trustNew     = "new"
)

type IBContrib struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Key        string `json:"key"`
	Trust      string `json:"trust"` // trusted | new
	DailyLimit int    `json:"dailyLimit"`
	MaxIPs     int    `json:"maxIps"`
	CanRetest  bool   `json:"canRetest"` // may read the bank's best IPs to test them again
	Revoked    bool   `json:"revoked,omitempty"`
	Created    int64  `json:"created"`
	LastUse    int64  `json:"lastUse,omitempty"`
	LastOp     string `json:"lastOp,omitempty"`
	Uploads    int    `json:"uploads"`
	Results    int    `json:"results"`
	Useful     int    `json:"useful"` // results that went into the bank's top 5 of their operator
	Day        string `json:"day,omitempty"`
	DayCount   int    `json:"dayCount,omitempty"`
}

type IBSession struct {
	ID      string `json:"id"`
	At      int64  `json:"at"`
	By      string `json:"by"`
	Op      string `json:"op"`
	Scanned int    `json:"scanned,omitempty"`
	Passed  int    `json:"passed,omitempty"`
	Count   int    `json:"count"`
	Added   int    `json:"added"`
	Weak    bool   `json:"weak,omitempty"`
	Susp    bool   `json:"susp,omitempty"`
	Suspect int    `json:"suspects,omitempty"` // new "maybe clean" IPs
	VPN     bool   `json:"vpn,omitempty"`      // since 0.5.14
}

type IPBank struct {
	Path     string       `json:"path"` // random part of the upload address
	Entries  []*IBEntry   `json:"entries"`
	Contribs []*IBContrib `json:"contribs"`
	Sessions []*IBSession `json:"sessions"` // newest last, at most 100
	// since 0.5.11: "maybe clean" IPs, see ipbank_suspect.go
	Suspects []*IBSuspect `json:"suspects,omitempty"`
	Fixed    int          `json:"fixed,omitempty"` // one-time repairs done
}

const (
	ibMaxTests    = 20
	ibMaxSessions = 100
	ibMaxEntries  = 3000
	ibTestDays    = 14 // tests older than this are ignored
)

type ibStore struct {
	mu  sync.Mutex
	dir string
}

func (s *ibStore) path() string { return filepath.Join(s.dir, "ipbank.json") }

func (s *ibStore) load() (*IPBank, error) {
	b := &IPBank{}
	data, err := os.ReadFile(s.path())
	if err == nil {
		if err := json.Unmarshal(data, b); err != nil {
			return nil, err
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	if b.Path == "" {
		b.Path = randHex(8)
	}
	b.fixBadPaste()
	return b, nil
}

// update loads the bank, applies fn and saves it.
func (s *ibStore) update(fn func(b *IPBank) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, err := s.load()
	if err != nil {
		return err
	}
	if err := fn(b); err != nil {
		return err
	}
	data, _ := json.MarshalIndent(b, "", " ")
	return writeAtomic(s.path(), data, 0o600)
}

func (s *ibStore) get() (*IPBank, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.load()
}

func (b *IPBank) entry(key string) *IBEntry {
	for _, e := range b.Entries {
		if e.Key() == key {
			return e
		}
	}
	return nil
}

func (b *IPBank) contribByKey(key string) *IBContrib {
	for _, c := range b.Contribs {
		if key != "" && subtle.ConstantTimeCompare([]byte(c.Key), []byte(key)) == 1 {
			return c
		}
	}
	return nil
}

func (b *IPBank) contrib(id string) *IBContrib {
	for _, c := range b.Contribs {
		if c.ID == id {
			return c
		}
	}
	return nil
}

// ---------- scoring ----------

func median(v []float64) float64 {
	if len(v) == 0 {
		return 0
	}
	s := append([]float64(nil), v...)
	sort.Float64s(s)
	n := len(s)
	if n%2 == 1 {
		return s[n/2]
	}
	return (s[n/2-1] + s[n/2]) / 2
}

// counted: the tests that count, newest first: not suspicious, not older
// than ibTestDays. Weak tests count only when there is nothing else.
func (e *IBEntry) counted(now int64) []IBTest {
	var good, weak []IBTest
	for i := len(e.Tests) - 1; i >= 0; i-- {
		t := e.Tests[i]
		if t.Susp || now-t.At > ibTestDays*86400 {
			continue
		}
		if t.Weak {
			weak = append(weak, t)
		} else {
			good = append(good, t)
		}
	}
	if len(good) == 0 {
		return weak
	}
	return good
}

// Stats: median speed and ping of the last 5 working tests, failures among
// the last 5, and the score: speed with ping as a brake, lowered by recent
// failures and by age.
func (e *IBEntry) Stats(now int64) (mbps, ping float64, fails int, score float64) {
	ts := e.counted(now)
	var sp, pg []float64
	for i, t := range ts {
		if i < 5 && !t.OK {
			fails++
		}
		if t.OK && len(sp) < 5 {
			sp = append(sp, t.Mbps)
			pg = append(pg, t.PingMs)
		}
	}
	if len(sp) == 0 {
		return 0, 0, fails, 0
	}
	mbps, ping = median(sp), median(pg)
	score = mbps * 10 / (1 + ping/400)
	n := len(ts)
	if n > 5 {
		n = 5
	}
	score *= 1 - 0.6*float64(fails)/float64(n)
	switch age := now - e.LastOK; {
	case age > 7*86400:
		score *= 0.5
	case age > 3*86400:
		score *= 0.8
	}
	return mbps, ping, fails, score
}

// checkAutoOff switches an IP off after 3 failed runs (distinct runs, on at
// least 2 days, Tehran time) since it last worked, and on again when it
// works. Weak and suspicious runs never count.
func (e *IBEntry) checkAutoOff() {
	if e.Pinned {
		e.AutoOff = false
		return
	}
	sess := map[string]bool{}
	days := map[string]bool{}
	tehran := time.FixedZone("IRST", 3*3600+1800)
	for i := len(e.Tests) - 1; i >= 0; i-- {
		t := e.Tests[i]
		if t.Weak || t.Susp {
			continue
		}
		if t.OK {
			break
		}
		sess[t.Session] = true
		days[time.Unix(t.At, 0).In(tehran).Format("2006-01-02")] = true
	}
	if len(sess) >= 3 && len(days) >= 2 {
		e.AutoOff = true
	}
}

// Ranked returns the entries of one operator (all when op is ""), best
// first: usable before the rest, pinned before the others, then by score.
func (b *IPBank) Ranked(op string, port int, now int64) []*IBEntry {
	var out []*IBEntry
	sc := map[*IBEntry]float64{}
	for _, e := range b.Entries {
		if (op != "" && e.Op != op) || (port > 0 && e.Port != port) {
			continue
		}
		_, _, _, s := e.Stats(now)
		sc[e] = s
		out = append(out, e)
	}
	rank := func(e *IBEntry) int {
		switch {
		case e.Usable() && e.Pinned:
			return 0
		case e.Usable():
			return 1
		case e.Pending:
			return 2
		}
		return 3
	}
	sort.SliceStable(out, func(i, j int) bool {
		if ri, rj := rank(out[i]), rank(out[j]); ri != rj {
			return ri < rj
		}
		return sc[out[i]] > sc[out[j]]
	})
	return out
}

// ---------- adding results ----------

type IBResult struct {
	IP     string  `json:"ip"`
	Port   int     `json:"port"`
	PingMs float64 `json:"pingMs"`
	Mbps   float64 `json:"mbps"`
	Loss   float64 `json:"loss"`
	OK     bool    `json:"ok"`
	Cfg    *IBCfg  `json:"cfg,omitempty"` // since 0.5.10, working results only
}

type IBUpload struct {
	V       int        `json:"v"`
	Op      string     `json:"op"`  // the operator the user picked (used when the address is not known)
	VPN     bool       `json:"vpn"` // SixSpeed saw a VPN on the device
	Scanned int        `json:"scanned"`
	Passed  int        `json:"passed"`
	Ref     *IBResult  `json:"ref,omitempty"` // the bank's best IP, tested in this run
	Results []IBResult `json:"results"`
	// since 0.5.10: the link the run tested (xhttp | ws | httpupgrade |
	// grpc, and its SNI), for the settings in the results
	Net  string `json:"net,omitempty"`
	Host string `json:"host,omitempty"`
	// since 0.5.11: the link's port (for results and suspects without
	// one) and the "maybe clean" IPs of the run
	Port     int      `json:"port,omitempty"`
	Suspects []string `json:"suspects,omitempty"`
}

type IBOutcome struct {
	OK      bool   `json:"ok"`
	Op      string `json:"op"`
	Session string `json:"session"`
	Count   int    `json:"count"`
	Added   int    `json:"added"`
	Pending int    `json:"pending"`
	Weak    bool   `json:"weak"`
	Susp    bool   `json:"suspicious"`
	Suspect int    `json:"suspects"` // new "maybe clean" IPs
	// since 0.5.14: the run had a VPN on (vpn:true): nothing was added to
	// the healthy list, its IPs went to "maybe clean"; vpnAsSuspects =
	// how many IPs of the run were taken as suspects (new or already there)
	VPN           bool `json:"vpn"`
	VPNAsSuspects int  `json:"vpnAsSuspects"`
}

// cleanResult checks one result; ok=false when it must be dropped.
func cleanResult(r IBResult) (IBResult, bool) {
	a, err := netip.ParseAddr(strings.TrimSpace(r.IP))
	if err != nil || !a.Unmap().Is4() {
		return r, false
	}
	a = a.Unmap()
	if !a.IsGlobalUnicast() || a.IsPrivate() {
		return r, false
	}
	r.IP = a.String()
	if r.Port == 0 {
		r.Port = 443
	}
	if r.Port < 1 || r.Port > 65535 || r.PingMs < 0 || r.Mbps < 0 || r.Mbps > 10000 || r.PingMs > 60000 {
		return r, false
	}
	if !r.OK {
		r.Mbps, r.PingMs, r.Cfg = 0, 0, nil
	}
	return r, true
}

// isSuspicious: when filtering is in the way, only a small part of random
// Cloudflare IPs passes. A run where most of them pass did not see the
// operator's network (most likely a VPN on the device).
func isSuspicious(scanned, passed int) bool {
	return scanned >= 40 && passed*2 > scanned
}

// isWeak: the line was much slower than usual in this run. Looks at the
// reference IP and at every IP of the run that already has working tests:
// when they came out at under 40% of their usual speed (median of them),
// or the reference did not connect while it normally does, the run is weak.
func (b *IPBank) isWeak(op string, u *IBUpload, rs []IBResult, now int64) bool {
	var ratios []float64
	check := func(r IBResult) {
		e := b.entry(ibKey(op, r.IP, r.Port))
		if e == nil {
			return
		}
		m, _, _, _ := e.Stats(now)
		if m <= 0 {
			return
		}
		if !r.OK {
			ratios = append(ratios, 0)
			return
		}
		ratios = append(ratios, r.Mbps/m)
	}
	if u.Ref != nil {
		if r, ok := cleanResult(*u.Ref); ok {
			check(r)
			if len(ratios) == 1 && ratios[0] < 0.4 {
				return true
			}
		}
	}
	for _, r := range rs {
		check(r)
	}
	if len(ratios) > 0 && median(ratios) < 0.4 {
		return true
	}
	// nothing at all worked: the tunnel or the line was down
	okN := 0
	for _, r := range rs {
		if r.OK {
			okN++
		}
	}
	return len(rs) >= 3 && okN == 0
}

// addResults puts one run into the bank. by is the contributor id or "admin".
func (b *IPBank) addResults(by string, trusted bool, op string, u *IBUpload, now int64) (IBOutcome, error) {
	out := IBOutcome{Op: op}
	net, host := cleanNet(u.Net), cleanHost(u.Host)
	var rs []IBResult
	seen := map[string]bool{}
	for _, r := range u.Results {
		if r.Port == 0 && u.Port > 0 {
			r.Port = u.Port
		}
		r, ok := cleanResult(r)
		if !ok || seen[ibKey(op, r.IP, r.Port)] {
			continue
		}
		seen[ibKey(op, r.IP, r.Port)] = true
		rs = append(rs, r)
	}
	if len(rs) == 0 && len(u.Suspects) == 0 {
		return out, errors.New("no valid results")
	}
	s := &IBSession{ID: randHex(6), At: now, By: by, Op: op, Scanned: u.Scanned, Passed: u.Passed, Count: len(rs)}
	s.Susp = isSuspicious(u.Scanned, u.Passed)
	s.Weak = !s.Susp && b.isWeak(op, u, rs, now)
	all := rs
	if u.Ref != nil {
		ref := *u.Ref
		if ref.Port == 0 && u.Port > 0 {
			ref.Port = u.Port
		}
		if r, ok := cleanResult(ref); ok && !seen[ibKey(op, r.IP, r.Port)] {
			all = append(all, r)
		}
	}
	for _, r := range all {
		b.suspectResult(op, r, s)
		e := b.entry(ibKey(op, r.IP, r.Port))
		if e == nil {
			if !r.OK || len(b.Entries) >= ibMaxEntries {
				continue // only working IPs are added
			}
			e = &IBEntry{IP: r.IP, Port: r.Port, Op: op, Enabled: true, By: by, Added: now}
			e.Pending = !trusted || s.Susp
			b.Entries = append(b.Entries, e)
			s.Added++
			if e.Pending {
				out.Pending++
			}
		} else if e.Pending && r.OK && !s.Susp && (e.By != by || trusted) {
			e.Pending = false // confirmed by a second source (or a clean trusted run)
		}
		e.Tests = append(e.Tests, IBTest{At: now, Session: s.ID, By: by, PingMs: r.PingMs, Mbps: r.Mbps, Loss: r.Loss, OK: r.OK, Weak: s.Weak, Susp: s.Susp,
			Cfg: cleanCfg(r.Cfg, net), Net: net, Host: host})
		if len(e.Tests) > ibMaxTests {
			e.Tests = e.Tests[len(e.Tests)-ibMaxTests:]
		}
		if r.OK && !s.Susp {
			e.LastOK = now
			if !s.Weak {
				e.AutoOff = false
			}
		}
		e.checkAutoOff()
	}
	s.Suspect = b.addSuspects(by, op, u.Port, u.Suspects, s)
	out.Suspect = s.Suspect
	b.Sessions = append(b.Sessions, s)
	if len(b.Sessions) > ibMaxSessions {
		b.Sessions = b.Sessions[len(b.Sessions)-ibMaxSessions:]
	}
	out.OK, out.Session, out.Count, out.Added, out.Weak, out.Susp = true, s.ID, len(rs), s.Added, s.Weak, s.Susp
	return out, nil
}

// ---------- parsing pasted results ----------

var (
	ibIPRe   = regexp.MustCompile(`\b((?:\d{1,3}\.){3}\d{1,3})(?::(\d{1,5}))?\b`)
	ibPortRe = regexp.MustCompile(`(?i)\bport[=: ]+(\d{1,5})\b`)
	// the number must not follow another digit, a dot or a dash: when a
	// table row is copied without separators, "10-20" of the settings cell
	// sticks to "18.70 Mbps" (fixed in 0.5.11)
	ibMbpsRe = regexp.MustCompile(`(?i)(?:^|[^\d.\-])(\d{1,4}(?:\.\d+)?)\s*mb(?:it)?(?:ps|/s)`)
	ibPingRe = regexp.MustCompile(`(?i)(?:^|[^\d.\-])(\d{1,5}(?:\.\d+)?)\s*ms\b`)
)

// parseResults reads SixSpeed's results.txt / found-ips.txt or any list of
// IPs (one per line, "ip", "ip:port", with "12.3 Mbps" and "250 ms" when
// known). defPort is used when a line has no port.
func parseResults(text string, defPort int) []IBResult {
	var out []IBResult
	for _, line := range strings.Split(text, "\n") {
		m := ibIPRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		r := IBResult{IP: m[1], Port: defPort, OK: true}
		if l := strings.ToLower(line); strings.Contains(l, "fail") || strings.Contains(line, "ناموفق") {
			r.OK = false
		}
		if m[2] != "" {
			r.Port, _ = strconv.Atoi(m[2])
		} else if p := ibPortRe.FindStringSubmatch(line); p != nil {
			r.Port, _ = strconv.Atoi(p[1])
		}
		if s := ibMbpsRe.FindStringSubmatch(line); s != nil {
			r.Mbps, _ = strconv.ParseFloat(s[1], 64)
			if r.Mbps > 1000 { // not a real speed from Iran
				r.Mbps = 0
			}
		}
		if p := ibPingRe.FindStringSubmatch(line); p != nil {
			r.PingMs, _ = strconv.ParseFloat(p[1], 64)
		}
		out = append(out, r)
	}
	return out
}

// ---------- contributor token ----------

// ibUploadBase: the address SixSpeed uses to reach this panel from Iran.
func (a *App) ibUploadBase(path string) string {
	c := a.cfg
	host := c.PublicHost
	scheme := "http"
	if a.tls {
		scheme = "https"
		if c.Domain != "" {
			host = c.Domain
		}
	}
	if host == "" {
		host = "SERVER-IP"
	}
	return fmt.Sprintf("%s://%s/ib/%s", scheme, net.JoinHostPort(host, strconv.Itoa(c.Port)), path)
}

// certFP: sha256 of the panel's certificate, so SixSpeed can pin it.
func (a *App) certFP() string {
	if !a.tls || a.cfg.CertFile == "" {
		return ""
	}
	data, err := os.ReadFile(a.cfg.CertFile)
	if err != nil {
		return ""
	}
	blk, _ := pem.Decode(data)
	if blk == nil {
		return ""
	}
	if _, err := x509.ParseCertificate(blk.Bytes); err != nil {
		return ""
	}
	h := sha256.Sum256(blk.Bytes)
	return hex.EncodeToString(h[:])
}

const ibTokenPrefix = "sixray-ib://"

// ibToken: everything SixSpeed needs in one line (address, key, cert pin).
func (a *App) ibToken(b *IPBank, c *IBContrib) string {
	j, _ := json.Marshal(map[string]string{"u": a.ibUploadBase(b.Path), "k": c.Key, "fp": a.certFP(), "n": c.Name})
	return ibTokenPrefix + base64.RawURLEncoding.EncodeToString(j)
}

// ---------- upload handlers (outside the panel's base path) ----------

func bearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if strings.HasPrefix(h, "Bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

func (a *App) ibFailed(ip string) bool {
	a.sessMu.Lock()
	defer a.sessMu.Unlock()
	n := 0
	for _, t := range a.fails["ib:"+ip] {
		if time.Since(t) < 10*time.Minute {
			n++
		}
	}
	return n >= 10
}

func (a *App) ibFail(ip string) {
	a.sessMu.Lock()
	a.fails["ib:"+ip] = append(a.fails["ib:"+ip], time.Now())
	if len(a.fails["ib:"+ip]) > 20 {
		a.fails["ib:"+ip] = a.fails["ib:"+ip][1:]
	}
	a.sessMu.Unlock()
}

// ibAuth finds the contributor of the request; it writes the error itself.
func (a *App) ibAuth(w http.ResponseWriter, r *http.Request, b *IPBank) *IBContrib {
	ip := clientIP(r)
	if a.ibFailed(ip) {
		jsonErr(w, 429, "too many attempts, wait a few minutes")
		return nil
	}
	if subtle.ConstantTimeCompare([]byte(r.PathValue("path")), []byte(b.Path)) != 1 {
		a.ibFail(ip)
		http.NotFound(w, r)
		return nil
	}
	c := b.contribByKey(bearer(r))
	if c == nil || c.Revoked {
		a.ibFail(ip)
		jsonErr(w, 401, "token not valid (revoked or wrong)")
		return nil
	}
	return c
}

// uploadOp: the operator of an upload (since 0.5.14): the one it names when
// valid, else the one of the request's address ("" when not Iranian).
func uploadOp(r *http.Request, claimed string) string {
	if c := strings.ToLower(strings.TrimSpace(claimed)); validOp(c) {
		return c
	}
	return ibSourceOp(r, "")
}

// ibSourceOp: the operator of the request's address, "" when not Iranian.
func ibSourceOp(r *http.Request, claimed string) string {
	op := opOf(clientIP(r))
	if op == "other" && validOp(claimed) && claimed != "other" {
		op = claimed // an Iranian network the list does not name: take the user's word
	}
	return op
}

// GET /ib/{path}/hello: checks the token and says which operator the
// panel sees (SixSpeed shows it before a run).
func (a *App) handleIBHello(w http.ResponseWriter, r *http.Request) {
	b, err := a.ib.get()
	if err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	c := a.ibAuth(w, r, b)
	if c == nil {
		return
	}
	op := ibSourceOp(r, r.URL.Query().Get("op"))
	writeJSON(w, map[string]any{"ok": true, "name": c.Name, "op": op, "iran": op != "", "canRetest": c.CanRetest, "version": version, "suspects": true})
}

// POST /ib/{path}/upload: one SixSpeed run.
func (a *App) handleIBUpload(w http.ResponseWriter, r *http.Request) {
	var u IBUpload
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&u); err != nil {
		jsonErr(w, 400, "bad request")
		return
	}
	var out IBOutcome
	err := a.ib.update(func(b *IPBank) error {
		c := a.ibAuth(w, r, b)
		if c == nil {
			return errHandled
		}
		// since 0.5.14 the upload may come through a VPN or from abroad:
		// the operator is the one the upload names (SixSpeed sends the one
		// the panel saw when the test started, or the user's pick), else
		// the one of the request's address
		op := uploadOp(r, u.Op)
		if op == "" {
			jsonErr(w, 400, "operator unknown: pick your operator in SixSpeed")
			return errHandled
		}
		max := c.MaxIPs
		if max <= 0 {
			max = 30
		}
		if len(u.Results) > max {
			u.Results = u.Results[:max]
		}
		day := time.Now().UTC().Format("2006-01-02")
		if c.Day != day {
			c.Day, c.DayCount = day, 0
		}
		lim := c.DailyLimit
		if lim <= 0 {
			lim = 20
		}
		if c.DayCount >= lim {
			jsonErr(w, 429, "daily upload limit reached")
			return errHandled
		}
		now := time.Now().Unix()
		var o IBOutcome
		var err error
		if u.VPN {
			// a VPN was on during the test itself: its IPs only become
			// "maybe clean" and its speeds rank nothing (since 0.5.14)
			o, err = b.addVPNRun(c.ID, op, &u, now)
		} else {
			o, err = b.addResults(c.ID, c.Trust == trustTrusted, op, &u, now)
		}
		if err != nil {
			jsonErr(w, 400, err.Error())
			return errHandled
		}
		c.DayCount++
		c.Uploads++
		c.Results += o.Count
		c.LastUse, c.LastOp = now, op
		top := b.Ranked(op, 0, now)
		for i := 0; i < len(top) && i < 5; i++ {
			for _, t := range top[i].Tests {
				if t.Session == o.Session && t.OK && !t.Weak && !t.Susp {
					c.Useful++
				}
			}
		}
		out = o
		return nil
	})
	if errors.Is(err, errHandled) {
		return
	}
	if err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	writeJSON(w, out)
}

// GET /ib/{path}/list: the bank's best IPs of the caller's operator, to
// test them again (only for contributors allowed to).
func (a *App) handleIBList(w http.ResponseWriter, r *http.Request) {
	b, err := a.ib.get()
	if err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	c := a.ibAuth(w, r, b)
	if c == nil {
		return
	}
	if !c.CanRetest {
		jsonErr(w, 403, "this token may not read the bank")
		return
	}
	op := ibSourceOp(r, r.URL.Query().Get("op"))
	if op == "" {
		jsonErr(w, 403, "this request did not come from an Iranian network (VPN or proxy on?)")
		return
	}
	now := time.Now().Unix()
	type item struct {
		IP     string  `json:"ip"`
		Port   int     `json:"port"`
		Mbps   float64 `json:"mbps"`
		PingMs float64 `json:"pingMs"`
		// since 0.5.10: the settings it last worked with, to test with them
		Cfg  *IBCfg `json:"cfg,omitempty"`
		Net  string `json:"net,omitempty"`
		Host string `json:"host,omitempty"`
	}
	net, host := cleanNet(r.URL.Query().Get("net")), cleanHost(r.URL.Query().Get("host"))
	list := []item{}
	for _, e := range b.Ranked(op, 0, now) {
		if len(list) >= 10 {
			break
		}
		if !e.Usable() && !e.AutoOff {
			continue
		}
		m, p, _, _ := e.Stats(now)
		it := item{IP: e.IP, Port: e.Port, Mbps: m, PingMs: p}
		it.Cfg, it.Net, it.Host = e.bestCfg(now, net, host)
		if it.Cfg == nil && (net != "" || host != "") { // settings of another link are better than none
			it.Cfg, it.Net, it.Host = e.bestCfg(now, "", "")
		}
		list = append(list, it)
	}
	type sitem struct {
		IP   string `json:"ip"`
		Port int    `json:"port"`
	}
	sus := []sitem{}
	for _, s := range b.SuspectsOf(op) {
		if len(sus) >= 50 {
			break
		}
		sus = append(sus, sitem{s.IP, s.Port})
	}
	writeJSON(w, map[string]any{"op": op, "ips": list, "suspects": sus})
}

var errHandled = errors.New("handled")

// ---------- admin API ----------

type ibEntryView struct {
	*IBEntry
	Key    string  `json:"key"`
	Mbps   float64 `json:"mbps"`
	PingMs float64 `json:"pingMs"`
	Fails  int     `json:"fails"`
	Score  float64 `json:"score"`
	Runs   int     `json:"runs"`
	ByName string  `json:"byName"`
	Status string  `json:"status"` // ok | off | pending | auto-off
	// since 0.5.10: the settings of its newest counted working test
	Cfg     *IBCfg `json:"cfg,omitempty"`
	CfgNet  string `json:"cfgNet,omitempty"`
	CfgHost string `json:"cfgHost,omitempty"`
}

type ibContribView struct {
	*IBContrib
	Token string `json:"token"`
}

func (a *App) ibView(b *IPBank) map[string]any {
	now := time.Now().Unix()
	names := map[string]string{"admin": "panel"}
	for _, c := range b.Contribs {
		names[c.ID] = c.Name
	}
	entries := []ibEntryView{}
	for _, e := range b.Ranked("", 0, now) {
		m, p, f, s := e.Stats(now)
		st := "ok"
		switch {
		case e.Pending:
			st = "pending"
		case !e.Enabled:
			st = "off"
		case e.AutoOff && !e.Pinned:
			st = "auto-off"
		}
		ev := ibEntryView{IBEntry: e, Key: e.Key(), Mbps: m, PingMs: p, Fails: f, Score: s, Runs: len(e.counted(now)), ByName: names[e.By], Status: st}
		ev.Cfg, ev.CfgNet, ev.CfgHost = e.bestCfg(now, "", "")
		entries = append(entries, ev)
	}
	contribs := []ibContribView{}
	for _, c := range b.Contribs {
		contribs = append(contribs, ibContribView{c, a.ibToken(b, c)})
	}
	sess := []*IBSession{}
	for i := len(b.Sessions) - 1; i >= 0 && len(sess) < 30; i-- {
		sess = append(sess, b.Sessions[i])
	}
	type suspView struct {
		*IBSuspect
		Key   string `json:"key"`
		FailN int    `json:"failN"`
	}
	susp := []suspView{}
	scount := map[string]int{}
	for _, sp := range b.SuspectsOf("") {
		scount[sp.Op]++
		if len(susp) < 1000 {
			susp = append(susp, suspView{sp, sp.Key(), len(sp.Fails)})
		}
	}
	ops := []map[string]string{}
	for _, o := range ibOps {
		ops = append(ops, map[string]string{"key": o.Key, "name": o.Name})
	}
	return map[string]any{"entries": entries, "contribs": contribs, "sessions": sess, "ops": ops, "names": names, "uploadUrl": a.ibUploadBase(b.Path), "suggest": b.Suggest("", now),
		"suspects": susp, "suspectCounts": scount}
}

func (a *App) handleIBGet(w http.ResponseWriter, r *http.Request) {
	b, err := a.ib.get()
	if err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	writeJSON(w, a.ibView(b))
}

// ibChange runs fn on the bank and answers with the new view.
func (a *App) ibChange(w http.ResponseWriter, fn func(b *IPBank) error) {
	var view map[string]any
	err := a.ib.update(func(b *IPBank) error {
		if err := fn(b); err != nil {
			return err
		}
		view = a.ibView(b)
		return nil
	})
	if err != nil {
		jsonErr(w, 400, err.Error())
		return
	}
	writeJSON(w, view)
}

type ibContribIn struct {
	Name       *string `json:"name"`
	Trust      *string `json:"trust"`
	DailyLimit *int    `json:"dailyLimit"`
	MaxIPs     *int    `json:"maxIps"`
	CanRetest  *bool   `json:"canRetest"`
	Revoked    *bool   `json:"revoked"`
	NewKey     bool    `json:"newKey"`
}

func (in ibContribIn) apply(c *IBContrib) error {
	if in.Name != nil {
		n := strings.TrimSpace(*in.Name)
		if n == "" || len([]rune(n)) > 40 {
			return errors.New("name: 1 to 40 characters")
		}
		c.Name = n
	}
	if in.Trust != nil {
		if *in.Trust != trustTrusted && *in.Trust != trustNew {
			return errors.New("trust: trusted or new")
		}
		c.Trust = *in.Trust
	}
	if in.DailyLimit != nil {
		if *in.DailyLimit < 1 || *in.DailyLimit > 500 {
			return errors.New("uploads per day: 1 to 500")
		}
		c.DailyLimit = *in.DailyLimit
	}
	if in.MaxIPs != nil {
		if *in.MaxIPs < 1 || *in.MaxIPs > 200 {
			return errors.New("IPs per upload: 1 to 200")
		}
		c.MaxIPs = *in.MaxIPs
	}
	if in.CanRetest != nil {
		c.CanRetest = *in.CanRetest
	}
	if in.Revoked != nil {
		c.Revoked = *in.Revoked
	}
	if in.NewKey {
		c.Key = randHex(24)
	}
	return nil
}

func (a *App) handleIBContribAdd(w http.ResponseWriter, r *http.Request) {
	var in ibContribIn
	if err := decode(r, &in); err != nil {
		jsonErr(w, 400, "bad request")
		return
	}
	a.ibChange(w, func(b *IPBank) error {
		if len(b.Contribs) >= 200 {
			return errors.New("too many tokens")
		}
		c := &IBContrib{ID: randHex(5), Key: randHex(24), Trust: trustNew, DailyLimit: 20, MaxIPs: 30, Created: time.Now().Unix()}
		if in.Name == nil {
			return errors.New("name is required")
		}
		if err := in.apply(c); err != nil {
			return err
		}
		b.Contribs = append(b.Contribs, c)
		return nil
	})
}

func (a *App) handleIBContribEdit(w http.ResponseWriter, r *http.Request) {
	var in ibContribIn
	if err := decode(r, &in); err != nil {
		jsonErr(w, 400, "bad request")
		return
	}
	id := r.PathValue("id")
	a.ibChange(w, func(b *IPBank) error {
		c := b.contrib(id)
		if c == nil {
			return errors.New("token not found")
		}
		return in.apply(c)
	})
}

func (a *App) handleIBContribDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	a.ibChange(w, func(b *IPBank) error {
		for i, c := range b.Contribs {
			if c.ID == id {
				b.Contribs = append(b.Contribs[:i], b.Contribs[i+1:]...)
				return nil
			}
		}
		return errors.New("token not found")
	})
}

// POST api/ipbank/import {op, port, text}: results pasted in the panel
// (counted as the admin's, trusted). Lines without a speed count as working.
func (a *App) handleIBImport(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Op   string `json:"op"`
		Port int    `json:"port"`
		Text string `json:"text"`
	}
	if err := decode(r, &in); err != nil {
		jsonErr(w, 400, "bad request")
		return
	}
	if !validOp(in.Op) {
		jsonErr(w, 400, "choose an operator")
		return
	}
	if in.Port == 0 {
		in.Port = 443
	}
	rs := parseResults(in.Text, in.Port)
	if len(rs) == 0 {
		jsonErr(w, 400, "no IPv4 address found in the text")
		return
	}
	if len(rs) > 200 {
		rs = rs[:200]
	}
	a.ibChange(w, func(b *IPBank) error {
		_, err := b.addResults("admin", true, in.Op, &IBUpload{Results: rs}, time.Now().Unix())
		return err
	})
}

// PUT api/ipbank/entries {keys, enabled, pinned, approve, note}
func (a *App) handleIBEntryEdit(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Keys    []string `json:"keys"`
		Enabled *bool    `json:"enabled"`
		Pinned  *bool    `json:"pinned"`
		Approve bool     `json:"approve"`
		Revive  bool     `json:"revive"` // undo an automatic switch-off
		Note    *string  `json:"note"`
	}
	if err := decode(r, &in); err != nil {
		jsonErr(w, 400, "bad request")
		return
	}
	a.ibChange(w, func(b *IPBank) error {
		for _, k := range in.Keys {
			e := b.entry(k)
			if e == nil {
				continue
			}
			if in.Enabled != nil {
				e.Enabled = *in.Enabled
			}
			if in.Pinned != nil {
				e.Pinned = *in.Pinned
				e.checkAutoOff()
			}
			if in.Approve {
				e.Pending = false
			}
			if in.Revive {
				e.AutoOff = false
			}
			if in.Note != nil {
				n := strings.TrimSpace(*in.Note)
				if len([]rune(n)) > 80 {
					return errors.New("note: at most 80 characters")
				}
				e.Note = n
			}
		}
		return nil
	})
}

// POST api/ipbank/entries/delete {keys}
func (a *App) handleIBEntryDelete(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Keys []string `json:"keys"`
	}
	if err := decode(r, &in); err != nil {
		jsonErr(w, 400, "bad request")
		return
	}
	del := map[string]bool{}
	for _, k := range in.Keys {
		del[k] = true
	}
	a.ibChange(w, func(b *IPBank) error {
		keep := b.Entries[:0]
		for _, e := range b.Entries {
			if !del[e.Key()] {
				keep = append(keep, e)
			}
		}
		b.Entries = keep
		return nil
	})
}

// POST api/ipbank/newpath: a new upload address (every token must be
// handed out again).
func (a *App) handleIBNewPath(w http.ResponseWriter, r *http.Request) {
	a.ibChange(w, func(b *IPBank) error {
		b.Path = randHex(8)
		return nil
	})
}

func (a *App) ibRoutes(mux *http.ServeMux, p string) {
	mux.HandleFunc("GET /ib/{path}/hello", a.handleIBHello)
	mux.HandleFunc("POST /ib/{path}/upload", a.handleIBUpload)
	mux.HandleFunc("GET /ib/{path}/list", a.handleIBList)
	mux.HandleFunc("GET "+p+"api/ipbank", a.api(a.handleIBGet))
	mux.HandleFunc("POST "+p+"api/ipbank/contribs", a.api(a.handleIBContribAdd))
	mux.HandleFunc("PUT "+p+"api/ipbank/contribs/{id}", a.api(a.handleIBContribEdit))
	mux.HandleFunc("DELETE "+p+"api/ipbank/contribs/{id}", a.api(a.handleIBContribDelete))
	mux.HandleFunc("POST "+p+"api/ipbank/import", a.api(a.handleIBImport))
	mux.HandleFunc("PUT "+p+"api/ipbank/entries", a.api(a.handleIBEntryEdit))
	mux.HandleFunc("POST "+p+"api/ipbank/entries/delete", a.api(a.handleIBEntryDelete))
	mux.HandleFunc("POST "+p+"api/ipbank/newpath", a.api(a.handleIBNewPath))
	mux.HandleFunc("POST "+p+"api/ipbank/suspects/delete", a.api(a.handleIBSuspectDelete))
}
