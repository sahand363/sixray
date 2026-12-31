package main

// "Maybe clean" IPs (since 0.5.11). SixSpeed 0.6.4 sends, with a run, the
// IPs that answered the TLS handshake but did not pass the tunnel check
// (or worked but were not download-tested). They are kept per operator in
// a list of their own: never in the healthy list, never in links or
// subscriptions. GET /list hands them out so SixSpeed's "Retest bank"
// tries them again. One working result moves an IP to the normal list
// (with the usual pending / trust rules); one that fails in 4 different
// runs on at least 2 days (Tehran time) is deleted. Suspicious runs (most
// likely a VPN) add nothing and count nothing; weak runs add suspects but
// their failures do not count.

import (
	"errors"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"time"
)

type IBSuspectFail struct {
	At      int64  `json:"at"`
	Session string `json:"session"`
}

type IBSuspect struct {
	IP       string          `json:"ip"`
	Port     int             `json:"port"`
	Op       string          `json:"op"`
	By       string          `json:"by"`
	Added    int64           `json:"added"`
	LastSeen int64           `json:"lastSeen"`
	Seen     int             `json:"seen"` // runs that reported it
	Fails    []IBSuspectFail `json:"fails,omitempty"`
}

func (s *IBSuspect) Key() string { return ibKey(s.Op, s.IP, s.Port) }

const (
	ibMaxSuspects       = 5000
	ibMaxSuspectsUpload = 300
	ibSuspectFailRuns   = 4
	ibSuspectFailDays   = 2
)

func (b *IPBank) suspectIdx(key string) int {
	for i, s := range b.Suspects {
		if s.Key() == key {
			return i
		}
	}
	return -1
}

func (b *IPBank) dropSuspect(i int) {
	b.Suspects = append(b.Suspects[:i], b.Suspects[i+1:]...)
}

// dead: failed in enough different runs on enough days.
func (s *IBSuspect) dead() bool {
	sess, days := map[string]bool{}, map[string]bool{}
	tehran := time.FixedZone("IRST", 3*3600+1800)
	for _, f := range s.Fails {
		sess[f.Session] = true
		days[time.Unix(f.At, 0).In(tehran).Format("2006-01-02")] = true
	}
	return len(sess) >= ibSuspectFailRuns && len(days) >= ibSuspectFailDays
}

func cleanIPv4(ip string) (string, bool) {
	a, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil || !a.Unmap().Is4() {
		return "", false
	}
	a = a.Unmap()
	if !a.IsGlobalUnicast() || a.IsPrivate() {
		return "", false
	}
	return a.String(), true
}

// suspectResult: a result of this run for an IP on the suspect list.
// ok = it worked: it leaves the list (the caller adds it to the bank).
func (b *IPBank) suspectResult(op string, r IBResult, s *IBSession) {
	i := b.suspectIdx(ibKey(op, r.IP, r.Port))
	if i < 0 || s.Susp {
		return
	}
	if r.OK {
		b.dropSuspect(i)
		return
	}
	if s.Weak {
		return
	}
	sp := b.Suspects[i]
	for _, f := range sp.Fails {
		if f.Session == s.ID {
			return
		}
	}
	sp.Fails = append(sp.Fails, IBSuspectFail{At: s.At, Session: s.ID})
	if len(sp.Fails) > 10 {
		sp.Fails = sp.Fails[len(sp.Fails)-10:]
	}
	if sp.dead() {
		b.dropSuspect(i)
	}
}

// addSuspects puts the run's suspects on the list; returns how many are new.
func (b *IPBank) addSuspects(by, op string, port int, ips []string, s *IBSession) int {
	if s.Susp || len(ips) == 0 {
		return 0
	}
	if port < 1 || port > 65535 {
		port = 443
	}
	if len(ips) > ibMaxSuspectsUpload {
		ips = ips[:ibMaxSuspectsUpload]
	}
	added := 0
	for _, raw := range ips {
		ip, ok := cleanIPv4(raw)
		if !ok {
			continue
		}
		k := ibKey(op, ip, port)
		if b.entry(k) != nil {
			continue // already in the bank
		}
		if i := b.suspectIdx(k); i >= 0 {
			if b.Suspects[i].LastSeen != s.At {
				b.Suspects[i].LastSeen = s.At
				b.Suspects[i].Seen++
			}
			continue
		}
		if len(b.Suspects) >= ibMaxSuspects {
			b.dropOldestSuspect()
		}
		b.Suspects = append(b.Suspects, &IBSuspect{IP: ip, Port: port, Op: op, By: by, Added: s.At, LastSeen: s.At, Seen: 1})
		added++
	}
	return added
}

func (b *IPBank) dropOldestSuspect() {
	if len(b.Suspects) == 0 {
		return
	}
	j := 0
	for i, s := range b.Suspects {
		if s.LastSeen < b.Suspects[j].LastSeen {
			j = i
		}
	}
	b.dropSuspect(j)
}

// SuspectsOf: one operator's suspects (all when op is ""), the most
// promising first: fewest failures, then most often seen, then newest.
func (b *IPBank) SuspectsOf(op string) []*IBSuspect {
	var out []*IBSuspect
	for _, s := range b.Suspects {
		if op == "" || s.Op == op {
			out = append(out, s)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, c := out[i], out[j]
		if len(a.Fails) != len(c.Fails) {
			return len(a.Fails) < len(c.Fails)
		}
		if a.Seen != c.Seen {
			return a.Seen > c.Seen
		}
		return a.LastSeen > c.LastSeen
	})
	return out
}

// fixBadPaste removes what the paste parser of 0.5.9 / 0.5.10 got wrong:
// IPs added by hand whose every working test has no ping and a speed of
// 100 Mbps or more (a number of the settings column stuck to the speed,
// such as 10-20 + 18.70 Mbps = 2018.70). Runs once.
func (b *IPBank) fixBadPaste() {
	if b.Fixed >= 1 {
		return
	}
	keep := b.Entries[:0]
	for _, e := range b.Entries {
		bad, okN := e.By == "admin", 0
		for _, t := range e.Tests {
			if t.By != "admin" {
				bad = false
			}
			if t.OK {
				okN++
				if t.PingMs != 0 || t.Mbps < 100 {
					bad = false
				}
			}
		}
		if !bad || okN == 0 {
			keep = append(keep, e)
		}
	}
	b.Entries = keep
	b.Fixed = 1
}

// POST api/ipbank/suspects/delete {keys}, or {op} for one operator's
// whole list ({all: true} for every operator)
func (a *App) handleIBSuspectDelete(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Keys []string `json:"keys"`
		Op   string   `json:"op"`
		All  bool     `json:"all"`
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
		keep := b.Suspects[:0]
		for _, s := range b.Suspects {
			if !(in.All || del[s.Key()] || (in.Op != "" && s.Op == in.Op)) {
				keep = append(keep, s)
			}
		}
		b.Suspects = keep
		return nil
	})
}

// addVPNRun: a run made with a VPN on (since 0.5.14). Its working IPs and
// its suspects go to the "maybe clean" list (by port); nothing goes to the
// healthy list and no test is stored, so its speeds rank nothing. IPs
// already in the bank are left alone.
func (b *IPBank) addVPNRun(by, op string, u *IBUpload, now int64) (IBOutcome, error) {
	out := IBOutcome{Op: op, VPN: true}
	byPort := map[int][]string{}
	add := func(ip string, port int) {
		if port == 0 {
			port = u.Port
		}
		if port < 1 || port > 65535 {
			port = 443
		}
		byPort[port] = append(byPort[port], ip)
	}
	rs := u.Results
	if u.Ref != nil {
		rs = append(append([]IBResult{}, rs...), *u.Ref)
	}
	for _, r := range rs {
		if r.OK {
			add(r.IP, r.Port)
		}
	}
	for _, ip := range u.Suspects {
		add(ip, 0)
	}
	if len(byPort) == 0 {
		return out, errors.New("no valid results")
	}
	s := &IBSession{ID: randHex(6), At: now, By: by, Op: op, Scanned: u.Scanned, Passed: u.Passed, VPN: true}
	ports := make([]int, 0, len(byPort))
	for p := range byPort {
		ports = append(ports, p)
	}
	sort.Ints(ports)
	taken := 0
	for _, p := range ports {
		seen := map[string]bool{}
		for _, raw := range byPort[p] {
			ip, ok := cleanIPv4(raw)
			if ok && !seen[ip] && b.entry(ibKey(op, ip, p)) == nil {
				seen[ip] = true
				taken++
			}
		}
		s.Suspect += b.addSuspects(by, op, p, byPort[p], s)
	}
	b.Sessions = append(b.Sessions, s)
	if len(b.Sessions) > ibMaxSessions {
		b.Sessions = b.Sessions[len(b.Sessions)-ibMaxSessions:]
	}
	out.OK, out.Session, out.Suspect, out.VPNAsSuspects = true, s.ID, s.Suspect, taken
	return out, nil
}
