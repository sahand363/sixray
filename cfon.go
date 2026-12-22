package main

// Multi-country exits through Psiphon.
//
// Since 0.2.2 every ticked country runs its own Psiphon client
// (psiphon-tunnel-core, built into the sixray binary: `sixray psiphon run`)
// as sixray-psiphon@XX.service, with its own data dir and local SOCKS/HTTP
// ports. Psiphon reaches its (IPv4) servers through a local SOCKS inbound of
// the node's Xray that goes straight into the node's WARP outbound, so it
// works on an IPv6-only node. 0.2.0/0.2.1 used warp-plus (--cfon), whose own
// WARP tunnel failed on real IPv6-only nodes; its units, binary and data are
// removed when the new agent starts (cfonMigrate).

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	cfonUnitPrefix = "sixray-psiphon@"
	cfonUnitFile   = "sixray-psiphon@.service"
	// 0.2.0/0.2.1 (warp-plus), removed by cfonMigrate
	oldCfonUnitPrefix = "sixray-cfon@"
	oldCfonUnitFile   = "sixray-cfon@.service"
	oldWarpPlusPath   = "/usr/local/lib/sixray/warp-plus"
)

// Countries offered (the Psiphon list warp-plus v1.2.6 used, unchanged so
// existing ticks and links stay valid).
var cfonCountries = []struct{ Code, Name string }{
	{"AT", "Austria"}, {"AU", "Australia"}, {"BE", "Belgium"}, {"BG", "Bulgaria"}, {"CA", "Canada"},
	{"CH", "Switzerland"}, {"CZ", "Czechia"}, {"DE", "Germany"}, {"DK", "Denmark"}, {"EE", "Estonia"},
	{"ES", "Spain"}, {"FI", "Finland"}, {"FR", "France"}, {"GB", "United Kingdom"}, {"HR", "Croatia"},
	{"HU", "Hungary"}, {"IE", "Ireland"}, {"IN", "India"}, {"IT", "Italy"}, {"JP", "Japan"},
	{"LV", "Latvia"}, {"NL", "Netherlands"}, {"NO", "Norway"}, {"PL", "Poland"}, {"PT", "Portugal"},
	{"RO", "Romania"}, {"RS", "Serbia"}, {"SE", "Sweden"}, {"SG", "Singapore"}, {"SK", "Slovakia"},
	{"US", "United States"},
}

func validCountry(cc string) bool {
	for _, c := range cfonCountries {
		if c.Code == cc {
			return true
		}
	}
	return false
}

// normCountries upper-cases, drops unknown codes and duplicates, sorts.
func normCountries(in []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, c := range in {
		c = strings.ToUpper(strings.TrimSpace(c))
		if validCountry(c) && !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	sort.Strings(out)
	return out
}

// flagEmoji turns "DE" into 🇩🇪.
func flagEmoji(cc string) string {
	if len(cc) != 2 {
		return ""
	}
	r := []rune{}
	for _, ch := range strings.ToUpper(cc) {
		r = append(r, 0x1F1E6+(ch-'A'))
	}
	return string(r)
}

// ---------- derived secrets ----------

// derivedUUID makes a stable UUID from a secret and a label, so each egress
// path of a node (and each country copy of a client) has its own identity
// without storing more secrets in state.json.
func derivedUUID(seed, label string) string {
	s := sha256.Sum256([]byte("sixray|" + seed + "|" + label))
	b := s[:16]
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

func derivedPass(seed, label string) string {
	s := sha256.Sum256([]byte("sixray-pw|" + seed + "|" + label))
	return hex.EncodeToString(s[:12])
}

// Egress paths of a node link. "iran" (the node's original user) is the
// WARP path: IPv6 direct + IPv4 via WARP.
const (
	pathV6     = "v6"
	cfonPrefix = "cf-"
)

func countryEmail(clientName, cc string) string { return clientName + "~" + cc }

// ---------- node: one Psiphon client per country ----------

type CfonInst struct {
	Port     int `json:"port"`               // local SOCKS port of this country's Psiphon
	HTTPPort int `json:"httpPort,omitempty"` // local HTTP proxy port (since 0.2.2)
}

// CfonStatus is what the agent reports for one country.
type CfonStatus struct {
	Port    int    `json:"port"`
	Active  bool   `json:"active"` // systemd unit running
	OK      bool   `json:"ok"`     // last probe through it worked
	IP      string `json:"ip,omitempty"`
	Loc     string `json:"loc,omitempty"` // country Cloudflare sees
	Error   string `json:"error,omitempty"`
	Checked int64  `json:"checked,omitempty"`
	// since 0.2.2 (Psiphon run by SixRay itself)
	Phase string `json:"phase,omitempty"` // starting | connecting | ok | down | error
	Last  string `json:"last,omitempty"`  // last line Psiphon reported
	Since int64  `json:"since,omitempty"` // when this Psiphon process started
}

func cfonDir(cc string) string { return nodePath(filepath.Join(psiDirName, cc)) }

const psiDirName = "psiphon"

// sixrayBin: the binary the Psiphon units run (the agent's own binary).
func sixrayBin() string {
	if p := selfBin(); p != "" && os.Getenv("SIXRAY_NODE_DIR") == "" {
		return p
	}
	return "/usr/local/bin/sixray"
}

func psiUnitText(bin string) string {
	d := nodePath(psiDirName)
	return `[Unit]
Description=SixRay Psiphon exit %i (through WARP)
After=network-online.target ` + nodeXrayUnit + `.service ` + nodeUnit + `.service
Wants=network-online.target

[Service]
EnvironmentFile=` + d + `/%i.env
ExecStart=` + bin + ` psiphon run --country %i --dir ` + d + `/%i --socks ${PSI_SOCKS} --http ${PSI_HTTP} --upstream ${PSI_UPSTREAM}
Restart=always
RestartSec=10
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=` + d + `/%i

[Install]
WantedBy=multi-user.target
`
}

// psiEnv is the per-country env file. The agent version is in it, so an
// agent update restarts every Psiphon on the new binary.
func psiEnv(in *CfonInst, upPort int) string {
	return fmt.Sprintf("PSI_SOCKS=%d\nPSI_HTTP=%d\nPSI_UPSTREAM=socks5://127.0.0.1:%d\nPSI_AGENT=%s\n", in.Port, in.HTTPPort, upPort, version)
}

// cfonAllocate gives every wanted country free local ports (SOCKS and HTTP,
// TCP and UDP checked), the node one upstream SOCKS port for all Psiphons,
// and forgets the countries no longer wanted. It returns the countries that
// were removed.
func cfonAllocate(c *NodeConf, want []string) (removed []string) {
	if c.Cfon == nil {
		c.Cfon = map[string]*CfonInst{}
	}
	wanted := map[string]bool{}
	for _, cc := range want {
		wanted[cc] = true
	}
	for cc := range c.Cfon {
		if !wanted[cc] {
			removed = append(removed, cc)
			delete(c.Cfon, cc)
		}
	}
	avoid := map[int]bool{c.APIPort: true, c.LinkPort: true, c.ProbePort: true, c.PsiUpPort: true}
	for _, in := range c.Cfon {
		avoid[in.Port], avoid[in.HTTPPort] = true, true
	}
	pick := func() int {
		p := freePort(40000, 50000, avoid)
		if p > 0 {
			avoid[p] = true
		}
		return p
	}
	if len(want) > 0 && c.PsiUpPort == 0 {
		c.PsiUpPort = pick()
	}
	for _, cc := range want {
		in := c.Cfon[cc]
		if in == nil || in.Port == 0 {
			p := pick()
			if p == 0 {
				continue
			}
			in = &CfonInst{Port: p}
			c.Cfon[cc] = in
		}
		if in.HTTPPort == 0 {
			in.HTTPPort = pick()
		}
	}
	sort.Strings(removed)
	return removed
}

func cfonWanted(c *NodeConf) []string {
	if c.Link == nil {
		return nil
	}
	return normCountries(c.Link.Countries)
}

var cfonMu sync.Mutex

func cfonStop(cc string) {
	if os.Getenv("SIXRAY_NODE_DIR") == "" {
		svc("disable", "--now", cfonUnitPrefix+cc+".service")
	}
	os.Remove(nodePath(filepath.Join(psiDirName, cc+".env")))
	os.RemoveAll(cfonDir(cc))
}

// cfonMigrate removes what 0.2.0/0.2.1 set up for countries (warp-plus
// units, binary, identities). Safe to run every start.
func cfonMigrate() {
	old := nodePath("cfon")
	_, e1 := os.Stat(old)
	_, e2 := os.Stat(oldWarpPlusPath)
	_, e3 := os.Stat("/etc/systemd/system/" + oldCfonUnitFile)
	if e1 != nil && e2 != nil && e3 != nil {
		return
	}
	if os.Getenv("SIXRAY_NODE_DIR") == "" {
		units := map[string]bool{}
		out, _ := run(10*time.Second, "systemctl", "list-units", "--all", "--plain", "--no-legend", oldCfonUnitPrefix+"*")
		for _, l := range strings.Split(out, "\n") {
			if f := strings.Fields(l); len(f) > 0 && strings.HasPrefix(f[0], oldCfonUnitPrefix) {
				units[f[0]] = true
			}
		}
		if ents, err := os.ReadDir("/etc/systemd/system/multi-user.target.wants"); err == nil {
			for _, e := range ents {
				if strings.HasPrefix(e.Name(), oldCfonUnitPrefix) {
					units[e.Name()] = true
				}
			}
		}
		for u := range units {
			svc("disable", "--now", u)
		}
		os.Remove("/etc/systemd/system/" + oldCfonUnitFile)
		svc("daemon-reload")
		os.Remove(oldWarpPlusPath)
		log.Printf("removed the old warp-plus country exits (%d units); countries now run on Psiphon directly", len(units))
	}
	os.RemoveAll(old)
}

// cfonStart makes sure the Psiphon instance for cc runs with its ports:
// env file written, unit enabled, restarted when anything changed.
func cfonStart(cc string, in *CfonInst, upPort int) error {
	if upPort == 0 {
		return errors.New("no upstream port for Psiphon yet")
	}
	dir := cfonDir(cc)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	env := psiEnv(in, upPort)
	envFile := nodePath(filepath.Join(psiDirName, cc+".env"))
	old, _ := os.ReadFile(envFile)
	if err := writeAtomic(envFile, []byte(env), 0o600); err != nil {
		return err
	}
	if os.Getenv("SIXRAY_NODE_DIR") != "" {
		return nil // tests
	}
	unitPath := "/etc/systemd/system/" + cfonUnitFile
	if b, _ := os.ReadFile(unitPath); string(b) != psiUnitText(sixrayBin()) {
		_ = writeAtomic(unitPath, []byte(psiUnitText(sixrayBin())), 0o644)
		svc("daemon-reload")
	}
	unit := cfonUnitPrefix + cc + ".service"
	svc("enable", unit)
	if string(old) != env || svc("is-active", unit) != "active" {
		// a fresh status file, so the panel does not show the old run's state
		os.Remove(psiStatusPath(dir))
		svc("restart", unit)
	}
	return nil
}

// cfonReconcile starts/stops Psiphon instances to match c.Cfon.
func (a *nodeAgent) cfonReconcile(removed []string) {
	cfonMu.Lock()
	defer cfonMu.Unlock()
	cfonMigrate()
	for _, cc := range removed {
		cfonStop(cc)
		a.mu.Lock()
		delete(a.cfon, cc)
		a.mu.Unlock()
	}
	a.mu.Lock()
	inst := map[string]CfonInst{}
	for cc, in := range a.conf.Cfon {
		inst[cc] = *in
	}
	up := a.conf.PsiUpPort
	a.mu.Unlock()
	for cc, in := range inst {
		in := in
		err := cfonStart(cc, &in, up)
		a.mu.Lock()
		s := a.cfon[cc]
		s.Port = in.Port
		if err != nil {
			s.OK, s.Phase, s.Error = false, "error", err.Error()
		} else if !s.OK {
			s.Phase, s.Error = "starting", "Psiphon starting… (the first connect can take a few minutes)"
		}
		a.cfon[cc] = s
		a.mu.Unlock()
	}
	if len(inst) == 0 {
		return
	}
	// give Psiphon time to connect, then probe
	go func() {
		for _, d := range []time.Duration{20 * time.Second, 40 * time.Second, 60 * time.Second, 120 * time.Second} {
			time.Sleep(d)
			a.cfonProbeAll()
		}
	}()
}

// cfonExplain turns a failed probe plus what Psiphon itself reports into
// one clear line for the panel (instead of a raw "connection refused").
func cfonExplain(cc string, active bool, ps *PsiStatus, probeErr error, warpOK bool, journalTail string) (phase, msg string) {
	if !active {
		m := "Psiphon is not running"
		if ps != nil && ps.Message != "" {
			m += ": " + ps.Message
		} else if j := strings.TrimSpace(journalTail); j != "" {
			m += ": " + j
		}
		return "down", m
	}
	if ps == nil {
		return "starting", "Psiphon starting…"
	}
	warpNote := ""
	if !warpOK {
		warpNote = " (WARP on this node is down, and Psiphon reaches its servers through WARP)"
	}
	switch ps.State {
	case "starting", "connecting":
		m := "Psiphon connecting…"
		if ps.Since > 0 {
			m += fmt.Sprintf(" %s", (time.Duration(time.Now().Unix()-ps.Since) * time.Second).Round(time.Second))
		}
		if len(ps.Regions) > 0 && !slicesContains(ps.Regions, cc) {
			m += " · no Psiphon server in " + cc + " right now (available: " + strings.Join(ps.Regions, " ") + ")"
		}
		if warpNote == "" && strings.Contains(ps.Message, "proxyconnect") {
			warpNote = " (Psiphon cannot use the node's Xray SOCKS way into WARP; check sixray-xray)"
		}
		return "connecting", m + warpNote
	case "error":
		return "error", "Psiphon: " + ps.Message + warpNote
	case "connected":
		e := "test request failed"
		if probeErr != nil {
			e = probeErr.Error()
			if strings.Contains(e, "connection refused") {
				e = "its local port does not answer"
			}
		}
		return "error", "Psiphon is connected but the test through it failed: " + e + warpNote
	}
	return "down", "Psiphon: " + orDefault(ps.Message, ps.State) + warpNote
}

func slicesContains(l []string, x string) bool {
	for _, v := range l {
		if v == x {
			return true
		}
	}
	return false
}

// cfonProbe checks one country through its local SOCKS port.
func (a *nodeAgent) cfonProbe(cc string) CfonStatus {
	a.mu.Lock()
	in := a.conf.Cfon[cc]
	s := a.cfon[cc]
	warpOK := a.warpOK || a.warpAt == 0
	a.mu.Unlock()
	if in == nil {
		return s
	}
	s.Port = in.Port
	unit := cfonUnitPrefix + cc + ".service"
	s.Active = true
	if os.Getenv("SIXRAY_NODE_DIR") == "" {
		s.Active = svc("is-active", unit) == "active"
	}
	ps, _ := readPsiStatus(cfonDir(cc))
	s.Last, s.Since = "", 0
	if ps != nil {
		s.Last, s.Since = ps.Message, ps.Since
	}
	s.Checked = time.Now().Unix()
	var ip, loc string
	err := errors.New("not tried")
	if s.Active {
		ip, loc, err = cfTraceLoc(probeClient(in.Port), "https://www.cloudflare.com/cdn-cgi/trace")
	}
	if err != nil {
		s.OK, s.IP, s.Loc = false, "", ""
		jt := ""
		if !s.Active && os.Getenv("SIXRAY_NODE_DIR") == "" {
			jt = lastLines(journal(unit), 2)
		}
		s.Phase, s.Error = cfonExplain(cc, s.Active, ps, err, warpOK, jt)
	} else {
		s.OK, s.IP, s.Loc, s.Error, s.Phase = true, ip, loc, "", "ok"
		if loc != "" && loc != cc {
			s.Error = "exit is in " + loc + ", not " + cc
		}
	}
	a.mu.Lock()
	if a.conf.Cfon[cc] != nil {
		a.cfon[cc] = s
	}
	a.mu.Unlock()
	return s
}

func (a *nodeAgent) cfonProbeAll() {
	a.mu.Lock()
	ccs := []string{}
	for cc := range a.conf.Cfon {
		ccs = append(ccs, cc)
	}
	a.mu.Unlock()
	var wg sync.WaitGroup
	for _, cc := range ccs {
		wg.Add(1)
		go func(cc string) { defer wg.Done(); a.cfonProbe(cc) }(cc)
	}
	wg.Wait()
}

func journal(unit string) string {
	out, _ := run(5*time.Second, "journalctl", "-u", unit, "-n", "5", "--no-pager", "-o", "cat")
	return out
}

// cfTraceLoc fetches a Cloudflare trace and returns the ip and loc fields.
func cfTraceLoc(c *http.Client, u string) (ip, loc string, err error) {
	f, err := cfTraceFields(c, u)
	if err != nil {
		return "", "", err
	}
	return f["ip"], f["loc"], nil
}

// cfonTest: ping (time to a Cloudflare trace) and download speed through
// one country's Psiphon, measured on the node.
func (a *nodeAgent) cfonTest(cc string) TestResult {
	r := TestResult{At: time.Now().Unix(), Country: cc}
	a.mu.Lock()
	in := a.conf.Cfon[cc]
	a.mu.Unlock()
	if in == nil {
		r.Error = "country not enabled on this node"
		return r
	}
	var lg strings.Builder
	pc := probeClient(in.Port)
	pc.Timeout = 30 * time.Second
	var best time.Duration
	for i := 0; i < 3; i++ {
		t0 := time.Now()
		ip, loc, err := cfTraceLoc(pc, "https://www.cloudflare.com/cdn-cgi/trace")
		if err != nil {
			fmt.Fprintf(&lg, "trace %d: %v\n", i+1, err)
			continue
		}
		d := time.Since(t0)
		if best == 0 || d < best {
			best = d
		}
		r.IPv4Out, r.Loc = ip, loc
	}
	if best == 0 {
		s := a.cfonProbe(cc)
		r.Error = "no answer through " + cc
		if s.Error != "" {
			r.Error += ": " + s.Error
		}
		if s.Last != "" {
			fmt.Fprintf(&lg, "Psiphon says: %s\n", s.Last)
		}
		r.Log = lg.String()
		return r
	}
	r.ProxyMs = float64(best.Milliseconds())
	fmt.Fprintf(&lg, "Exit %s (Cloudflare sees country %s), request time %.0f ms\n", r.IPv4Out, orDefault(r.Loc, "?"), r.ProxyMs)
	const size = 10_000_000
	pc.Timeout = 40 * time.Second
	t1 := time.Now()
	resp, err := pc.Get(fmt.Sprintf("https://speed.cloudflare.com/__down?bytes=%d", size))
	if err == nil {
		got, _ := io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if secs := time.Since(t1).Seconds(); got > 0 && secs > 0 {
			r.SpeedMbps = float64(got) * 8 / secs / 1e6
			fmt.Fprintf(&lg, "Download %s in %.1fs: %.1f Mbps\n", fmtBytes(got), secs, r.SpeedMbps)
		}
	} else {
		fmt.Fprintf(&lg, "Speed test failed: %v\n", err)
	}
	r.Log = lg.String()
	go a.cfonProbe(cc)
	return r
}

func copyCfon(m map[string]*CfonInst) map[string]*CfonInst {
	out := make(map[string]*CfonInst, len(m))
	for k, v := range m {
		x := *v
		out[k] = &x
	}
	return out
}

// cfonWatchdog runs after each probe round: an instance that is not
// running is set up again, one that runs but has not answered three rounds
// in a row (and is not simply still connecting) is restarted.
func (a *nodeAgent) cfonWatchdog() {
	a.mu.Lock()
	if a.cfFail == nil {
		a.cfFail = map[string]int{}
	}
	fix, restart := false, []string{}
	for cc := range a.conf.Cfon {
		s := a.cfon[cc]
		if s.OK {
			a.cfFail[cc] = 0
			continue
		}
		a.cfFail[cc]++
		if !s.Active {
			fix = true
		} else if a.cfFail[cc] >= 3 && (s.Phase != "connecting" || time.Now().Unix()-s.Since > 20*60) {
			// Psiphon retries by itself while connecting; restart it only
			// when it is stuck in an error, or connecting for 20+ minutes
			a.cfFail[cc] = 0
			restart = append(restart, cc)
		}
	}
	a.mu.Unlock()
	if os.Getenv("SIXRAY_NODE_DIR") != "" {
		return
	}
	for _, cc := range restart {
		svc("restart", cfonUnitPrefix+cc+".service")
	}
	if fix {
		go a.cfonReconcile(nil)
	}
}
