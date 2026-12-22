package main

// Multi-country exits through Psiphon (bepass-org/warp-plus, "cfon" mode).
//
// On the node every ticked country runs its own warp-plus instance
// (sixray-cfon@XX.service) with its own data dir and a local SOCKS5 port.
// warp-plus first opens a WireGuard tunnel to Cloudflare WARP (we give it the
// IPv6 endpoint, so it works on an IPv6-only node) and then runs Psiphon
// inside that tunnel, exiting in the chosen country.
//
// warp-plus v1.2.6 registers its WARP identity through a hard-coded IPv4
// range (141.101.113.0/24), which cannot work on an IPv6-only node. So the
// agent registers the account itself over IPv6 (same code as the node's
// WARP) and writes it as warp-plus's cached identity; warp-plus then loads
// it and never calls the API.
//
// The Iran server downloads the warp-plus release for the node's arch from
// GitHub (SHA-256 from the release's .dgst file), caches it and pushes it to
// the node through the agent API, like the Xray binary.

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	warpPlusRepo     = "bepass-org/warp-plus"
	warpPlusVersion  = "v1.2.6" // latest release, checked 2026-12-22
	nodeWarpPlusPath = "/usr/local/lib/sixray/warp-plus"
	cfonUnitPrefix   = "sixray-cfon@"
	cfonUnitFile     = "sixray-cfon@.service"
)

// SHA-256 of the v1.2.6 release zips (from their .dgst files, 2026-12-22).
var warpPlusZipSHA = map[string]string{
	"amd64": "380d2c8655b33db818adf407c706d52d14c2ab1764e702e91f356a7d7d9c3c98",
	"arm64": "c0b430c117eaa33513fa012aca983303ee88a4bda0f935dc62ff016109e492f3",
}

// Countries warp-plus/Psiphon supports (warp-plus psiphon.Countries, v1.2.6).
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

// ---------- Iran: warp-plus artifact ----------

var dgstRe = regexp.MustCompile(`SHA2-256=\s*([0-9a-fA-F]{64})`)

// warpPlusArtifact downloads warp-plus for arch once (SHA-256 checked) and
// caches it. SIXRAY_WARPPLUS_URL may point to a mirror of the zip (URL or
// local path); then the .dgst next to it is used when it exists.
func (a *App) warpPlusArtifact(arch string) (string, error) {
	zipName := map[string]string{"amd64": "warp-plus_linux-amd64.zip", "arm64": "warp-plus_linux-arm64.zip"}[arch]
	if zipName == "" {
		return "", fmt.Errorf("unsupported architecture %q", arch)
	}
	cdir := filepath.Join(a.dir, "cache", fmt.Sprintf("warp-plus-%s-linux-%s.d", warpPlusVersion, arch))
	dst := filepath.Join(cdir, "warp-plus")
	if elfArch(dst) == arch {
		return dst, nil
	}
	base := fmt.Sprintf("https://github.com/%s/releases/download/%s/%s", warpPlusRepo, warpPlusVersion, zipName)
	zu := base
	if m := os.Getenv("SIXRAY_WARPPLUS_URL"); m != "" {
		zu = strings.ReplaceAll(m, "{arch}", arch)
	}
	var z []byte
	var err error
	if strings.HasPrefix(zu, "http://") || strings.HasPrefix(zu, "https://") {
		z, err = fetchURL(zu, 100<<20, nil)
	} else {
		z, err = os.ReadFile(zu)
	}
	if err != nil {
		return "", fmt.Errorf("warp-plus for %s: %v", arch, err)
	}
	// SHA-256 of the zip: pinned for this version (so a mirror is checked
	// too), and the release's .dgst must agree when it can be read
	want := warpPlusZipSHA[arch]
	if d, derr := fetchURL(zu+".dgst", 1<<14, nil); derr == nil {
		if m := dgstRe.FindSubmatch(d); m != nil {
			got := strings.ToLower(string(m[1]))
			if want != "" && got != want {
				return "", errors.New("warp-plus: the release .dgst does not match the pinned checksum")
			}
			want = got
		}
	}
	if want == "" {
		return "", errors.New("warp-plus: no checksum to verify the download")
	}
	if s := sha256.Sum256(z); hex.EncodeToString(s[:]) != want {
		return "", errors.New("warp-plus: checksum mismatch")
	}
	zr, err := zip.NewReader(bytes.NewReader(z), int64(len(z)))
	if err != nil {
		return "", fmt.Errorf("warp-plus zip: %v", err)
	}
	for _, f := range zr.File {
		if filepath.Base(f.Name) != "warp-plus" {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return "", err
		}
		b, err := io.ReadAll(io.LimitReader(rc, 100<<20))
		rc.Close()
		if err != nil {
			return "", err
		}
		if err := os.MkdirAll(cdir, 0o700); err != nil {
			return "", err
		}
		if err := writeAtomic(dst, b, 0o755); err != nil {
			return "", err
		}
		if elfArch(dst) != arch {
			os.Remove(dst)
			return "", fmt.Errorf("warp-plus: the zip does not hold a linux/%s binary", arch)
		}
		return dst, nil
	}
	return "", errors.New("warp-plus: binary not found in the zip")
}

// ---------- node: one warp-plus per country ----------

type CfonInst struct {
	Port int `json:"port"`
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
}

// warpPlusBin is where the node keeps warp-plus (inside the node dir in tests).
func warpPlusBin() string {
	if os.Getenv("SIXRAY_NODE_DIR") != "" {
		return nodePath("warp-plus")
	}
	return nodeWarpPlusPath
}

func cfonDir(cc string) string { return nodePath(filepath.Join("cfon", cc)) }

func cfonUnitText(bin string) string {
	return `[Unit]
Description=SixRay Psiphon exit %i (warp-plus)
After=network-online.target sixray-node.service
Wants=network-online.target

[Service]
EnvironmentFile=` + nodePath("cfon") + `/%i.env
ExecStart=` + bin + ` --cfon --country %i --bind 127.0.0.1:${CFON_PORT} --endpoint ${CFON_ENDPOINT} --cache-dir ` + nodePath("cfon") + `/%i
Restart=always
RestartSec=15
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=` + nodePath("cfon") + `/%i

[Install]
WantedBy=multi-user.target
`
}

// warpPlusIdentity is the cached identity file warp-plus loads
// (<cache-dir>/primary/wgcf-identity.json).
func warpPlusIdentity(acc *WarpAccount) []byte {
	r := acc.Reserved
	cid := ""
	if len(r) == 3 {
		cid = base64.StdEncoding.EncodeToString([]byte{byte(r[0]), byte(r[1]), byte(r[2])})
	} else {
		cid = base64.StdEncoding.EncodeToString([]byte{0, 0, 0})
	}
	v6 := acc.AddrV6
	if v6 == "" {
		v6 = "2606:4700:110:8000::1" // warp-plus needs some IPv6 interface address
	}
	id := M{
		"private_key": acc.PrivateKey, "key": "", "id": acc.ID, "token": acc.Token,
		"account": M{"account_type": "free", "license": ""},
		"type":    "Android", "model": "PC", "locale": "en_US", "warp_enabled": true, "enabled": true,
		"config": M{
			"client_id": cid,
			// the endpoint actually used is given with --endpoint (IPv6)
			"peers":     []M{{"public_key": acc.PeerPublic, "endpoint": M{"host": warpEndpointV6}}},
			"interface": M{"addresses": M{"v4": acc.AddrV4, "v6": v6}},
		},
	}
	return mustJSON(id)
}

// cfonAllocate gives every wanted country a free local port (TCP and UDP
// checked) and forgets the countries no longer wanted. It returns the
// countries that were removed.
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
	avoid := map[int]bool{c.APIPort: true, c.LinkPort: true, c.ProbePort: true}
	for _, in := range c.Cfon {
		avoid[in.Port] = true
	}
	for _, cc := range want {
		if in := c.Cfon[cc]; in != nil && in.Port > 0 {
			continue
		}
		p := freePort(40000, 50000, avoid)
		if p == 0 {
			continue
		}
		avoid[p] = true
		c.Cfon[cc] = &CfonInst{Port: p}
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
	os.Remove(nodePath(filepath.Join("cfon", cc+".env")))
	os.RemoveAll(cfonDir(cc))
}

// cfonStart makes sure the warp-plus instance for cc runs with the given
// port: identity registered over IPv6, env file written, unit enabled.
func cfonStart(cc string, port int) error {
	if _, err := os.Stat(warpPlusBin()); err != nil {
		return errors.New("warp-plus is not on the node yet (the Iran panel sends it)")
	}
	dir := cfonDir(cc)
	idFile := filepath.Join(dir, "primary", "wgcf-identity.json")
	if _, err := os.Stat(idFile); err != nil {
		acc, err := RegisterWarp()
		if err != nil {
			return fmt.Errorf("WARP registration over IPv6: %v", err)
		}
		if err := os.MkdirAll(filepath.Dir(idFile), 0o700); err != nil {
			return err
		}
		if err := writeAtomic(idFile, warpPlusIdentity(acc), 0o600); err != nil {
			return err
		}
	}
	// always the IPv6 WARP endpoint: the node may have no IPv4 at all
	env := fmt.Sprintf("CFON_PORT=%d\nCFON_ENDPOINT=%s\n", port, warpEndpointV6)
	envFile := nodePath(filepath.Join("cfon", cc+".env"))
	old, _ := os.ReadFile(envFile)
	if err := writeAtomic(envFile, []byte(env), 0o600); err != nil {
		return err
	}
	if os.Getenv("SIXRAY_NODE_DIR") != "" {
		return nil // tests
	}
	unitPath := "/etc/systemd/system/" + cfonUnitFile
	if b, _ := os.ReadFile(unitPath); string(b) != cfonUnitText(warpPlusBin()) {
		_ = writeAtomic(unitPath, []byte(cfonUnitText(warpPlusBin())), 0o644)
		svc("daemon-reload")
	}
	unit := cfonUnitPrefix + cc + ".service"
	svc("enable", unit)
	if string(old) != env || svc("is-active", unit) != "active" {
		svc("restart", unit)
	}
	return nil
}

// cfonReconcile starts/stops warp-plus instances to match c.Cfon. Slow
// (WARP registration), so callers run it in the background.
func (a *nodeAgent) cfonReconcile(removed []string) {
	cfonMu.Lock()
	defer cfonMu.Unlock()
	for _, cc := range removed {
		cfonStop(cc)
		a.mu.Lock()
		delete(a.cfon, cc)
		a.mu.Unlock()
	}
	a.mu.Lock()
	inst := map[string]int{}
	for cc, in := range a.conf.Cfon {
		inst[cc] = in.Port
	}
	a.mu.Unlock()
	for cc, port := range inst {
		err := cfonStart(cc, port)
		a.mu.Lock()
		s := a.cfon[cc]
		s.Port = port
		if err != nil {
			s.OK, s.Error = false, err.Error()
		} else if !s.OK {
			s.Error = "starting… (Psiphon needs up to a minute)"
		}
		a.cfon[cc] = s
		a.mu.Unlock()
	}
	// give Psiphon time to connect, then probe
	go func() {
		for _, d := range []time.Duration{20 * time.Second, 40 * time.Second, 60 * time.Second} {
			time.Sleep(d)
			a.cfonProbeAll()
		}
	}()
}

// cfonProbe checks one country through its local SOCKS port.
func (a *nodeAgent) cfonProbe(cc string) CfonStatus {
	a.mu.Lock()
	in := a.conf.Cfon[cc]
	s := a.cfon[cc]
	a.mu.Unlock()
	if in == nil {
		return s
	}
	s.Port = in.Port
	if os.Getenv("SIXRAY_NODE_DIR") == "" {
		s.Active = svc("is-active", cfonUnitPrefix+cc+".service") == "active"
	}
	s.Checked = time.Now().Unix()
	ip, loc, err := cfTraceLoc(probeClient(in.Port), "https://www.cloudflare.com/cdn-cgi/trace")
	if err != nil {
		s.OK, s.IP, s.Loc = false, "", ""
		s.Error = err.Error()
		if !s.Active {
			s.Error = "warp-plus is not running: " + lastLines(journal(cfonUnitPrefix+cc+".service"), 2)
		}
	} else {
		s.OK, s.IP, s.Loc, s.Error = true, ip, loc, ""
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
// one country, measured on the node.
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
		r.Error = "no answer through " + cc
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

// cfonWatchdog runs after each probe round: an instance that is down or
// failed to register is set up again, one that runs but has not answered
// three rounds in a row is restarted.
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
		} else if a.cfFail[cc] >= 3 {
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
