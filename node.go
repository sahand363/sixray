package main

// `sixray node …` — the agent on a foreign server that has only IPv6.
// It runs its own xray (sixray-xray.service) with the Reality link from Iran
// as inbound and two exits: IPv6 destinations go out directly, everything
// IPv4 (and names without AAAA) goes through Cloudflare WARP. The Iran panel
// talks to it over a token-protected HTTPS API on IPv6 with a pinned
// certificate. Everything the node does uses IPv6 only.

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	nodeDir      = "/etc/sixray-node"
	nodeXrayBin  = "/usr/local/lib/sixray/xray"
	nodeXrayUnit = "sixray-xray"
	nodeUnit     = "sixray-node"
)

// LinkConfig is what Iran pushes: the Reality (or XHTTP+Reality) link.
type LinkConfig struct {
	Transport   string `json:"transport"`
	LinkPort    int    `json:"linkPort"`
	UUID        string `json:"uuid"`
	RealityPriv string `json:"realityPriv"`
	ShortID     string `json:"shortId"`
	SNI         string `json:"sni"`
	Dest        string `json:"dest"`
	XHTTPPath   string `json:"xhttpPath"`
	IPv4Block   *bool  `json:"ipv4Block,omitempty"`
	// since 0.2.0: extra link users, one per egress path ("v6", "cf-DE"),
	// and the Psiphon countries to run
	Paths     []LinkPath `json:"paths,omitempty"`
	Countries []string   `json:"countries,omitempty"`
}

type LinkPath struct {
	Name string `json:"name"` // v6 | cf-XX
	UUID string `json:"uuid"`
}

type NodeConf struct {
	Token     string               `json:"token"`
	APIPort   int                  `json:"apiPort"`
	LinkPort  int                  `json:"linkPort"`
	ProbePort int                  `json:"probePort"` // local socks used to check WARP
	CertFP    string               `json:"certFp"`
	Link      *LinkConfig          `json:"link,omitempty"`
	Warp      *WarpAccount         `json:"warp,omitempty"`
	IPv4Block bool                 `json:"ipv4Block"`
	XrayBin   string               `json:"xrayBin"`
	Cfon      map[string]*CfonInst `json:"cfon,omitempty"` // Psiphon exits: country -> local SOCKS port
}

func nodePath(f string) string {
	d := os.Getenv("SIXRAY_NODE_DIR")
	if d == "" {
		d = nodeDir
	}
	return filepath.Join(d, f)
}

func loadNodeConf() (*NodeConf, error) {
	b, err := os.ReadFile(nodePath("node.json"))
	if err != nil {
		return nil, err
	}
	c := &NodeConf{}
	return c, json.Unmarshal(b, c)
}

func saveNodeConf(c *NodeConf) error {
	b, _ := json.MarshalIndent(c, "", "  ")
	return writeAtomic(nodePath("node.json"), b, 0o600)
}

func (c *NodeConf) xray() string {
	if c.XrayBin != "" {
		return c.XrayBin
	}
	return nodeXrayBin
}

// ---------- node xray config ----------

func BuildNodeConfig(c *NodeConf) M {
	inbounds := []M{}
	paths := map[string]bool{}
	if l := c.Link; l != nil && l.UUID != "" {
		users := []M{{"id": l.UUID, "email": "iran"}}
		for _, p := range l.Paths {
			if p.UUID == "" || p.UUID == l.UUID || paths[p.Name] {
				continue
			}
			if p.Name != pathV6 && !strings.HasPrefix(p.Name, cfonPrefix) {
				continue
			}
			paths[p.Name] = true
			users = append(users, M{"id": p.UUID, "email": p.Name})
		}
		ss := M{"security": "reality", "realitySettings": M{
			"show": false, "target": orDefault(l.Dest, l.SNI+":443"), "xver": 0,
			"serverNames": []string{l.SNI}, "privateKey": l.RealityPriv, "shortIds": []string{l.ShortID},
		}}
		if l.Transport == "xhttp" {
			ss["network"] = "xhttp"
			ss["xhttpSettings"] = M{"path": l.XHTTPPath, "mode": "auto"}
		} else {
			ss["network"] = "tcp"
			for _, u := range users {
				u["flow"] = "xtls-rprx-vision"
			}
		}
		inbounds = append(inbounds, M{"tag": "link", "listen": "::", "port": c.LinkPort, "protocol": "vless",
			"settings": M{"clients": users, "decryption": "none"}, "streamSettings": ss,
			"sniffing": M{"enabled": true, "destOverride": []string{"http", "tls", "quic"}, "routeOnly": true}})
	}
	if c.ProbePort > 0 {
		inbounds = append(inbounds, M{"tag": "probe", "listen": "127.0.0.1", "port": c.ProbePort, "protocol": "socks",
			"settings": M{"auth": "noauth", "udp": false}})
	}
	outbounds := []M{
		// IPv6 destinations: straight out of this server
		{"tag": "direct", "protocol": "freedom", "settings": M{},
			"streamSettings": M{"sockopt": M{"domainStrategy": "ForceIPv6"}}},
	}
	rest := "block"
	if c.Warp != nil {
		outbounds = append(outbounds, warpOutbound(c.Warp))
		rest = "warp"
	}
	rules := []M{}
	// Psiphon countries: everything TCP of that path goes to its warp-plus
	// SOCKS port (names stay names, Psiphon resolves them in the country).
	// Psiphon carries no UDP: QUIC (udp/443) is refused so apps fall back
	// to TCP at once, other UDP (DNS, games) leaves through plain WARP.
	ccs := []string{}
	for name := range paths {
		if cc, ok := strings.CutPrefix(name, cfonPrefix); ok {
			ccs = append(ccs, cc)
		}
	}
	sort.Strings(ccs)
	for _, cc := range ccs {
		user := []string{cfonPrefix + cc}
		in := c.Cfon[cc]
		if in == nil || in.Port == 0 {
			rules = append(rules, M{"type": "field", "user": user, "outboundTag": "block"})
			continue
		}
		tag := "cfon-" + cc
		outbounds = append(outbounds, M{"tag": tag, "protocol": "socks",
			"settings": M{"servers": []M{{"address": "127.0.0.1", "port": in.Port}}}})
		rules = append(rules,
			M{"type": "field", "user": user, "network": "tcp", "outboundTag": tag},
			M{"type": "field", "user": user, "network": "udp", "port": "443", "outboundTag": "block"},
			M{"type": "field", "user": user, "outboundTag": rest})
	}
	rules = append(rules, M{"type": "field", "outboundTag": "block", "ip": []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "fc00::/7", "fe80::/10", "::1/128"}})
	if paths[pathV6] {
		// IPv6-only path: names with an AAAA record and IPv6 literals go
		// direct, everything else (IPv4) is refused, no WARP
		rules = append(rules,
			M{"type": "field", "user": []string{pathV6}, "ip": []string{"::/0"}, "outboundTag": "direct"},
			M{"type": "field", "user": []string{pathV6}, "outboundTag": "block"})
	}
	// WARP path (user "iran" and the probe): anything with an IPv6 address
	// goes direct (names are resolved on demand, A + AAAA, through IPv6
	// DNS), everything else (IPv4 literals, names with no AAAA) via WARP
	rules = append(rules,
		M{"type": "field", "outboundTag": "direct", "ip": []string{"::/0"}},
		M{"type": "field", "outboundTag": rest, "network": "tcp,udp"})
	outbounds = append(outbounds, M{"tag": "block", "protocol": "blackhole"})
	return M{
		"log": M{"loglevel": "warning"},
		"dns": M{
			"servers":       []string{ipv6DNSPrimary, ipv6DNSFallback},
			"queryStrategy": "UseIP",
		},
		"inbounds":  inbounds,
		"outbounds": outbounds,
		// IPOnDemand: a rule with an IP condition resolves the name first, so
		// "has an IPv6 address -> direct" really applies to names (with
		// IPIfNonMatch, 0.1.x sent every name to WARP via the catch-all rule)
		"routing": M{"domainStrategy": "IPOnDemand", "rules": rules},
	}
}

func applyNodeXray(c *NodeConf) error {
	cfg := BuildNodeConfig(c)
	svcName := nodeXrayUnit
	if os.Getenv("SIXRAY_NODE_DIR") != "" {
		svcName = "" // tests
	}
	return applyXrayConfig(c.xray(), nodePath("xray.json"), svcName, cfg, nodePath("backup"))
}

// ---------- agent TLS certificate (pinned by the Iran panel) ----------

func ensureAgentCert() (string, error) {
	cf, kf := nodePath("agent.crt"), nodePath("agent.key")
	if b, err := os.ReadFile(cf); err == nil {
		if blk, _ := pem.Decode(b); blk != nil {
			s := sha256.Sum256(blk.Bytes)
			return hex.EncodeToString(s[:]), nil
		}
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:   pkix.Name{CommonName: "sixray-node"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(20, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames: []string{"sixray-node"}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return "", err
	}
	kb, _ := x509.MarshalECPrivateKey(key)
	if err := writeAtomic(kf, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
		return "", err
	}
	if err := writeAtomic(cf, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return "", err
	}
	s := sha256.Sum256(der)
	return hex.EncodeToString(s[:]), nil
}

// ---------- status / WARP probe ----------

type nodeAgent struct {
	mu     sync.Mutex
	conf   *NodeConf
	warpOK bool
	warpIP string
	warpAt int64
	warpEr string
	xrayEr string
	cfon   map[string]CfonStatus
	cfFail map[string]int // failed probes in a row, per country
	wpSHA  string
	wpMod  time.Time
}

func probeClient(port int) *http.Client {
	pu, _ := url.Parse(fmt.Sprintf("socks5://127.0.0.1:%d", port))
	return &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(pu)}}
}

// cfTraceFields fetches a Cloudflare trace page and returns its key=value fields.
func cfTraceFields(c *http.Client, u string) (map[string]string, error) {
	resp, err := c.Get(u)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
	f := map[string]string{}
	for _, l := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(l, "="); ok {
			f[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	if f["ip"] == "" {
		return nil, fmt.Errorf("unexpected answer (%s)", resp.Status)
	}
	return f, nil
}

// cfTrace fetches a Cloudflare trace page and returns ip and warp fields.
func cfTrace(c *http.Client, u string) (ip, warp string, err error) {
	f, err := cfTraceFields(c, u)
	if err != nil {
		return "", "", err
	}
	return f["ip"], f["warp"], nil
}

func (a *nodeAgent) probeWarp() {
	a.mu.Lock()
	c := a.conf
	a.mu.Unlock()
	if c.ProbePort == 0 {
		return
	}
	ip, w, err := cfTrace(probeClient(c.ProbePort), "https://1.1.1.1/cdn-cgi/trace")
	a.mu.Lock()
	defer a.mu.Unlock()
	a.warpAt = time.Now().Unix()
	if err != nil {
		a.warpOK, a.warpIP, a.warpEr = false, "", err.Error()
		return
	}
	a.warpOK, a.warpIP, a.warpEr = w == "on" || w == "plus", ip, ""
	if !a.warpOK {
		a.warpEr = "IPv4 traffic does not leave through WARP (warp=" + w + ")"
	}
}

func hostHasIPv4() bool {
	ifs, _ := net.Interfaces()
	for _, ifc := range ifs {
		if ifc.Flags&net.FlagLoopback != 0 || strings.HasPrefix(ifc.Name, "wg") || strings.HasPrefix(ifc.Name, "warp") {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, ad := range addrs {
			if ipn, ok := ad.(*net.IPNet); ok && ipn.IP.To4() != nil && !ipn.IP.IsLoopback() && !ipn.IP.IsLinkLocalUnicast() {
				return true
			}
		}
	}
	return false
}

func (a *nodeAgent) status() AgentStatus {
	a.mu.Lock()
	c := a.conf
	s := AgentStatus{Version: version, Arch: runtime.GOARCH, WarpReg: c.Warp != nil, WarpOK: a.warpOK,
		WarpIP: a.warpIP, WarpChecked: a.warpAt, WarpError: a.warpEr, IPv4Block: c.IPv4Block,
		Configured: c.Link != nil, XrayError: a.xrayEr}
	if len(c.Cfon) > 0 {
		s.Cfon = map[string]CfonStatus{}
		for cc, in := range c.Cfon {
			cs := a.cfon[cc]
			cs.Port = in.Port
			s.Cfon[cc] = cs
		}
	}
	if c.Link != nil {
		s.Paths = []string{"warp"}
		for _, p := range c.Link.Paths {
			s.Paths = append(s.Paths, p.Name)
		}
	}
	a.mu.Unlock()
	s.WarpPlus = a.warpPlusSHA()
	s.IPv6 = globalIPv6()
	s.HasIPv4 = hostHasIPv4()
	if os.Getenv("SIXRAY_NODE_DIR") == "" {
		s.IPv4Block = v4RulesPresent() // what is really in iptables
	}
	s.XrayVersion = xrayVersion(c.xray())
	s.XrayActive = svc("is-active", nodeXrayUnit) == "active"
	if b, err := os.ReadFile("/proc/uptime"); err == nil {
		var up float64
		fmt.Sscanf(string(b), "%f", &up)
		s.Uptime = (time.Duration(up) * time.Second).Round(time.Minute).String()
	}
	if b, err := os.ReadFile("/proc/loadavg"); err == nil {
		f := strings.Fields(string(b))
		if len(f) >= 3 {
			s.Load = strings.Join(f[:3], " ")
		}
	}
	return s
}

// warpPlusSHA is the sha256 of the warp-plus binary here (cached by mtime).
func (a *nodeAgent) warpPlusSHA() string {
	fi, err := os.Stat(warpPlusBin())
	if err != nil {
		return ""
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.wpSHA == "" || !fi.ModTime().Equal(a.wpMod) {
		a.wpSHA, _ = fileSHA(warpPlusBin())
		a.wpMod = fi.ModTime()
	}
	return a.wpSHA
}

// reload picks up changes made on the node itself (e.g. `sixray node ipv4-block`).
func (a *nodeAgent) reload() {
	if c, err := loadNodeConf(); err == nil {
		a.mu.Lock()
		a.conf = c
		a.mu.Unlock()
	}
}

// ---------- agent HTTP API ----------

func (a *nodeAgent) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		tok := a.conf.Token
		a.mu.Unlock()
		got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if tok == "" || subtle.ConstantTimeCompare([]byte(got), []byte(tok)) != 1 {
			time.Sleep(500 * time.Millisecond)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func jsonErr(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func (a *nodeAgent) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/status", a.auth(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("probe") == "1" {
			a.probeWarp()
		}
		writeJSON(w, a.status())
	}))
	mux.HandleFunc("POST /v1/config", a.auth(func(w http.ResponseWriter, r *http.Request) {
		var l LinkConfig
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&l); err != nil || l.UUID == "" || l.RealityPriv == "" {
			jsonErr(w, 400, "bad link config")
			return
		}
		a.reload()
		a.mu.Lock()
		c := *a.conf
		a.mu.Unlock()
		if l.LinkPort == 0 {
			l.LinkPort = c.LinkPort
		}
		if l.LinkPort != c.LinkPort {
			if !portFree(l.LinkPort) {
				jsonErr(w, 409, fmt.Sprintf("port %d is busy on the node", l.LinkPort))
				return
			}
			c.LinkPort = l.LinkPort
		}
		if l.IPv4Block != nil && *l.IPv4Block != c.IPv4Block {
			if err := setIPv4Block(*l.IPv4Block); err != nil {
				jsonErr(w, 500, err.Error())
				return
			}
			c.IPv4Block = *l.IPv4Block
		}
		l.IPv4Block = nil
		l.Countries = normCountries(l.Countries)
		c.Link = &l
		c.Cfon = copyCfon(c.Cfon) // do not change the running config's map
		removed := cfonAllocate(&c, l.Countries)
		if c.Warp == nil {
			if acc, err := RegisterWarp(); err == nil {
				c.Warp = acc
			} else {
				log.Printf("WARP registration failed: %v", err)
			}
		}
		if err := applyNodeXray(&c); err != nil {
			a.mu.Lock()
			a.xrayEr = err.Error()
			a.mu.Unlock()
			jsonErr(w, 500, err.Error())
			return
		}
		_ = saveNodeConf(&c)
		a.mu.Lock()
		a.conf, a.xrayEr = &c, ""
		a.mu.Unlock()
		go func() { time.Sleep(2 * time.Second); a.probeWarp() }()
		go a.cfonReconcile(removed)
		writeJSON(w, a.status())
	}))
	mux.HandleFunc("POST /v1/warpplus", a.auth(func(w http.ResponseWriter, r *http.Request) {
		// warp-plus binary for this node, downloaded and sent by the Iran panel
		want := r.Header.Get("X-Sha256")
		b, err := io.ReadAll(io.LimitReader(r.Body, 100<<20))
		if err != nil {
			jsonErr(w, 400, err.Error())
			return
		}
		sum := sha256.Sum256(b)
		if want == "" || hex.EncodeToString(sum[:]) != want {
			jsonErr(w, 400, "checksum mismatch")
			return
		}
		_ = os.MkdirAll(filepath.Dir(warpPlusBin()), 0o755)
		if err := writeAtomic(warpPlusBin()+".new", b, 0o755); err != nil {
			jsonErr(w, 500, err.Error())
			return
		}
		if out, err := run(15*time.Second, warpPlusBin()+".new", "version"); err != nil {
			os.Remove(warpPlusBin() + ".new")
			jsonErr(w, 500, "warp-plus does not run here: "+lastLines(out, 2))
			return
		}
		if err := os.Rename(warpPlusBin()+".new", warpPlusBin()); err != nil {
			jsonErr(w, 500, err.Error())
			return
		}
		a.mu.Lock()
		running := len(a.conf.Cfon) > 0
		a.mu.Unlock()
		if running && os.Getenv("SIXRAY_NODE_DIR") == "" {
			// restart the instances on the new binary
			out, _ := run(10*time.Second, "systemctl", "list-units", "--plain", "--no-legend", cfonUnitPrefix+"*")
			for _, l := range strings.Split(out, "\n") {
				if f := strings.Fields(l); len(f) > 0 {
					svc("restart", f[0])
				}
			}
		}
		go a.cfonReconcile(nil)
		writeJSON(w, a.status())
	}))
	mux.HandleFunc("POST /v1/cfon/test", a.auth(func(w http.ResponseWriter, r *http.Request) {
		cc := strings.ToUpper(r.URL.Query().Get("cc"))
		if !validCountry(cc) {
			jsonErr(w, 400, "bad country")
			return
		}
		writeJSON(w, a.cfonTest(cc))
	}))
	mux.HandleFunc("POST /v1/ipv4block", a.auth(func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			On bool `json:"on"`
		}
		_ = json.NewDecoder(io.LimitReader(r.Body, 1024)).Decode(&b)
		if err := setIPv4Block(b.On); err != nil {
			jsonErr(w, 500, err.Error())
			return
		}
		a.reload()
		a.mu.Lock()
		a.conf.IPv4Block = b.On
		_ = saveNodeConf(a.conf)
		a.mu.Unlock()
		writeJSON(w, a.status())
	}))
	mux.HandleFunc("POST /v1/warp/register", a.auth(func(w http.ResponseWriter, r *http.Request) {
		acc, err := RegisterWarp()
		if err != nil {
			jsonErr(w, 502, err.Error())
			return
		}
		a.mu.Lock()
		c := *a.conf
		a.mu.Unlock()
		c.Warp = acc
		if err := applyNodeXray(&c); err != nil {
			jsonErr(w, 500, err.Error())
			return
		}
		_ = saveNodeConf(&c)
		a.mu.Lock()
		a.conf = &c
		a.mu.Unlock()
		time.Sleep(2 * time.Second)
		a.probeWarp()
		writeJSON(w, a.status())
	}))
	mux.HandleFunc("POST /v1/update", a.auth(func(w http.ResponseWriter, r *http.Request) {
		// new sixray binary for this node, sent by the Iran panel
		want := r.Header.Get("X-Sha256")
		b, err := io.ReadAll(io.LimitReader(r.Body, 200<<20))
		if err != nil {
			jsonErr(w, 400, err.Error())
			return
		}
		sum := sha256.Sum256(b)
		if want == "" || hex.EncodeToString(sum[:]) != want {
			jsonErr(w, 400, "checksum mismatch")
			return
		}
		exe, _ := os.Executable()
		exe, _ = filepath.EvalSymlinks(exe)
		if err := writeAtomic(exe, b, 0o755); err != nil {
			jsonErr(w, 500, err.Error())
			return
		}
		writeJSON(w, map[string]string{"ok": "restarting"})
		go func() { time.Sleep(time.Second); svc("restart", nodeUnit) }()
	}))
	mux.HandleFunc("POST /v1/uninstall", a.auth(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]string{"ok": "removing"})
		go func() {
			time.Sleep(time.Second)
			exe, _ := os.Executable()
			_, _ = run(time.Minute, "systemd-run", "--unit=sixray-node-remove", exe, "node", "uninstall", "--yes")
		}()
	}))
	return mux
}

func nodeServe() {
	c, err := loadNodeConf()
	if err != nil {
		log.Fatalf("node not installed (%v); run: sixray node install", err)
	}
	if _, err := ensureAgentCert(); err != nil {
		log.Fatal(err)
	}
	a := &nodeAgent{conf: c, cfon: map[string]CfonStatus{}}
	if c.IPv4Block {
		_ = setIPv4Block(true) // make sure the rules are there
	}
	if c.Link != nil {
		if c.Warp == nil {
			if acc, err := RegisterWarp(); err == nil {
				c.Warp = acc
				_ = saveNodeConf(c)
			}
		}
		// 0.1.x had no country list; ports for countries are kept in node.json
		removed := cfonAllocate(c, cfonWanted(c))
		_ = saveNodeConf(c)
		if err := applyNodeXray(c); err != nil {
			a.xrayEr = err.Error()
			log.Printf("xray config: %v", err)
		}
		go a.cfonReconcile(removed)
	}
	go func() {
		for {
			time.Sleep(15 * time.Second)
			a.probeWarp()
			a.cfonProbeAll()
			a.cfonWatchdog()
			a.mu.Lock()
			needWarp := a.conf.Warp == nil && a.conf.Link != nil
			a.mu.Unlock()
			if needWarp {
				if acc, err := RegisterWarp(); err == nil {
					a.mu.Lock()
					cc := *a.conf
					cc.Warp = acc
					if applyNodeXray(&cc) == nil {
						a.conf = &cc
						_ = saveNodeConf(&cc)
					}
					a.mu.Unlock()
				}
			}
			time.Sleep(5 * time.Minute)
		}
	}()
	cert, err := tls.LoadX509KeyPair(nodePath("agent.crt"), nodePath("agent.key"))
	if err != nil {
		log.Fatal(err)
	}
	// IPv6 only: "tcp6" on [::] sets IPV6_V6ONLY, so the API is never on IPv4
	ln, err := net.Listen("tcp6", fmt.Sprintf("[::]:%d", c.APIPort))
	if err != nil {
		log.Fatal(err)
	}
	srv := &http.Server{Handler: a.routes(), ReadHeaderTimeout: 10 * time.Second,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}}
	log.Printf("SixRay node agent %s on [::]:%d (IPv6 only)", version, c.APIPort)
	log.Fatal(srv.ServeTLS(ln, "", ""))
}

// ---------- install / uninstall on the node ----------

const nodeUnitText = `[Unit]
Description=SixRay node agent
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/sixray node run
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
`

const nodeXrayUnitText = `[Unit]
Description=Xray for SixRay node
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/lib/sixray/xray run -config /etc/sixray-node/xray.json
Restart=on-failure
RestartSec=3
LimitNOFILE=1000000

[Install]
WantedBy=multi-user.target
`

type nodeInstallResult struct {
	OK        bool   `json:"ok"`
	Arch      string `json:"arch"`
	IPv6      string `json:"ipv6"`
	APIPort   int    `json:"apiPort"`
	LinkPort  int    `json:"linkPort"`
	CertFP    string `json:"certFp"`
	WarpReg   bool   `json:"warpRegistered"`
	IPv4Block bool   `json:"ipv4Block"`
	Error     string `json:"error,omitempty"`
}

func nodeInstall(args []string) {
	fs := flag.NewFlagSet("node install", flag.ExitOnError)
	token := fs.String("token", "", "API token shared with the Iran panel")
	apiPort := fs.Int("api-port", 0, "agent API port (0 = random free)")
	linkPort := fs.Int("link-port", 0, "Reality link port (0 = random free)")
	xrayPath := fs.String("xray", "", "xray binary to install (copied to "+nodeXrayBin+")")
	v4 := fs.Bool("ipv4-block", false, "IPv6-only test mode: block new outgoing IPv4")
	panel := fs.String("panel", "", "join: panel mirror URL to report back to")
	_ = fs.Parse(args)
	res := nodeInstallResult{Arch: runtime.GOARCH}
	fail := func(err error) {
		res.Error = err.Error()
		b, _ := json.Marshal(res)
		fmt.Println("SIXRAY_NODE " + string(b))
		os.Exit(1)
	}
	if *token == "" {
		fail(errors.New("--token is required"))
	}
	_ = os.MkdirAll(nodePath(""), 0o700)
	_ = os.MkdirAll(filepath.Dir(nodeXrayBin), 0o755)
	if *xrayPath != "" && *xrayPath != nodeXrayBin {
		b, err := os.ReadFile(*xrayPath)
		if err != nil {
			fail(err)
		}
		if err := writeAtomic(nodeXrayBin, b, 0o755); err != nil {
			fail(err)
		}
	}
	if _, err := os.Stat(nodeXrayBin); err != nil {
		fail(errors.New("xray binary missing: " + nodeXrayBin))
	}
	if exe, err := os.Executable(); err == nil {
		exe, _ = filepath.EvalSymlinks(exe)
		if exe != "/usr/local/bin/sixray" {
			if b, err := os.ReadFile(exe); err == nil {
				_ = writeAtomic("/usr/local/bin/sixray", b, 0o755)
			}
		}
	}
	old, _ := loadNodeConf()
	c := &NodeConf{Token: *token, XrayBin: nodeXrayBin}
	if old != nil {
		c.Warp, c.Link, c.IPv4Block = old.Warp, old.Link, old.IPv4Block
		c.APIPort, c.LinkPort, c.ProbePort = old.APIPort, old.LinkPort, old.ProbePort
		c.Cfon = old.Cfon
	}
	// stop our own services first so their ports count as free again
	svc("stop", nodeUnit)
	svc("stop", nodeXrayUnit)
	avoid := map[int]bool{}
	for _, in := range c.Cfon {
		avoid[in.Port] = true
	}
	pick := func(want, cur int) int {
		for _, p := range []int{want, cur} {
			if p > 0 && !avoid[p] && portFree(p) {
				avoid[p] = true
				return p
			}
		}
		p := freePort(20000, 60000, avoid)
		avoid[p] = true
		return p
	}
	c.APIPort = pick(*apiPort, c.APIPort)
	c.LinkPort = pick(*linkPort, c.LinkPort)
	c.ProbePort = pick(0, c.ProbePort)
	if c.APIPort == 0 || c.LinkPort == 0 || c.ProbePort == 0 {
		fail(errors.New("no free port found"))
	}
	fp, err := ensureAgentCert()
	if err != nil {
		fail(err)
	}
	c.CertFP = fp
	if *v4 {
		if err := setIPv4Block(true); err != nil {
			fail(err)
		}
		c.IPv4Block = true
	}
	if c.Warp == nil {
		if acc, err := RegisterWarp(); err == nil {
			c.Warp = acc
		} else {
			fmt.Fprintln(os.Stderr, "WARP registration failed (will retry):", err)
		}
	}
	if err := saveNodeConf(c); err != nil {
		fail(err)
	}
	_ = writeAtomic("/etc/systemd/system/"+nodeUnit+".service", []byte(nodeUnitText), 0o644)
	_ = writeAtomic("/etc/systemd/system/"+nodeXrayUnit+".service", []byte(nodeXrayUnitText), 0o644)
	if c.Link == nil {
		// a minimal valid config so the xray unit can start
		_ = writeAtomic(nodePath("xray.json"), mustJSON(BuildNodeConfig(c)), 0o600)
	} else if err := applyXrayConfig(c.xray(), nodePath("xray.json"), "", BuildNodeConfig(c), nodePath("backup")); err != nil {
		fail(err)
	}
	svc("daemon-reload")
	svc("enable", nodeXrayUnit)
	svc("enable", nodeUnit)
	svc("restart", nodeXrayUnit)
	svc("restart", nodeUnit)
	res.OK, res.IPv6, res.APIPort, res.LinkPort, res.CertFP = true, globalIPv6(), c.APIPort, c.LinkPort, fp
	res.WarpReg, res.IPv4Block = c.Warp != nil, c.IPv4Block
	if *panel != "" {
		b, _ := json.Marshal(res)
		resp, err := v6Client(30*time.Second).Post(strings.TrimRight(*panel, "/")+"/register", "application/json", bytes.NewReader(b))
		if err != nil {
			fmt.Fprintln(os.Stderr, "could not report to the panel:", err)
		} else {
			rb, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			resp.Body.Close()
			fmt.Fprintln(os.Stderr, "panel:", resp.Status, strings.TrimSpace(string(rb)))
		}
	}
	b, _ := json.Marshal(res)
	fmt.Println("SIXRAY_NODE " + string(b))
}

func mustJSON(v any) []byte { b, _ := json.MarshalIndent(v, "", "  "); return b }

func nodeUninstall(args []string) {
	if len(args) == 0 || args[0] != "--yes" {
		fmt.Print("Remove the SixRay node (agent, its xray and the IPv4 block)? (y/N): ")
		s, _ := stdin.ReadString('\n')
		if strings.ToLower(strings.TrimSpace(s)) != "y" {
			return
		}
	}
	_ = setIPv4Block(false)
	if c, err := loadNodeConf(); err == nil {
		for cc := range c.Cfon {
			svc("disable", "--now", cfonUnitPrefix+cc+".service")
		}
	}
	os.Remove("/etc/systemd/system/" + cfonUnitFile)
	os.RemoveAll(filepath.Dir(nodeWarpPlusPath))
	for _, u := range []string{nodeXrayUnit, nodeUnit} {
		svc("disable", "--now", u)
		os.Remove("/etc/systemd/system/" + u + ".service")
	}
	svc("daemon-reload")
	os.RemoveAll(nodePath(""))
	os.RemoveAll(filepath.Dir(nodeXrayBin))
	os.Remove("/usr/local/bin/sixray")
	fmt.Println("SixRay node removed.")
}

func nodeMain(args []string) {
	sub := ""
	if len(args) > 0 {
		sub = args[0]
	}
	switch sub {
	case "run", "serve":
		nodeServe()
	case "install":
		nodeInstall(args[1:])
	case "uninstall":
		nodeUninstall(args[1:])
	case "ipv4-block":
		ipv4BlockCLI(args[1:])
	case "status":
		c, err := loadNodeConf()
		if err != nil {
			fmt.Println("node not installed:", err)
			os.Exit(1)
		}
		a := &nodeAgent{conf: c, cfon: map[string]CfonStatus{}}
		a.probeWarp()
		a.cfonProbeAll()
		b, _ := json.MarshalIndent(a.status(), "", "  ")
		fmt.Println(string(b))
	case "config":
		c, err := loadNodeConf()
		if err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
		os.Stdout.Write(mustJSON(BuildNodeConfig(c)))
		fmt.Println()
	default:
		fmt.Println("usage: sixray node [run|install|status|config|ipv4-block on|off|status|uninstall]")
	}
}
