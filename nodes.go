package main

// Foreign nodes, seen from the Iran panel: deploy (SSH push or one-line
// join), the agent API client (IPv6 + pinned certificate), heartbeat,
// config push and the on-demand Test.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"debug/elf"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	repo        = "sahand363/sixray"
	defaultSNI  = "addons.mozilla.org" // has AAAA + TLS 1.3 + h2, works for an IPv6-only node
	nodeLogMax  = 30000
	joinValidHr = 24
)

func newNodeLink(n *Node) {
	n.LinkUUID = newUUID()
	n.RealityPriv, n.RealityPub = genX25519()
	n.ShortID = randHex(4)
	if n.SNI == "" {
		n.SNI = defaultSNI
	}
	if n.XHTTPPath == "" {
		n.XHTTPPath = "/" + randHex(5)
	}
	if n.Transport != "xhttp" {
		n.Transport = "reality"
	}
	n.APIToken = randHex(24)
}

func (a *App) nodeLog(id, format string, args ...any) {
	line := time.Now().Format("15:04:05 ") + fmt.Sprintf(format, args...)
	log.Printf("node %s: %s", id, line)
	_ = a.store.Update(func(st *State) error {
		if n := st.Node(id); n != nil {
			n.Log += line + "\n"
			if len(n.Log) > nodeLogMax {
				n.Log = n.Log[len(n.Log)-nodeLogMax:]
			}
		}
		return nil
	})
}

func (a *App) setNode(id string, fn func(n *Node)) {
	_ = a.store.Update(func(st *State) error {
		if n := st.Node(id); n != nil {
			fn(n)
		}
		return nil
	})
}

// ---------- artifacts (what the Iran server hands to a node) ----------

func elfArch(p string) string {
	f, err := elf.Open(p)
	if err != nil {
		return ""
	}
	defer f.Close()
	switch f.Machine {
	case elf.EM_X86_64:
		return "amd64"
	case elf.EM_AARCH64:
		return "arm64"
	}
	return ""
}

func selfBin() string {
	p, err := os.Executable()
	if err != nil {
		return ""
	}
	p, _ = filepath.EvalSymlinks(p)
	return p
}

var artMu sync.Mutex

func httpGet(u string, max int64) ([]byte, error) {
	c := &http.Client{Timeout: 5 * time.Minute}
	resp, err := c.Get(u)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("%s: %s", u, resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, max))
}

// artifact returns a local path of "sixray" or "xray" for a node architecture.
// Same architecture: the files this server runs (for xray: SixRay's own Xray,
// never another tool's). Other architecture: fetched once from GitHub (Iran
// can reach it) with checksum checks, then cached.
func (a *App) artifact(kind, arch string) (string, error) {
	artMu.Lock()
	defer artMu.Unlock()
	if arch != "amd64" && arch != "arm64" {
		return "", fmt.Errorf("unsupported architecture %q", arch)
	}
	cache := filepath.Join(a.dir, "cache")
	_ = os.MkdirAll(cache, 0o700)
	switch kind {
	case "sixray":
		if p := selfBin(); p != "" && elfArch(p) == arch {
			return p, nil
		}
		dst := filepath.Join(cache, fmt.Sprintf("sixray-%s-linux-%s", version, arch))
		if _, err := os.Stat(dst); err == nil {
			return dst, nil
		}
		base := fmt.Sprintf("https://github.com/%s/releases/download/v%s/", repo, version)
		name := "sixray-linux-" + arch
		bin, err := httpGet(base+name, 200<<20)
		if err != nil {
			return "", err
		}
		sums, err := httpGet(base+"SHA256SUMS", 1<<16)
		if err != nil {
			return "", err
		}
		s := sha256.Sum256(bin)
		if !strings.Contains(string(sums), hex.EncodeToString(s[:])+"  "+name) {
			return "", errors.New("sixray checksum mismatch")
		}
		return dst, os.WriteFile(dst, bin, 0o755)
	case "xray":
		if p := xrayBin(); p != "" && elfArch(p) == arch {
			return p, nil
		}
		ver := ""
		if p := xrayBin(); p != "" {
			ver = xrayVersion(p)
		}
		// SixRay's own Xray is another arch (or missing): download the same
		// version for the node's arch here in Iran (checksum verified), cache it.
		tag := ""
		if ver != "" {
			tag = "v" + strings.TrimPrefix(ver, "v")
		}
		cdir := filepath.Join(cache, fmt.Sprintf("xray-%s-linux-%s.d", orDefault(tag, "latest"), arch))
		dst := filepath.Join(cdir, "xray")
		if elfArch(dst) == arch {
			return dst, nil
		}
		z, _, err := downloadXrayZip(arch, tag, nil)
		if err != nil {
			return "", fmt.Errorf("xray for %s: %v", arch, err)
		}
		if err := extractXray(z, cdir, arch, map[string]bool{"xray": true}); err != nil {
			return "", fmt.Errorf("xray for %s: %v", arch, err)
		}
		return dst, nil
	}
	return "", errors.New("unknown artifact")
}

func fileSHA(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ---------- SSH deploy ----------

var nodeResultRe = regexp.MustCompile(`SIXRAY_NODE (\{.*\})`)

func (a *App) deployNode(id, password string) {
	st, _ := a.store.Get()
	n := st.Node(id)
	if n == nil {
		return
	}
	a.setNode(id, func(n *Node) { n.State, n.LastError, n.Log = "deploying", "", "" })
	fail := func(err error) {
		a.nodeLog(id, "ERROR: %v", err)
		a.setNode(id, func(n *Node) { n.State, n.LastError = "error", err.Error() })
	}
	a.nodeLog(id, "[ 5%%] Connecting over IPv6 to [%s]:%d as %s ...", strings.Trim(n.IPv6, "[]"), n.SSHPort, n.SSHUser)
	sc, err := sshDial6(a.dir, n, password)
	if err != nil {
		fail(err)
		return
	}
	defer sc.Close()
	a.setNode(id, func(x *Node) { x.HostKey, x.KeyOK = sc.hostKey, true })
	out, err := sc.run("uname -m", nil, 15*time.Second)
	if err != nil {
		fail(fmt.Errorf("uname: %v", err))
		return
	}
	arch := map[string]string{"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}[strings.TrimSpace(out)]
	if arch == "" {
		fail(fmt.Errorf("unsupported architecture %q", strings.TrimSpace(out)))
		return
	}
	a.nodeLog(id, "[15%%] Node architecture: %s", arch)
	a.nodeLog(id, "[20%%] Preparing SixRay and Xray binaries on this server ...")
	sb, err := a.artifact("sixray", arch)
	if err != nil {
		fail(fmt.Errorf("sixray binary for %s: %v", arch, err))
		return
	}
	xb, err := a.artifact("xray", arch)
	if err != nil {
		fail(fmt.Errorf("xray binary for %s: %v", arch, err))
		return
	}
	a.nodeLog(id, "[35%%] Uploading sixray over SSH ...")
	if err := sc.push(sb, "/tmp/sixray.upload"); err != nil {
		fail(err)
		return
	}
	a.nodeLog(id, "[55%%] Uploading xray over SSH ...")
	if err := sc.push(xb, "/tmp/sixray-xray.upload"); err != nil {
		fail(err)
		return
	}
	a.nodeLog(id, "[75%%] Installing the node agent (ports, WARP registration over IPv6) ...")
	cmd := "set -e; install -m 755 /tmp/sixray.upload /usr/local/bin/sixray; /usr/local/bin/sixray node install --token " + shellQuote(n.APIToken) +
		" --xray /tmp/sixray-xray.upload"
	if n.LinkPort > 0 {
		cmd += fmt.Sprintf(" --link-port %d", n.LinkPort)
	}
	if n.APIPort > 0 {
		cmd += fmt.Sprintf(" --api-port %d", n.APIPort)
	}
	if n.IPv4Block {
		cmd += " --ipv4-block"
	}
	cmd += "; rm -f /tmp/sixray.upload /tmp/sixray-xray.upload"
	out, err = sc.root(cmd, 5*time.Minute)
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		if l != "" && !strings.HasPrefix(l, "SIXRAY_NODE") {
			a.nodeLog(id, "  node: %s", l)
		}
	}
	m := nodeResultRe.FindStringSubmatch(out)
	if m == nil {
		if err == nil {
			err = errors.New("no result from the node installer")
		}
		fail(err)
		return
	}
	var res nodeInstallResult
	_ = json.Unmarshal([]byte(m[1]), &res)
	if !res.OK {
		fail(errors.New(res.Error))
		return
	}
	a.finishNodeInstall(id, res)
}

// finishNodeInstall stores what the node reported and pushes its link config.
func (a *App) finishNodeInstall(id string, res nodeInstallResult) {
	a.setNode(id, func(n *Node) {
		n.Arch, n.APIPort, n.LinkPort, n.APIFP = res.Arch, res.APIPort, res.LinkPort, res.CertFP
		n.IPv4Block = res.IPv4Block
		if n.IPv6 == "" && res.IPv6 != "" {
			n.IPv6 = res.IPv6
		}
	})
	a.nodeLog(id, "[85%%] Agent on port %d, link port %d, WARP registered: %v", res.APIPort, res.LinkPort, res.WarpReg)
	var err error
	for i := 0; i < 8; i++ {
		time.Sleep(2 * time.Second)
		if err = a.pushNode(id); err == nil {
			break
		}
	}
	if err != nil {
		a.nodeLog(id, "ERROR pushing config to the agent: %v", err)
		a.setNode(id, func(n *Node) { n.State, n.LastError = "error", err.Error() })
		return
	}
	a.nodeLog(id, "[95%%] Updating Xray on this server ...")
	if err := a.applyIran(); err != nil {
		a.nodeLog(id, "ERROR: %v", err)
		a.setNode(id, func(n *Node) { n.State, n.LastError = "error", err.Error() })
		return
	}
	a.setNode(id, func(n *Node) { n.State, n.LastError, n.JoinToken, n.JoinExp = "ready", "", "", 0 })
	a.nodeLog(id, "[100%%] Node is ready.")
	a.pollNode(id)
}

// ---------- agent API client ----------

func agentHTTP(n *Node, timeout time.Duration) *http.Client {
	fp := n.APIFP
	d := &net.Dialer{Timeout: 10 * time.Second}
	tr := &http.Transport{
		// the Iran -> node control channel is IPv6 only
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return d.DialContext(ctx, "tcp6", addr)
		},
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12,
			VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
				if len(raw) == 0 {
					return errors.New("no certificate")
				}
				s := sha256.Sum256(raw[0])
				if fp == "" || hex.EncodeToString(s[:]) != fp {
					return errors.New("node certificate does not match the pinned one")
				}
				return nil
			}},
		TLSHandshakeTimeout: 10 * time.Second,
	}
	return &http.Client{Timeout: timeout, Transport: tr}
}

func agentCall(n *Node, method, path string, body io.Reader, hdr map[string]string, out any, timeout time.Duration) error {
	if n.APIPort == 0 || n.APIFP == "" {
		return errors.New("node agent is not installed yet")
	}
	u := "https://" + hostPort(strings.Trim(n.IPv6, "[]"), n.APIPort) + path
	req, err := http.NewRequest(method, u, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+n.APIToken)
	req.Header.Set("Content-Type", "application/json")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := agentHTTP(n, timeout).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != 200 {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(b, &e)
		return fmt.Errorf("agent: %s %s", resp.Status, orDefault(e.Error, strings.TrimSpace(string(b))))
	}
	if out != nil {
		return json.Unmarshal(b, out)
	}
	return nil
}

func linkConfigOf(n *Node) LinkConfig {
	v4 := n.IPv4Block
	l := LinkConfig{Transport: n.Transport, LinkPort: n.LinkPort, UUID: n.LinkUUID, RealityPriv: n.RealityPriv,
		ShortID: n.ShortID, SNI: n.SNI, Dest: n.SNI + ":443", XHTTPPath: n.XHTTPPath, IPv4Block: &v4}
	// 0.2.0: one extra link user per egress path. The IPv6-only path is
	// always there (it costs nothing); a country path per ticked country.
	// Agents older than 0.2.0 ignore these fields.
	l.Paths = []LinkPath{{Name: pathV6, UUID: nodePathUUID(n, pathV6)}}
	l.Countries = normCountries(n.Countries)
	for _, cc := range l.Countries {
		l.Paths = append(l.Paths, LinkPath{Name: cfonPrefix + cc, UUID: nodePathUUID(n, cfonPrefix+cc)})
	}
	for _, p := range []string{pathW4, pathG, pathV6G} { // since 0.5.6
		l.Paths = append(l.Paths, LinkPath{Name: p, UUID: nodePathUUID(n, p)})
	}
	return l
}

// versionLess compares dotted versions ("0.1.1" < "0.2.0"); "" is oldest.
func versionLess(a, b string) bool {
	pa := strings.Split(strings.TrimPrefix(a, "v"), ".")
	pb := strings.Split(strings.TrimPrefix(b, "v"), ".")
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y int
		if i < len(pa) {
			x = atoi(pa[i])
		}
		if i < len(pb) {
			y = atoi(pb[i])
		}
		if x != y {
			return x < y
		}
	}
	return false
}

// minPathAgent is the first agent version that knows egress paths
// (IPv6-only inbounds, Psiphon countries).
const minPathAgent = "0.2.0"

// nodeUsesPaths: something on this node needs a 0.2.0 agent.
func nodeUsesPaths(st *State, n *Node) bool {
	if len(n.Countries) > 0 {
		return true
	}
	for _, ib := range st.Inbounds {
		if ib.Exit == n.ID && (ib.Egress == egressV6 || ib.Egress == egressWarpAll || ib.GoogleWarp) {
			return true
		}
	}
	return false
}

var pushMu sync.Map // node id -> *sync.Mutex

func nodeLock(id string) func() {
	m, _ := pushMu.LoadOrStore(id, &sync.Mutex{})
	mu := m.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

// minPsiphonAgent is the first agent that runs Psiphon itself for the
// countries (0.2.0/0.2.1 used warp-plus, which failed on IPv6-only nodes).
const minPsiphonAgent = "0.2.2"

// pushNode sends the node its link config. When the config needs a newer
// agent, the agent is updated first.
func (a *App) pushNode(id string) error {
	defer nodeLock(id)()
	st, _ := a.store.Get()
	n := st.Node(id)
	if n == nil {
		return errors.New("no such node")
	}
	if nodeUsesPaths(st, n) || nodeHasCDN(st, n) {
		var s AgentStatus
		if err := agentCall(n, "GET", "/v1/status", nil, nil, &s, 20*time.Second); err != nil {
			return err
		}
		need := minPathAgent
		if len(n.Countries) > 0 {
			need = minPsiphonAgent
		}
		if nodeHasCDN(st, n) {
			need = minCDNAgent
		}
		if nodeHasDirect(st, n) {
			need = minDirectAgent
		}
		if nodeHasHybrid(st, n) {
			need = minHybridAgent
		}
		if nodeHasRoute(st, n) {
			need = minRouteAgent
		}
		if nodeHasCDNWS(st, n) && versionLess(need, minCDNWSAgent) {
			need = minCDNWSAgent
		}
		if versionLess(s.Version, need) {
			a.nodeLog(id, "Agent v%s is older than %s: sending agent v%s first ...", s.Version, need, version)
			if err := a.updateNodeAgentWait(id); err != nil {
				return fmt.Errorf("agent update: %v", err)
			}
		}
	}
	return a.pushNodeConfig(id)
}

func (a *App) pushNodeConfig(id string) error {
	st, _ := a.store.Get()
	n := st.Node(id)
	if n == nil {
		return errors.New("no such node")
	}
	l := linkConfigOf(n)
	l.Inbounds = cdnInboundsFor(st, n)
	b, _ := json.Marshal(l)
	var s AgentStatus
	if err := agentCall(n, "POST", "/v1/config", bytes.NewReader(b), nil, &s, 90*time.Second); err != nil {
		return err
	}
	cdnPushed.Store(id, cdnHash(l.Inbounds))
	a.setNode(id, func(n *Node) { n.Agent, n.LastSeen = &s, time.Now().Unix() })
	return nil
}

// updateNodeAgentWait sends this panel's sixray binary to the node and
// waits until the agent is back with the new version.
func (a *App) updateNodeAgentWait(id string) error {
	if err := a.updateNodeAgent(id); err != nil {
		return err
	}
	st, _ := a.store.Get()
	n := st.Node(id)
	if n == nil {
		return errors.New("no such node")
	}
	var last error
	for i := 0; i < 30; i++ {
		time.Sleep(3 * time.Second)
		var s AgentStatus
		if last = agentCall(n, "GET", "/v1/status", nil, nil, &s, 10*time.Second); last == nil {
			if s.Version == version {
				a.setNode(id, func(n *Node) { n.Agent, n.LastSeen = &s, time.Now().Unix() })
				a.nodeLog(id, "Agent updated to v%s.", version)
				return nil
			}
			last = fmt.Errorf("agent still reports v%s", s.Version)
		}
	}
	return fmt.Errorf("agent did not come back after the update: %v", last)
}

// updateAndRepush: the "Update agent" button. The config is sent again
// afterwards so the new agent applies everything (paths, routing fix).
func (a *App) updateAndRepush(id string) error {
	unlock := nodeLock(id)
	err := a.updateNodeAgentWait(id)
	unlock()
	if err != nil {
		return err
	}
	return a.pushNode(id)
}

func (a *App) pollNode(id string) {
	st, _ := a.store.Get()
	n := st.Node(id)
	if n == nil || n.APIFP == "" {
		return
	}
	var s AgentStatus
	err := agentCall(n, "GET", "/v1/status", nil, nil, &s, 20*time.Second)
	a.setNode(id, func(n *Node) {
		if err != nil {
			n.LastError = err.Error()
			return
		}
		n.Agent, n.LastSeen = &s, time.Now().Unix()
		n.IPv4Block = s.IPv4Block // the node is the truth (it may be toggled there with the CLI)
		if n.State == "ready" {
			n.LastError = ""
		}
	})
	if err == nil {
		a.autoUpdateForPsiphon(id, n, s.Version)
	}
}

var autoUpd sync.Map // node id -> time of the last automatic agent update

// autoUpdateForPsiphon: a node with countries whose agent still runs
// warp-plus (0.2.0/0.2.1) is updated once by itself (at most every 30
// minutes), so the countries move to Psiphon without a click.
func (a *App) autoUpdateForPsiphon(id string, n *Node, agentVer string) {
	if len(n.Countries) == 0 || n.State != "ready" || !versionLess(agentVer, minPsiphonAgent) || versionLess(version, minPsiphonAgent) {
		return
	}
	if t, ok := autoUpd.Load(id); ok && time.Since(t.(time.Time)) < 30*time.Minute {
		return
	}
	autoUpd.Store(id, time.Now())
	go func() {
		a.nodeLog(id, "Agent v%s runs the countries with warp-plus; updating it to v%s (Psiphon through WARP) ...", agentVer, version)
		if err := a.updateAndRepush(id); err != nil {
			a.nodeLog(id, "ERROR automatic agent update: %v (use Update agent)", err)
			return
		}
		if err := a.applyIran(); err != nil {
			a.nodeLog(id, "ERROR updating Xray here: %v", err)
		}
	}()
}

func (a *App) pollLoop() {
	for {
		st, err := a.store.Get()
		if err == nil {
			var wg sync.WaitGroup
			for _, n := range st.Nodes {
				if n.APIFP != "" {
					wg.Add(1)
					go func(id string) { defer wg.Done(); a.pollNode(id) }(n.ID)
				}
			}
			wg.Wait()
			if st, err := a.store.Get(); err == nil {
				a.syncCDNNodes(st) // retries a CDN push that failed
			}
		}
		time.Sleep(30 * time.Second)
	}
}

func (a *App) setNodeIPv4Block(id string, on bool) error {
	st, _ := a.store.Get()
	n := st.Node(id)
	if n == nil {
		return errors.New("no such node")
	}
	b, _ := json.Marshal(map[string]bool{"on": on})
	var s AgentStatus
	if err := agentCall(n, "POST", "/v1/ipv4block", bytes.NewReader(b), nil, &s, 60*time.Second); err != nil {
		return err
	}
	a.setNode(id, func(n *Node) { n.IPv4Block, n.Agent, n.LastSeen = on, &s, time.Now().Unix() })
	return nil
}

// updateNodeAgent sends the matching sixray binary to the node.
func (a *App) updateNodeAgent(id string) error {
	st, _ := a.store.Get()
	n := st.Node(id)
	if n == nil {
		return errors.New("no such node")
	}
	arch := n.Arch
	if n.Agent != nil && n.Agent.Arch != "" {
		arch = n.Agent.Arch
	}
	p, err := a.artifact("sixray", arch)
	if err != nil {
		return err
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return err
	}
	s := sha256.Sum256(b)
	return agentCall(n, "POST", "/v1/update", bytes.NewReader(b), map[string]string{"X-Sha256": hex.EncodeToString(s[:]), "Content-Type": "application/octet-stream"}, nil, 5*time.Minute)
}

// ---------- Test: ping + speed through Iran -> node -> internet ----------

func (a *App) testNode(id string) TestResult {
	r := TestResult{At: time.Now().Unix()}
	st, _ := a.store.Get()
	n := st.Node(id)
	if n == nil {
		r.Error = "no such node"
		return r
	}
	var lg strings.Builder
	addr := hostPort(strings.Trim(n.IPv6, "[]"), n.LinkPort)
	var total time.Duration
	okN := 0
	for i := 0; i < 3; i++ {
		t0 := time.Now()
		c, err := net.DialTimeout("tcp6", addr, 5*time.Second)
		if err != nil {
			fmt.Fprintf(&lg, "TCP %s over IPv6: %v\n", addr, err)
			continue
		}
		total += time.Since(t0)
		okN++
		c.Close()
	}
	if okN > 0 {
		r.PingMs = float64(total.Microseconds()) / float64(okN) / 1000
		fmt.Fprintf(&lg, "TCP connect Iran -> node (IPv6): %.1f ms\n", r.PingMs)
	} else {
		r.Error = "node link port unreachable over IPv6"
	}
	if n.TestPort == 0 {
		r.Error = orDefault(r.Error, "no test port")
		r.Log = lg.String()
		return r
	}
	pc := probeClient(n.TestPort)
	t0 := time.Now()
	if ip, _, err := cfTrace(pc, "https://[2606:4700:4700::1111]/cdn-cgi/trace"); err == nil {
		r.ProxyMs = float64(time.Since(t0).Milliseconds())
		r.IPv6Out = ip
		fmt.Fprintf(&lg, "IPv6 destination -> leaves as %s (direct), %.0f ms\n", ip, r.ProxyMs)
	} else {
		fmt.Fprintf(&lg, "IPv6 destination failed: %v\n", err)
		r.Error = orDefault(r.Error, "path through the node failed: "+err.Error())
	}
	if ip, w, err := cfTrace(pc, "https://1.1.1.1/cdn-cgi/trace"); err == nil {
		r.IPv4Out, r.Warp = ip, w
		fmt.Fprintf(&lg, "IPv4 destination -> leaves as %s (warp=%s)\n", ip, w)
	} else {
		fmt.Fprintf(&lg, "IPv4 destination (WARP) failed: %v\n", err)
	}
	// download speed (speed.cloudflare.com has AAAA -> direct IPv6 from the node)
	const size = 25_000_000
	dc := probeClient(n.TestPort)
	dc.Timeout = 25 * time.Second
	t1 := time.Now()
	resp, err := dc.Get(fmt.Sprintf("https://speed.cloudflare.com/__down?bytes=%d", size))
	if err == nil {
		got, _ := io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		secs := time.Since(t1).Seconds()
		if got > 0 && secs > 0 {
			r.SpeedMbps = float64(got) * 8 / secs / 1e6
			fmt.Fprintf(&lg, "Download %s in %.1fs: %.1f Mbps\n", fmtBytes(got), secs, r.SpeedMbps)
		}
	} else {
		fmt.Fprintf(&lg, "Speed test failed: %v\n", err)
	}
	r.Log = lg.String()
	a.setNode(id, func(n *Node) { rr := r; n.Test = &rr })
	return r
}
