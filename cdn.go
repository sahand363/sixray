package main

// CDN inbounds (since 0.5.0).
//
// A CDN inbound runs on an exit node, not on the Iran server:
//
//	client → Cloudflare (clean IP, SNI = your domain) → node IPv6 → internet
//
// The domain is a Cloudflare record (AAAA → the node's IPv6, proxied), so
// clients with IPv4 only reach an IPv6-only node, and the traffic never
// crosses the Iran server. The node serves VLESS + XHTTP + TLS with the
// certificate given in the panel (a Cloudflare Origin Certificate is the
// easy choice, SSL mode "Full (strict)"). Clients, limits and expiry stay
// in the Iran panel: the node gets the active clients of its CDN inbounds
// with each config push (again whenever the list changes), and the panel
// pulls their traffic from the node every minute. The exit on the node is
// the same as for the link: IPv6 direct + IPv4 via WARP, or IPv6 only.

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// minCDNAgent is the first node agent that runs CDN inbounds.
const minCDNAgent = "0.5.0"

// cfHTTPSPorts are the HTTPS ports Cloudflare proxies.
var cfHTTPSPorts = []int{443, 2053, 2083, 2087, 2096, 8443}

func cfPortOK(p int) bool {
	for _, x := range cfHTTPSPorts {
		if x == p {
			return true
		}
	}
	return false
}

// CDNInbound is a CDN inbound as the node gets it.
type CDNInbound struct {
	Tag    string    `json:"tag"`
	Port   int       `json:"port"`
	Path   string    `json:"path"`
	SNI    string    `json:"sni"`
	Cert   string    `json:"cert"`
	Key    string    `json:"key"`
	Egress string    `json:"egress"`
	Users  []CDNUser `json:"users"`
	// since 0.5.2: Psiphon countries; Users then also holds each client's
	// copy per country (email "name~DE", its own UUID)
	Countries []string `json:"countries,omitempty"`
	// since 0.5.3: "reality" for a direct download inbound (no Cert/Key)
	Security    string `json:"security,omitempty"`
	RealityPriv string `json:"realityPriv,omitempty"`
	ShortID     string `json:"shortId,omitempty"`
	Dest        string `json:"dest,omitempty"`
	// since 0.5.5: upload door with REALITY on UpPort (hybrid.go); the
	// keys are in RealityPriv / ShortID / Dest, Security stays TLS
	UpPort int    `json:"upPort,omitempty"`
	UpSNI  string `json:"upSNI,omitempty"`
	// since 0.5.6: YouTube and Google through WARP (Egress may also be
	// "warpall": everything through WARP)
	GoogleWarp bool `json:"googleWarp,omitempty"`
	// since 0.5.12: "ws" = WebSocket + TLS instead of XHTTP ("" = xhttp)
	Network string `json:"network,omitempty"`
}

type CDNUser struct {
	ID    string `json:"id"`
	Email string `json:"email"`
}

// cdnInboundsFor: the enabled CDN inbounds of a node with their active
// clients.
func cdnInboundsFor(st *State, n *Node) []CDNInbound {
	out := []CDNInbound{}
	for _, ib := range st.Inbounds {
		if !ib.OnNode || !ib.Enabled || ib.Exit != n.ID {
			continue
		}
		ni := CDNInbound{Tag: ib.Tag, Port: ib.Port, Path: ib.Path, SNI: ib.SNI, Cert: ib.NodeCert, Key: ib.NodeKey,
			Egress: normEgress(ib.Egress), GoogleWarp: ib.GoogleWarp, Users: []CDNUser{}}
		if ib.Direct {
			ni.Security, ni.RealityPriv, ni.ShortID, ni.Dest = "reality", ib.RealityPriv, ib.ShortID, ib.Dest
			ni.Cert, ni.Key = "", ""
		} else if ib.UpPort > 0 {
			ni.UpPort, ni.UpSNI, ni.RealityPriv, ni.ShortID, ni.Dest = ib.UpPort, ib.UpSNI, ib.RealityPriv, ib.ShortID, ib.UpDest
		}
		if ib.Network == "ws" && !ib.Direct {
			ni.Network, ni.UpPort = "ws", 0
		}
		ni.Countries = countriesFor(st, ib)
		for _, c := range st.Clients {
			if c.Active() && clientIn(c, ib.ID) {
				ni.Users = append(ni.Users, CDNUser{ID: c.UUID, Email: c.Name})
				for _, cc := range ni.Countries {
					ni.Users = append(ni.Users, CDNUser{ID: derivedUUID(c.UUID, cfonPrefix+cc), Email: countryEmail(c.Name, cc)})
				}
			}
		}
		out = append(out, ni)
	}
	return out
}

// nodeHasCDN: some inbound (even a disabled one) runs on this node.
func nodeHasCDN(st *State, n *Node) bool {
	for _, ib := range st.Inbounds {
		if ib.OnNode && ib.Exit == n.ID {
			return true
		}
	}
	return false
}

var hostRe = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,62}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,62}[a-zA-Z0-9])?)+$`)

// parseCDNAddrs reads the addresses for the links: IPs or names, separated
// by spaces, commas or new lines (at most 20).
func parseCDNAddrs(s string) ([]string, error) {
	out := []string{}
	seen := map[string]bool{}
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\r' || r == '\t' || r == '،' }) {
		f = strings.Trim(f, "[]")
		if ip := net.ParseIP(f); ip != nil {
			f = ip.String()
		} else if !hostRe.MatchString(f) {
			return nil, fmt.Errorf("bad address %q", f)
		}
		if !seen[f] {
			seen[f] = true
			out = append(out, f)
		}
	}
	if len(out) > 20 {
		return nil, errors.New("at most 20 addresses")
	}
	return out, nil
}

// checkNodeCert: the PEM pair is valid, not expired, and covers domain.
func checkNodeCert(certPEM, keyPEM, domain string) error {
	if strings.TrimSpace(certPEM) == "" || strings.TrimSpace(keyPEM) == "" {
		return errors.New("certificate and private key are required (e.g. a Cloudflare Origin Certificate)")
	}
	pair, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		return fmt.Errorf("certificate / key: %v", err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return err
	}
	if time.Now().After(leaf.NotAfter) {
		return errors.New("the certificate has expired")
	}
	if err := leaf.VerifyHostname(domain); err != nil {
		return fmt.Errorf("the certificate is not for %s", domain)
	}
	return nil
}

func normPEM(s string) string {
	s = strings.ReplaceAll(strings.TrimSpace(s), "\r\n", "\n")
	if b, _ := pem.Decode([]byte(s)); b == nil {
		return s
	}
	return s + "\n"
}

// ---------- Iran side: keep the nodes' client lists current ----------

var cdnPushed sync.Map // node id -> hash of the CDN part last sent
var cdnBusy sync.Map   // node id -> a background push is running
var cdnErr sync.Map    // node id -> last background push error

func cdnHash(list []CDNInbound) string {
	if len(list) == 0 {
		return ""
	}
	b, _ := json.Marshal(list)
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// syncCDNNodes pushes the config again (in the background) to every node
// whose CDN inbounds or their clients changed since the last push.
func (a *App) syncCDNNodes(st *State) {
	for _, n := range st.Nodes {
		if !nodeLinkReady(n) || n.APIFP == "" {
			continue
		}
		h := cdnHash(cdnInboundsFor(st, n))
		old, known := cdnPushed.Load(n.ID)
		if (!known && h == "") || (known && old.(string) == h) {
			continue
		}
		id := n.ID
		if _, running := cdnBusy.LoadOrStore(id, true); running {
			continue
		}
		go func() {
			defer cdnBusy.Delete(id)
			err := a.pushNode(id)
			msg := ""
			if err != nil {
				msg = err.Error()
			}
			if old, _ := cdnErr.Swap(id, msg); old != msg && msg != "" { // log each new error once
				a.nodeLog(id, "CDN inbounds: %s", msg)
			}
		}()
	}
}

// nodeCDNStats pulls (and resets) the CDN clients' traffic of every node
// with CDN inbounds: client name -> bytes up / down.
func (a *App) nodeCDNStats(st *State) (up, down map[string]int64, perNode map[string][2]int64) {
	up, down, perNode = map[string]int64{}, map[string]int64{}, map[string][2]int64{}
	for _, n := range st.Nodes {
		if !nodeHasCDN(st, n) || n.APIFP == "" || n.Agent == nil || versionLess(n.Agent.Version, minCDNAgent) {
			continue
		}
		var r struct {
			Users map[string][2]int64 `json:"users"`
		}
		if err := agentCall(n, "GET", "/v1/stats", nil, nil, &r, 15*time.Second); err != nil {
			continue
		}
		var nu, nd int64
		for name, v := range r.Users {
			name, _, _ = strings.Cut(name, "~") // country copies count to the client
			up[name] += v[0]
			down[name] += v[1]
			nu += v[0]
			nd += v[1]
		}
		perNode[n.ID] = [2]int64{nu, nd}
	}
	return
}

// ---------- node side ----------

// cdnNodeParts: the CDN inbounds and their routing rules for the node's
// Xray. rest is the IPv4 exit ("warp", or "block" with no WARP).
func cdnNodeParts(list []CDNInbound, rest string, cfonOut map[string]string) (inbounds, rules []M) {
	for _, ib := range list {
		tag := "cdn-" + ib.Tag
		// country copies first: TCP into that country's Psiphon, QUIC
		// refused (Psiphon has no UDP), other UDP through WARP; a country
		// whose Psiphon is not running is blocked rather than leaked
		for _, cc := range ib.Countries {
			emails := []string{}
			for _, u := range ib.Users {
				if strings.HasSuffix(u.Email, "~"+cc) {
					emails = append(emails, u.Email)
				}
			}
			if len(emails) == 0 {
				continue
			}
			out, ok := cfonOut[cc]
			if !ok {
				rules = append(rules, M{"type": "field", "inboundTag": []string{tag}, "user": emails, "outboundTag": "block"})
				continue
			}
			rules = append(rules,
				M{"type": "field", "inboundTag": []string{tag}, "user": emails, "network": "tcp", "outboundTag": out},
				M{"type": "field", "inboundTag": []string{tag}, "user": emails, "network": "udp", "port": "443", "outboundTag": "block"},
				M{"type": "field", "inboundTag": []string{tag}, "user": emails, "outboundTag": rest})
		}
		users := []M{}
		for _, u := range ib.Users {
			users = append(users, M{"id": u.ID, "email": u.Email, "level": 1})
		}
		ss := M{"network": "xhttp", "security": "tls",
			"xhttpSettings": M{"path": ib.Path, "mode": "auto"},
			"tlsSettings": M{"serverName": ib.SNI, "minVersion": "1.2", "alpn": []string{"h2", "http/1.1"},
				"certificates": []M{{"certificate": pemLines(ib.Cert), "key": pemLines(ib.Key)}}}}
		if ib.Network == "ws" && ib.Security != "reality" { // since 0.5.12
			ss = M{"network": "ws", "security": "tls",
				"wsSettings": M{"path": ib.Path},
				"tlsSettings": M{"serverName": ib.SNI, "minVersion": "1.2", "alpn": []string{"http/1.1"},
					"certificates": []M{{"certificate": pemLines(ib.Cert), "key": pemLines(ib.Key)}}}}
		}
		if ib.Security == "reality" { // direct download inbound (direct.go)
			ss = M{"network": "xhttp", "security": "reality",
				"xhttpSettings": M{"path": ib.Path, "mode": "auto"},
				"realitySettings": M{"show": false, "dest": ib.Dest, "xver": 0, "serverNames": []string{ib.SNI},
					"privateKey": ib.RealityPriv, "shortIds": []string{ib.ShortID}}}
		}
		in := M{"tag": tag, "listen": "::", "port": ib.Port, "protocol": "vless",
			"settings":       M{"clients": users, "decryption": "none"},
			"streamSettings": ss,
			"sniffing":       M{"enabled": true, "destOverride": []string{"http", "tls", "quic"}, "routeOnly": true}}
		if ib.UpPort > 0 && ib.Security != "reality" && ib.Network != "ws" { // two doors (hybrid.go)
			inbounds = append(inbounds, hybridNodeInbounds(ib, in)...)
		} else {
			inbounds = append(inbounds, in)
		}
		if ib.GoogleWarp && ib.Egress != egressWarpAll && rest != "block" {
			rules = append(rules, M{"type": "field", "inboundTag": []string{tag}, "domain": googleDomains, "outboundTag": rest})
		}
		switch ib.Egress {
		case egressWarpAll:
			rules = append(rules, M{"type": "field", "inboundTag": []string{tag}, "outboundTag": rest})
			continue
		case egressV6:
			rules = append(rules,
				M{"type": "field", "inboundTag": []string{tag}, "ip": []string{"::/0"}, "outboundTag": "direct"},
				M{"type": "field", "inboundTag": []string{tag}, "outboundTag": "block"})
		default:
			rules = append(rules,
				M{"type": "field", "inboundTag": []string{tag}, "ip": []string{"::/0"}, "outboundTag": "direct"},
				M{"type": "field", "inboundTag": []string{tag}, "network": "tcp,udp", "outboundTag": rest})
		}
	}
	return
}

func pemLines(s string) []string {
	return strings.Split(strings.TrimRight(strings.ReplaceAll(s, "\r\n", "\n"), "\n"), "\n")
}

// checkNodeInbounds: the agent's checks before it takes a config.
func checkNodeInbounds(c *NodeConf, list []CDNInbound) error {
	busy := map[int]string{c.APIPort: "agent API", c.LinkPort: "link", c.ProbePort: "probe", c.PsiUpPort: "Psiphon", c.StatsPort: "stats"}
	for _, in := range c.Cfon {
		if in != nil {
			busy[in.Port] = "Psiphon"
		}
	}
	running := map[int]bool{}
	if c.Link != nil {
		for _, ib := range c.Link.Inbounds {
			running[ib.Port] = true
			if ib.UpPort > 0 {
				running[ib.UpPort] = true
			}
		}
	}
	seen := map[int]bool{}
	for _, ib := range list {
		if ib.Port <= 0 || ib.Port > 65535 || ib.Tag == "" || !strings.HasPrefix(ib.Path, "/") {
			return fmt.Errorf("bad CDN inbound %q", ib.Tag)
		}
		if what, ok := busy[ib.Port]; ok && ib.Port != 0 {
			return fmt.Errorf("port %d is used by the %s on the node", ib.Port, what)
		}
		if seen[ib.Port] {
			return fmt.Errorf("port %d is used twice", ib.Port)
		}
		seen[ib.Port] = true
		if !running[ib.Port] && !portFree(ib.Port) {
			return fmt.Errorf("port %d is busy on the node", ib.Port)
		}
		if ib.UpPort > 0 && ib.Security != "reality" {
			if ib.UpPort > 65535 || seen[ib.UpPort] {
				return fmt.Errorf("upload port %d is used twice", ib.UpPort)
			}
			if what, ok := busy[ib.UpPort]; ok {
				return fmt.Errorf("upload port %d is used by the %s on the node", ib.UpPort, what)
			}
			seen[ib.UpPort] = true
			if !running[ib.UpPort] && !portFree(ib.UpPort) {
				return fmt.Errorf("upload port %d is busy on the node", ib.UpPort)
			}
			if ib.RealityPriv == "" || ib.ShortID == "" || ib.Dest == "" || ib.UpSNI == "" {
				return fmt.Errorf("CDN inbound %s: REALITY keys of the upload door missing", ib.Tag)
			}
		}
		if ib.Security == "reality" {
			if ib.RealityPriv == "" || ib.ShortID == "" || ib.Dest == "" {
				return fmt.Errorf("direct inbound %s: REALITY keys missing", ib.Tag)
			}
			continue
		}
		if _, err := tls.X509KeyPair([]byte(ib.Cert), []byte(ib.Key)); err != nil {
			return fmt.Errorf("CDN inbound %s certificate: %v", ib.Tag, err)
		}
	}
	return nil
}

// nodeUserStats: per-user traffic of the node's Xray (and reset): only
// users of CDN inbounds (level 1) have counters.
func nodeUserStats(c *NodeConf) (map[string][2]int64, error) {
	out := map[string][2]int64{}
	if c.StatsPort == 0 {
		return out, nil
	}
	m, err := queryStats(c.xray(), c.StatsPort)
	if err != nil {
		return nil, err
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		f := strings.Split(k, ">>>")
		if len(f) != 4 || f[0] != "user" || f[2] != "traffic" {
			continue
		}
		v := out[f[1]]
		if f[3] == "uplink" {
			v[0] += m[k]
		} else {
			v[1] += m[k]
		}
		out[f[1]] = v
	}
	return out, nil
}

// minCDNWSAgent is the first node agent that runs a CDN inbound over
// WebSocket.
const minCDNWSAgent = "0.5.12"

func nodeHasCDNWS(st *State, n *Node) bool {
	for _, ib := range st.Inbounds {
		if ib.OnNode && !ib.Direct && ib.Network == "ws" && ib.Exit == n.ID {
			return true
		}
	}
	return false
}

// cdnAddr is one address of a client's CDN links; Op names the operator
// list it came from ("" = the inbound's main list).
type cdnAddr struct{ At, Op string }

// opAll / opMain: the client's operator choice besides an operator key
// (since 0.5.13): "" = all operators (the default), "main" = only the
// inbound's main list.
const opMain = "main"

// cdnLinkAddrsFor: the addresses of a client's CDN links (since 0.5.13
// every address is used): the main list for everyone, then the list of
// the client's operator, or of every operator for "all operators". An
// address is used once. Nothing at all = the domain itself.
func cdnLinkAddrsFor(ib *Inbound, c *Client) []cdnAddr {
	out, seen := []cdnAddr{}, map[string]bool{}
	add := func(op string, list []string) {
		for _, a := range list {
			if !seen[a] {
				seen[a] = true
				out = append(out, cdnAddr{a, op})
			}
		}
	}
	add("", ib.CDNAddrs)
	op := ""
	if c != nil {
		op = c.Op
	}
	switch op {
	case opMain:
	case "":
		for _, o := range ibOps {
			add(o.Key, ib.OpAddrs[o.Key])
		}
	default:
		add(op, ib.OpAddrs[op])
	}
	if len(out) == 0 {
		out = append(out, cdnAddr{ib.SNI, ""})
	}
	return out
}

// opShort: the operator's short name in link names.
var opShort = map[string]string{"mci": "MCI", "irancell": "MTN", "tci": "TCI", "rightel": "RTL", "shatel": "Shatel",
	"asiatech": "Asiatech", "respina": "Respina", "mobinnet": "Mobinnet", "afranet": "Afranet", "parsonline": "ParsOnline",
	"hiweb": "HiWeb", "other": "IR"}

// cdnLinkAddrs: where a CDN inbound's links point.
func cdnLinkAddrs(ib *Inbound) []string {
	if len(ib.CDNAddrs) > 0 {
		return ib.CDNAddrs
	}
	return []string{ib.SNI}
}

// ---------- ports (since 0.5.1) ----------

// minCDNPortsAgent is the first agent that lists its free Cloudflare ports
// and opens the CDN ports in its firewall.
const minCDNPortsAgent = "0.5.1"

// CDNPort is one Cloudflare HTTPS port as the node sees it.
type CDNPort struct {
	Port int    `json:"port"`
	Free bool   `json:"free"`
	By   string `json:"by,omitempty"` // what holds it when it is not free
}

// cdnPortScan: which Cloudflare HTTPS ports this node can give a CDN
// inbound. A port its own CDN inbound already uses counts as taken (by
// "sixray"), so a second inbound gets another one.
func cdnPortScan(c *NodeConf) []CDNPort {
	own := map[int]bool{}
	if c.Link != nil {
		for _, ib := range c.Link.Inbounds {
			own[ib.Port] = true
			if ib.UpPort > 0 {
				own[ib.UpPort] = true
			}
		}
	}
	out := []CDNPort{}
	for _, p := range cfHTTPSPorts {
		cp := CDNPort{Port: p}
		switch {
		case own[p] || p == c.APIPort || p == c.LinkPort || p == c.StatsPort:
			cp.By = "sixray"
		case !portFree(p):
			cp.By = "another program"
		default:
			cp.Free = true
		}
		out = append(out, cp)
	}
	return out
}

// openCDNFirewall lets TCP port p in for good when a firewall is active on
// the node (ufw, firewalld, or ip6tables with a closed INPUT chain). The
// ip6tables rule is not saved, so the agent sets it again at every start.
func openCDNFirewall(p int) {
	if _, err := exec.LookPath("ufw"); err == nil {
		if out, _ := run(10*time.Second, "ufw", "status"); strings.Contains(out, "Status: active") {
			_, _ = run(20*time.Second, "ufw", "allow", fmt.Sprintf("%d/tcp", p))
			return
		}
	}
	if _, err := exec.LookPath("firewall-cmd"); err == nil {
		if out, _ := run(10*time.Second, "firewall-cmd", "--state"); strings.TrimSpace(out) == "running" {
			port := fmt.Sprintf("%d/tcp", p)
			_, _ = run(20*time.Second, "firewall-cmd", "--add-port="+port)
			_, _ = run(20*time.Second, "firewall-cmd", "--permanent", "--add-port="+port)
			return
		}
	}
	if _, err := exec.LookPath("ip6tables"); err == nil {
		rule := []string{"INPUT", "-p", "tcp", "--dport", strconv.Itoa(p), "-m", "comment", "--comment", "sixray-cdn", "-j", "ACCEPT"}
		if _, err := run(10*time.Second, "ip6tables", append([]string{"-C"}, rule...)...); err != nil {
			_, _ = run(10*time.Second, "ip6tables", append([]string{"-I", "INPUT", "1"}, rule[1:]...)...)
		}
	}
}

// openCDNPorts opens every CDN inbound port of the config (not in tests).
func openCDNPorts(c *NodeConf) {
	if c.Link == nil || os.Getenv("SIXRAY_NODE_DIR") != "" {
		return
	}
	for _, ib := range c.Link.Inbounds {
		openCDNFirewall(ib.Port)
		if ib.UpPort > 0 {
			openCDNFirewall(ib.UpPort)
		}
	}
}

// ---------- Iran side: check and pick the port ----------

// cdnReach: the CDN port of the node answers TLS from outside (here from
// the Iran server over IPv6). A cloud firewall of the provider that blocks
// the port fails here too.
func cdnReach(n *Node, ib *Inbound) error {
	d := &net.Dialer{Timeout: 8 * time.Second}
	conn, err := tls.DialWithDialer(d, "tcp6", net.JoinHostPort(strings.Trim(n.IPv6, "[]"), strconv.Itoa(ib.Port)),
		&tls.Config{ServerName: ib.SNI, InsecureSkipVerify: true, NextProtos: []string{"h2", "http/1.1"}})
	if err != nil {
		return err
	}
	return conn.Close()
}

// cdnFreePorts asks the node (agent 0.5.1 or newer, updated first when
// older) for the Cloudflare ports it can give, in Cloudflare's order.
func (a *App) cdnFreePorts(id string) ([]int, error) {
	st, _ := a.store.Get()
	n := st.Node(id)
	if n == nil {
		return nil, errors.New("no such node")
	}
	if !nodeLinkReady(n) || n.APIFP == "" {
		return nil, errors.New("the node is not ready yet")
	}
	var s AgentStatus
	if err := agentCall(n, "GET", "/v1/status", nil, nil, &s, 20*time.Second); err != nil {
		return nil, err
	}
	if versionLess(s.Version, minCDNPortsAgent) {
		unlock := nodeLock(id)
		a.nodeLog(id, "Agent v%s is older than %s: sending agent v%s first ...", s.Version, minCDNPortsAgent, version)
		err := a.updateNodeAgentWait(id)
		unlock()
		if err != nil {
			return nil, fmt.Errorf("agent update: %v", err)
		}
	}
	var ports []CDNPort
	if err := agentCall(n, "GET", "/v1/cdnports", nil, nil, &ports, 20*time.Second); err != nil {
		return nil, err
	}
	used := map[int]bool{n.APIPort: true, n.LinkPort: true}
	for _, ib := range st.Inbounds {
		if ib.OnNode && ib.Exit == id {
			used[ib.Port] = true
		}
	}
	out := []int{}
	for _, p := range ports {
		if p.Free && !used[p.Port] {
			out = append(out, p.Port)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no Cloudflare HTTPS port (%v) is free on the node", cfHTTPSPorts)
	}
	return out, nil
}

// cdnSettle runs after a CDN inbound was added and pushed. It checks that
// the port answers from outside; with auto, it moves the inbound to the
// next free Cloudflare port until one answers. The text is a warning for
// the panel ("" = all good).
func (a *App) cdnSettle(ibID string, auto bool, cands []int) string {
	st, _ := a.store.Get()
	ib := st.Inbound(ibID)
	if ib == nil {
		return ""
	}
	n := st.Node(ib.Exit)
	if n == nil {
		return ""
	}
	if cdnReach(n, ib) == nil {
		return ""
	}
	first := ib.Port
	if auto {
		for _, p := range cands {
			if p == first {
				continue
			}
			_ = a.store.Update(func(st *State) error {
				if x := st.Inbound(ibID); x != nil {
					x.Port = p
				}
				return nil
			})
			if err := a.syncExit(ib.Exit); err != nil {
				continue
			}
			cp := *ib
			cp.Port = p
			if cdnReach(n, &cp) == nil {
				a.nodeLog(n.ID, "CDN inbound %s: port %d did not answer from outside, using %d", ib.Remark, first, p)
				return ""
			}
		}
		// none answered: back to the first one
		_ = a.store.Update(func(st *State) error {
			if x := st.Inbound(ibID); x != nil {
				x.Port = first
			}
			return nil
		})
		_ = a.syncExit(ib.Exit)
	}
	return fmt.Sprintf("port %d of the node does not answer from outside: open it in the provider's firewall (cloud firewall / security group)", first)
}

// handleCDNTest: "Test" on a CDN inbound card (since 0.5.2). Says what is
// wrong in plain steps: the node agent and its Xray, who holds the port on
// the node, whether the port answers TLS from outside, and whether the
// domain resolves through Cloudflare.
func (a *App) handleCDNTest(w http.ResponseWriter, r *http.Request) {
	st, _ := a.store.Get()
	ib := st.Inbound(r.PathValue("id"))
	if ib == nil || !ib.OnNode {
		jsonErr(w, 404, "no such CDN inbound")
		return
	}
	if ib.Direct {
		a.handleDirectTest(w, ib, st)
		return
	}
	n := st.Node(ib.Exit)
	if n == nil {
		jsonErr(w, 400, "the exit node is gone")
		return
	}
	type check struct {
		Name string `json:"name"`
		OK   bool   `json:"ok"`
		Info string `json:"info"`
	}
	out := []check{}
	var s AgentStatus
	if err := agentCall(n, "GET", "/v1/status", nil, nil, &s, 20*time.Second); err != nil {
		out = append(out, check{"agent", false, err.Error()})
	} else {
		need := minCDNAgent
		if ib.UpPort > 0 {
			need = minHybridAgent
		}
		if ib.Network == "ws" {
			need = minCDNWSAgent
		}
		ok := !versionLess(s.Version, need)
		info := "v" + s.Version
		if !ok {
			info += " (needs " + need + ": press Update agent on the node)"
		}
		out = append(out, check{"agent", ok, info})
		xi := "running"
		if !s.XrayActive || s.XrayError != "" {
			xi = orDefault(s.XrayError, "not running")
		}
		out = append(out, check{"node xray", s.XrayActive && s.XrayError == "", xi})
		if ib.Egress != egressV6 {
			wi := "IPv4 sites go out through WARP: " + orDefault(s.WarpIP, "ok")
			if !s.WarpOK {
				wi = "WARP is not working on the node, so IPv4 sites do not open: " + orDefault(s.WarpError, "no WARP account")
			}
			out = append(out, check{"warp", s.WarpOK, wi})
		}
		var ports []CDNPort
		if err := agentCall(n, "GET", "/v1/cdnports", nil, nil, &ports, 20*time.Second); err == nil {
			for _, p := range ports {
				if p.Port == ib.Port {
					// "sixray" = our own CDN inbound listens there (good)
					out = append(out, check{"port on node", p.By == "sixray", fmt.Sprintf("%d: %s", p.Port, orDefault(p.By, "nobody listens (the config did not reach the node)"))})
				}
			}
		}
	}
	if err := cdnReach(n, ib); err != nil {
		out = append(out, check{"from outside", false, fmt.Sprintf("[%s]:%d does not answer TLS: %v (cloud firewall of the provider?)", strings.Trim(n.IPv6, "[]"), ib.Port, err)})
	} else {
		out = append(out, check{"from outside", true, fmt.Sprintf("[%s]:%d answers TLS", strings.Trim(n.IPv6, "[]"), ib.Port)})
	}
	// through Cloudflare: the name must resolve to Cloudflare, not to the node
	ips, err := net.LookupIP(ib.SNI)
	switch {
	case err != nil:
		out = append(out, check{"DNS", false, err.Error()})
	default:
		cf, node := false, false
		for _, ip := range ips {
			if ip.Equal(net.ParseIP(strings.Trim(n.IPv6, "[]"))) {
				node = true
			}
			if cfIP(ip) {
				cf = true
			}
		}
		info := fmt.Sprint(ips)
		if node {
			info += " — the record shows the node itself: turn the orange cloud (Proxied) on"
		}
		out = append(out, check{"DNS", cf && !node, info})
	}
	if err := cdnViaCF(ib); err != nil {
		out = append(out, check{"via Cloudflare", false, err.Error()})
	} else {
		out = append(out, check{"via Cloudflare", true, "Cloudflare reaches the node"})
	}
	if ib.UpPort > 0 {
		for _, c := range hybridChecks(n, ib) {
			out = append(out, check{c[0], c[1] == "ok", c[2]})
		}
	}
	writeJSON(w, out)
}

// cfIP: an address in Cloudflare's published ranges.
func cfIP(ip net.IP) bool {
	for _, c := range []string{"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18",
		"190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14",
		"172.64.0.0/13", "131.0.72.0/22", "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32",
		"2a06:98c0::/29", "2c0f:f248::/32"} {
		if _, n, _ := net.ParseCIDR(c); n.Contains(ip) {
			return true
		}
	}
	return false
}

// cdnViaCF asks Cloudflare for the inbound's path over HTTPS. Xray answers
// an XHTTP path with no session with 404/400; Cloudflare's own errors (52x)
// mean it cannot reach or trust the node.
func cdnViaCF(ib *Inbound) error {
	u := fmt.Sprintf("https://%s:%d%s", ib.SNI, ib.Port, ib.Path)
	cl := &http.Client{Timeout: 15 * time.Second}
	resp, err := cl.Get(u)
	if err != nil {
		return fmt.Errorf("%s: %v", u, err)
	}
	resp.Body.Close()
	switch resp.StatusCode {
	case 520, 521, 522, 523, 524:
		return fmt.Errorf("Cloudflare %d: it cannot reach the node on port %d (record IPv6, port, firewall)", resp.StatusCode, ib.Port)
	case 525, 526:
		return fmt.Errorf("Cloudflare %d: TLS to the node failed (SSL mode Full (strict), certificate for %s)", resp.StatusCode, ib.SNI)
	}
	if resp.Header.Get("Server") != "cloudflare" {
		return fmt.Errorf("%s did not come through Cloudflare (orange cloud off?)", ib.SNI)
	}
	return nil
}

// setOpAddrs sets the link addresses of some operators (since 0.5.12):
// text per operator key, empty text = no list for that operator.
func setOpAddrs(ib *Inbound, in map[string]*string) error {
	for op, txt := range in {
		if !validOp(op) {
			return fmt.Errorf("unknown operator %q", op)
		}
		if txt == nil {
			continue
		}
		addrs, err := parseCDNAddrs(*txt)
		if err != nil {
			return fmt.Errorf("%s: %v", op, err)
		}
		if len(addrs) == 0 {
			delete(ib.OpAddrs, op)
			continue
		}
		if ib.OpAddrs == nil {
			ib.OpAddrs = map[string][]string{}
		}
		ib.OpAddrs[op] = addrs
	}
	if len(ib.OpAddrs) == 0 {
		ib.OpAddrs = nil
	}
	return nil
}
