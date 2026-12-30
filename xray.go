package main

// Xray config: SixRay generates the whole config of its OWN Xray instance
// (sixray-xray.service, see core.go) from its state, tests it with
// `xray run -test`, keeps the file's owner/mode, restarts that unit and rolls
// back to the previous file if it does not come up. Other Xray installs on
// the server are never read or touched.

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

type CoreInfo struct {
	Installed bool   `json:"installed"`
	Version   string `json:"version"`
	Active    bool   `json:"active"`
	State     string `json:"state"`
	Bin       string `json:"bin"`
}

func xrayVersion(bin string) string {
	out, _ := run(10*time.Second, bin, "version")
	f := strings.Fields(out)
	if len(f) >= 2 {
		return f[1]
	}
	return ""
}

func DetectCore(service string) CoreInfo {
	c := CoreInfo{Bin: xrayBin()}
	if c.Bin == "" {
		return c
	}
	c.Installed = true
	c.Version = xrayVersion(c.Bin)
	c.State = svc("is-active", service)
	c.Active = c.State == "active"
	return c
}

// ---------- config generation (Iran) ----------

type M = map[string]any

const iranXrayHeader = "sixray"

// countriesFor lists the Psiphon countries an inbound gets extra client
// copies for: it must exit through a ready node with WARP egress.
func countriesFor(st *State, ib *Inbound) []string {
	if ib.Exit == "" || ib.Egress == egressV6 {
		return nil
	}
	n := st.Node(ib.Exit)
	if n == nil || !nodeLinkReady(n) {
		return nil
	}
	// only countries the node has confirmed (its agent knows the path), so
	// no link is handed out before the node can carry it
	out := []string{}
	for _, cc := range normCountries(n.Countries) {
		if n.Agent != nil && slices.Contains(n.Agent.Paths, cfonPrefix+cc) {
			out = append(out, cc)
		}
	}
	return out
}

// clientIdentity is one Xray user of a client in an inbound: the client
// itself (cc == "") or its copy for one Psiphon country.
func clientUser(ib *Inbound, c *Client, cc string) M {
	email, id, pw := c.Name, c.UUID, c.Password
	if cc != "" {
		email = countryEmail(c.Name, cc)
		id = derivedUUID(c.UUID, cfonPrefix+cc)
		pw = derivedPass(c.Password, cfonPrefix+cc)
	}
	switch ib.Protocol {
	case "vless":
		u := M{"id": id, "email": email, "level": 0}
		if ib.Network == "tcp" && (ib.Security == "reality" || ib.Security == "tls") {
			u["flow"] = "xtls-rprx-vision"
		}
		return u
	case "vmess":
		return M{"id": id, "email": email, "level": 0}
	case "trojan":
		return M{"password": pw, "email": email, "level": 0}
	case "shadowsocks":
		return M{"password": pw, "method": orDefault(ib.SSMethod, "chacha20-ietf-poly1305"), "email": email, "level": 0}
	}
	return nil
}

func clientIn(c *Client, ibID string) bool {
	for _, id := range c.Inbounds {
		if id == ibID {
			return true
		}
	}
	return false
}

func clientsFor(st *State, ib *Inbound) []M {
	out := []M{}
	ccs := countriesFor(st, ib)
	for _, c := range st.Clients {
		if !c.Active() || !clientIn(c, ib.ID) {
			continue
		}
		if u := clientUser(ib, c, ""); u != nil {
			out = append(out, u)
		}
		for _, cc := range ccs {
			if u := clientUser(ib, c, cc); u != nil {
				out = append(out, u)
			}
		}
	}
	return out
}

func streamFor(ib *Inbound) M {
	ss := M{"network": ib.Network, "security": ib.Security}
	switch ib.Network {
	case "ws":
		ss["wsSettings"] = M{"path": ib.Path}
	case "xhttp":
		ss["xhttpSettings"] = M{"path": ib.Path, "mode": "auto"}
	}
	switch ib.Security {
	case "reality":
		ss["realitySettings"] = M{
			"show": false, "target": ib.Dest, "xver": 0,
			"serverNames": []string{ib.SNI}, "privateKey": ib.RealityPriv,
			"shortIds": []string{"", ib.ShortID},
		}
	case "tls":
		t := M{"serverName": ib.SNI, "minVersion": "1.2",
			"certificates": []M{{"certificateFile": ib.CertFile, "keyFile": ib.KeyFile}}}
		if ib.Network == "tcp" {
			t["alpn"] = []string{"h2", "http/1.1"}
		}
		ss["tlsSettings"] = t
	}
	return ss
}

// nodeOutboundTag: "node-<id>" is the WARP path (the node's original user,
// unchanged since 0.1), "node-<id>-v6" IPv6 only, "node-<id>-cf-DE" a
// Psiphon country. All share the node's one link port.
func nodeOutboundTag(id, path string) string {
	if path == "" {
		return "node-" + id
	}
	return "node-" + id + "-" + path
}

// nodePathUUID is the link user on the node for an egress path.
func nodePathUUID(n *Node, path string) string {
	if path == "" {
		return n.LinkUUID
	}
	return derivedUUID(n.LinkUUID, path)
}

func nodeOutbound(n *Node, path string) M {
	user := M{"id": nodePathUUID(n, path), "encryption": "none"}
	ss := M{"security": "reality",
		"realitySettings": M{"serverName": n.SNI, "fingerprint": "chrome", "publicKey": n.RealityPub, "shortId": n.ShortID},
		// the link to the node is IPv6 only, even when the name also has an A record
		"sockopt": M{"domainStrategy": "ForceIPv6"},
	}
	if n.Transport == "xhttp" {
		ss["network"] = "xhttp"
		ss["xhttpSettings"] = M{"path": n.XHTTPPath, "mode": "auto"}
	} else {
		ss["network"] = "tcp"
		user["flow"] = "xtls-rprx-vision"
	}
	return M{"tag": nodeOutboundTag(n.ID, path), "protocol": "vless",
		"settings":       vlessTo(strings.Trim(n.IPv6, "[]"), n.LinkPort, user),
		"streamSettings": ss}
}

// xrayNestedVLESS: the installed Xray is older than 25.9 and only reads
// the nested "vnext" form. Set by applyIran from the Xray version.
var xrayNestedVLESS bool

// xrayWantsNested: versions before 25.9 do not read the flat form.
func xrayWantsNested(ver string) bool {
	return ver != "" && versionLess(ver, "25.9.0")
}

// vlessTo: VLESS outbound settings. Since 0.5.0 the flat form (address,
// port and the user's fields side by side): Xray 25.9 and later read it,
// and Xray 26.12.22 and later no longer read the old nested "vnext" form
// (with it the Iran Xray did not start at all).
// xrayNestedSocks: the installed Xray is older than 25.10 and only reads
// the nested "servers" form of SOCKS outbounds (Psiphon exits on nodes).
var xrayNestedSocks bool

// setXrayForms picks the outbound forms for the installed Xray version.
func setXrayForms(ver string) {
	xrayNestedVLESS = xrayWantsNested(ver)
	xrayNestedSocks = ver != "" && versionLess(ver, "25.10.0")
}

// socksTo: SOCKS outbound settings, flat since 0.5.2 (Xray 26.12.22 no
// longer reads "servers", which stopped a node's Xray with countries).
func socksTo(addr string, port int) M {
	if xrayNestedSocks {
		return M{"servers": []M{{"address": addr, "port": port}}}
	}
	return M{"address": addr, "port": port}
}

func vlessTo(addr string, port int, user M) M {
	if xrayNestedVLESS {
		return M{"vnext": []M{{"address": addr, "port": port, "users": []M{user}}}}
	}
	s := M{"address": addr, "port": port}
	for k, v := range user {
		s[k] = v
	}
	return s
}

func nodeLinkReady(n *Node) bool {
	return n.LinkPort > 0 && n.LinkUUID != "" && n.RealityPub != "" && n.IPv6 != ""
}

func BuildIranConfig(st *State) M {
	inbounds := []M{}
	rules := []M{}
	outbounds := []M{
		{"tag": "direct", "protocol": "freedom", "settings": M{}},
		{"tag": "block", "protocol": "blackhole"},
	}
	ready := map[string]*Node{}
	for _, n := range st.Nodes {
		if nodeLinkReady(n) {
			ready[n.ID] = n
		}
	}
	// which extra egress paths each node needs
	needPath := map[string]map[string]bool{}   // node -> path (v6, w4, g, v6g)
	cfTags := map[string]map[string][]string{} // node -> country -> inbound tags
	for _, ib := range st.Inbounds {
		if !ib.Enabled || ib.OnNode || ready[ib.Exit] == nil {
			continue
		}
		if p := inboundPath(ib); p != "" {
			if needPath[ib.Exit] == nil {
				needPath[ib.Exit] = map[string]bool{}
			}
			needPath[ib.Exit][p] = true
			if ib.Egress == egressV6 {
				continue // no countries on IPv6 only
			}
		}
		for _, cc := range countriesFor(st, ib) {
			if cfTags[ib.Exit] == nil {
				cfTags[ib.Exit] = map[string][]string{}
			}
			cfTags[ib.Exit][cc] = append(cfTags[ib.Exit][cc], ib.Tag)
		}
	}
	for _, n := range st.Nodes {
		if ready[n.ID] == nil {
			continue
		}
		outbounds = append(outbounds, nodeOutbound(n, ""))
		for _, p := range []string{pathV6, pathW4, pathG, pathV6G} {
			if needPath[n.ID][p] {
				outbounds = append(outbounds, nodeOutbound(n, p))
			}
		}
		for _, cc := range normCountries(n.Countries) {
			if len(cfTags[n.ID][cc]) > 0 { // only confirmed countries are in cfTags
				outbounds = append(outbounds, nodeOutbound(n, cfonPrefix+cc))
			}
		}
		if n.TestPort > 0 {
			tag := "test-" + n.ID
			inbounds = append(inbounds, M{"tag": tag, "listen": "127.0.0.1", "port": n.TestPort, "protocol": "socks",
				"settings": M{"auth": "noauth", "udp": false}})
			rules = append(rules, M{"type": "field", "inboundTag": []string{tag}, "outboundTag": nodeOutboundTag(n.ID, "")})
		}
	}
	// direct download inbounds: the upload part goes on untouched to the
	// node (direct.go)
	for _, ib := range st.Inbounds {
		if ib.Enabled && ib.Direct && ready[ib.Exit] != nil {
			in, rule := directRelay(ib, ready[ib.Exit])
			inbounds = append(inbounds, in)
			rules = append(rules, rule)
		}
		if ib.Enabled && ib.OnNode && !ib.Direct && ib.UpPort > 0 && ready[ib.Exit] != nil {
			in, rule := hybridRelay(ib, ready[ib.Exit])
			inbounds = append(inbounds, in)
			rules = append(rules, rule)
		}
	}
	rules = append(rules, M{"type": "field", "outboundTag": "block",
		"ip": []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "fc00::/7", "fe80::/10", "::1/128"}})
	byExit := map[string][]string{}
	for _, ib := range st.Inbounds {
		if !ib.Enabled || ib.OnNode { // CDN inbounds run on their node (cdn.go)
			continue
		}
		settings := M{"clients": clientsFor(st, ib)}
		switch ib.Protocol {
		case "vless":
			settings["decryption"] = "none"
		case "shadowsocks":
			settings["network"] = "tcp,udp"
		}
		inbounds = append(inbounds, M{
			"tag": ib.Tag, "listen": "::", "port": ib.Port, "protocol": ib.Protocol,
			"settings": settings, "streamSettings": streamFor(ib),
			"sniffing": M{"enabled": true, "destOverride": []string{"http", "tls", "quic"}, "routeOnly": true},
		})
		switch {
		case ib.Exit != "" && ready[ib.Exit] != nil && inboundPath(ib) != "":
			o := nodeOutboundTag(ib.Exit, inboundPath(ib))
			byExit[o] = append(byExit[o], ib.Tag)
		case ib.Exit != "" && ready[ib.Exit] != nil:
			byExit[nodeOutboundTag(ib.Exit, "")] = append(byExit[nodeOutboundTag(ib.Exit, "")], ib.Tag)
		case ib.Exit != "":
			// exit node not ready: block instead of silently leaking out of Iran directly
			byExit["block"] = append(byExit["block"], ib.Tag)
		}
	}
	// country copies of the clients: routed by user (email "name~DE") and
	// inbound, before the inbound's own exit rule
	nodeIDs := make([]string, 0, len(cfTags))
	for id := range cfTags {
		nodeIDs = append(nodeIDs, id)
	}
	sort.Strings(nodeIDs)
	for _, id := range nodeIDs {
		ccs := make([]string, 0, len(cfTags[id]))
		for cc := range cfTags[id] {
			ccs = append(ccs, cc)
		}
		sort.Strings(ccs)
		for _, cc := range ccs {
			tags := cfTags[id][cc]
			emails := []string{}
			seen := map[string]bool{}
			for _, c := range st.Clients {
				if !c.Active() || seen[c.Name] {
					continue
				}
				for _, t := range tags {
					if ib := inboundByTag(st, t); ib != nil && clientIn(c, ib.ID) {
						seen[c.Name] = true
						emails = append(emails, countryEmail(c.Name, cc))
						break
					}
				}
			}
			if len(emails) == 0 {
				continue
			}
			rules = append(rules, M{"type": "field", "inboundTag": tags, "user": emails, "outboundTag": nodeOutboundTag(id, cfonPrefix+cc)})
		}
	}
	keys := make([]string, 0, len(byExit))
	for k := range byExit {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		rules = append(rules, M{"type": "field", "inboundTag": byExit[k], "outboundTag": k})
	}
	cfg := M{
		"log":   M{"loglevel": "warning"},
		"api":   M{"tag": "api", "listen": fmt.Sprintf("127.0.0.1:%d", st.StatsPort), "services": []string{"StatsService"}},
		"stats": M{},
		"policy": M{
			"levels": M{"0": M{"statsUserUplink": true, "statsUserDownlink": true}},
			"system": M{"statsOutboundUplink": true, "statsOutboundDownlink": true},
		},
		"dns":       M{"servers": []string{"1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"}},
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"routing":   M{"domainStrategy": "AsIs", "rules": rules},
	}
	return cfg
}

func inboundByTag(st *State, tag string) *Inbound {
	for _, ib := range st.Inbounds {
		if ib.Tag == tag {
			return ib
		}
	}
	return nil
}

// ---------- apply with test + rollback ----------

var applyMu sync.Mutex

// testXrayConfig runs `xray run -test` on a candidate config.
func testXrayConfig(bin string, data []byte) error {
	if bin == "" {
		return errors.New("xray is not installed")
	}
	f, err := os.CreateTemp("", "sixray-test-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, _ = f.Write(data)
	f.Close()
	out, err := run(30*time.Second, bin, "run", "-test", "-config", f.Name())
	if err != nil {
		return fmt.Errorf("xray rejected the config: %s", lastLines(out, 4))
	}
	return nil
}

func lastLines(s string, n int) string {
	l := strings.Split(strings.TrimSpace(s), "\n")
	if len(l) > n {
		l = l[len(l)-n:]
	}
	return strings.Join(l, " | ")
}

// applyXrayConfig writes cfg to path (keeping owner and mode), restarts the
// service and restores the previous file if the service fails to start.
func applyXrayConfig(bin, path, service string, cfg M, backupDir string) error {
	applyMu.Lock()
	defer applyMu.Unlock()
	data, _ := json.MarshalIndent(cfg, "", "  ")
	old, oldErr := os.ReadFile(path)
	if oldErr == nil && string(old) == string(data) {
		return nil
	}
	if err := testXrayConfig(bin, data); err != nil {
		return err
	}
	mode := os.FileMode(0o644)
	uid, gid := -1, -1
	if fi, err := os.Stat(path); err == nil {
		mode = fi.Mode().Perm()
		if s, ok := fi.Sys().(*syscall.Stat_t); ok {
			uid, gid = int(s.Uid), int(s.Gid)
		}
	}
	if oldErr == nil && backupDir != "" {
		_ = os.MkdirAll(backupDir, 0o700)
		_ = os.WriteFile(filepath.Join(backupDir, "xray-config.prev.json"), old, 0o600)
	}
	if err := writeAtomic(path, data, mode); err != nil {
		return err
	}
	if uid >= 0 {
		_ = os.Chown(path, uid, gid)
	}
	if service == "" {
		return nil
	}
	if err := restartAndCheck(service); err != nil {
		if oldErr == nil {
			_ = writeAtomic(path, old, mode)
			if uid >= 0 {
				_ = os.Chown(path, uid, gid)
			}
			_ = restartAndCheck(service)
			return fmt.Errorf("%v; the previous config was restored", err)
		}
		return err
	}
	return nil
}

func restartAndCheck(service string) error {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return nil
	}
	_, _ = run(40*time.Second, "systemctl", "restart", service)
	for i := 0; i < 6; i++ {
		time.Sleep(700 * time.Millisecond)
		if svc("is-active", service) == "active" && i >= 2 {
			return nil
		}
	}
	if svc("is-active", service) == "active" {
		return nil
	}
	out, _ := run(5*time.Second, "journalctl", "-u", service, "-n", "3", "--no-pager", "-o", "cat")
	return fmt.Errorf("%s did not start: %s", service, lastLines(out, 3))
}

// ---------- stats ----------

type statLine struct {
	Name  string `json:"name"`
	Value int64  `json:"value"`
}

// queryStats reads and resets the counters of the running xray.
func queryStats(bin string, port int) (map[string]int64, error) {
	out, err := run(10*time.Second, bin, "api", "statsquery", fmt.Sprintf("--server=127.0.0.1:%d", port), "-reset")
	if err != nil {
		return nil, fmt.Errorf("%v: %s", err, lastLines(out, 2))
	}
	var r struct {
		Stat []statLine `json:"stat"`
	}
	if i := strings.Index(out, "{"); i > 0 {
		out = out[i:]
	}
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		return nil, err
	}
	m := map[string]int64{}
	for _, s := range r.Stat {
		m[s.Name] = s.Value
	}
	return m, nil
}

// ---------- certificates readable by xray ----------

// shareCert copies a certificate into /etc/sixray/certs/<domain>/ so SixRay's
// Xray service user can read it (folder and key get its group). Returns the
// shared paths. Copies again only when the source changed.
func shareCert(dir, domain, certFile, keyFile string) (string, string, error) {
	if domain == "" || certFile == "" || keyFile == "" {
		return "", "", errors.New("no certificate")
	}
	dst := filepath.Join(dir, "certs", domain)
	cf, kf := filepath.Join(dst, "fullchain.pem"), filepath.Join(dst, "privkey.pem")
	cb, err := os.ReadFile(certFile)
	if err != nil {
		return "", "", err
	}
	kb, err := os.ReadFile(keyFile)
	if err != nil {
		return "", "", err
	}
	if err := os.MkdirAll(dst, 0o750); err != nil {
		return "", "", err
	}
	_ = os.Chmod(dir, 0o711)
	_ = os.Chmod(filepath.Join(dir, "certs"), 0o711)
	if old, _ := os.ReadFile(cf); string(old) != string(cb) || certFile != cf {
		if certFile != cf {
			_ = writeAtomic(cf, cb, 0o644)
			_ = writeAtomic(kf, kb, 0o640)
		}
	}
	gid, ok := xrayServiceGroup()
	if ok {
		_ = os.Chown(dst, 0, gid)
		_ = os.Chown(kf, 0, gid)
		_ = os.Chown(cf, 0, gid)
	}
	_ = os.Chmod(dst, 0o750)
	_ = os.Chmod(kf, 0o640)
	_ = os.Chmod(cf, 0o644)
	return cf, kf, nil
}
