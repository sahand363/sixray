package main

// Xray on the Iran server: SixRay generates the whole config.json from its
// own state, tests it with `xray run -test`, keeps the file's owner/mode,
// restarts xray and rolls back to the previous file if xray does not come up.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const xrayInstallScript = "https://github.com/XTLS/Xray-install/raw/main/install-release.sh"

func xrayBin() string {
	if p := os.Getenv("SIXRAY_XRAY_BIN"); p != "" {
		return p
	}
	for _, p := range []string{"/usr/local/bin/xray", "/usr/bin/xray"} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	if p, err := exec.LookPath("xray"); err == nil {
		return p
	}
	return ""
}

func xrayConfigPath() string {
	if p := os.Getenv("SIXRAY_XRAY_CONFIG"); p != "" {
		return p
	}
	out, _ := run(5*time.Second, "systemctl", "show", "xray", "-p", "ExecStart", "--value")
	if m := regexp.MustCompile(`-(?:config|c)[ =]([^ ;]+\.json)`).FindStringSubmatch(out); m != nil {
		return m[1]
	}
	return "/usr/local/etc/xray/config.json"
}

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

func clientsFor(st *State, ib *Inbound) []M {
	out := []M{}
	for _, c := range st.Clients {
		if !c.Active() {
			continue
		}
		in := false
		for _, id := range c.Inbounds {
			if id == ib.ID {
				in = true
			}
		}
		if !in {
			continue
		}
		switch ib.Protocol {
		case "vless":
			u := M{"id": c.UUID, "email": c.Name, "level": 0}
			if ib.Network == "tcp" && (ib.Security == "reality" || ib.Security == "tls") {
				u["flow"] = "xtls-rprx-vision"
			}
			out = append(out, u)
		case "vmess":
			out = append(out, M{"id": c.UUID, "email": c.Name, "level": 0})
		case "trojan":
			out = append(out, M{"password": c.Password, "email": c.Name, "level": 0})
		case "shadowsocks":
			out = append(out, M{"password": c.Password, "method": orDefault(ib.SSMethod, "chacha20-ietf-poly1305"), "email": c.Name, "level": 0})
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

func nodeOutbound(n *Node) M {
	user := M{"id": n.LinkUUID, "encryption": "none"}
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
	return M{"tag": "node-" + n.ID, "protocol": "vless",
		"settings":       M{"vnext": []M{{"address": strings.Trim(n.IPv6, "[]"), "port": n.LinkPort, "users": []M{user}}}},
		"streamSettings": ss}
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
	ready := map[string]bool{}
	for _, n := range st.Nodes {
		if !nodeLinkReady(n) {
			continue
		}
		ready[n.ID] = true
		outbounds = append(outbounds, nodeOutbound(n))
		if n.TestPort > 0 {
			tag := "test-" + n.ID
			inbounds = append(inbounds, M{"tag": tag, "listen": "127.0.0.1", "port": n.TestPort, "protocol": "socks",
				"settings": M{"auth": "noauth", "udp": false}})
			rules = append(rules, M{"type": "field", "inboundTag": []string{tag}, "outboundTag": "node-" + n.ID})
		}
	}
	rules = append(rules, M{"type": "field", "outboundTag": "block",
		"ip": []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "fc00::/7", "fe80::/10", "::1/128"}})
	byExit := map[string][]string{}
	for _, ib := range st.Inbounds {
		if !ib.Enabled {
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
		if ib.Exit != "" && ready[ib.Exit] {
			byExit[ib.Exit] = append(byExit[ib.Exit], ib.Tag)
		} else if ib.Exit != "" {
			// exit node not ready: block instead of silently leaking out of Iran directly
			byExit["__block"] = append(byExit["__block"], ib.Tag)
		}
	}
	keys := make([]string, 0, len(byExit))
	for k := range byExit {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	// exit rules go before the private-IP rule would matter, but after test rules
	exitRules := []M{}
	for _, k := range keys {
		out := "node-" + k
		if k == "__block" {
			out = "block"
		}
		exitRules = append(exitRules, M{"type": "field", "inboundTag": byExit[k], "outboundTag": out})
	}
	// private ranges are blocked first for every client inbound, then exits apply
	rules = append(rules, exitRules...)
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
		orig := filepath.Join(backupDir, "xray-config.orig.json")
		if _, err := os.Stat(orig); os.IsNotExist(err) {
			_ = os.WriteFile(orig, old, 0o600) // the config as it was before SixRay
		}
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

// ---------- xray core install / update (official XTLS script) ----------

func coreInstallCmd(version string) string {
	line := "curl -fsSL " + xrayInstallScript + " -o /tmp/xray-install.sh && bash /tmp/xray-install.sh install"
	if version != "" {
		line += " --version " + version
	}
	return line
}

func runCoreInstall(version string, w io.Writer) error {
	cmd := exec.Command("bash", "-c", coreInstallCmd(version))
	cmd.Stdout, cmd.Stderr = w, w
	if err := cmd.Run(); err != nil {
		return err
	}
	svc("enable", "xray")
	return nil
}

// ---------- certificates readable by xray ----------

// xrayServiceGroup returns the gid xray.service runs with (nobody → nogroup).
func xrayServiceGroup() (int, bool) {
	u := strings.TrimSpace(svc("show", "-p", "User", "--value", "xray"))
	g := strings.TrimSpace(svc("show", "-p", "Group", "--value", "xray"))
	if u == "" || u == "root" {
		return 0, false
	}
	if g != "" {
		if pg, err := user.LookupGroup(g); err == nil {
			id, _ := strconv.Atoi(pg.Gid)
			return id, true
		}
	}
	if pu, err := user.Lookup(u); err == nil {
		id, _ := strconv.Atoi(pu.Gid)
		return id, true
	}
	return 0, false
}

// shareCert copies a certificate into /etc/sixray/certs/<domain>/ so xray's
// service user can read it (folder and key get xray's group). Returns the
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
