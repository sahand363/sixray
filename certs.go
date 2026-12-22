package main

// SSL for the panel and subscription: reuse a certificate that already
// exists on the server (certbot / acme.sh / any path) or get a new one from
// Let's Encrypt with the built-in ACME client (HTTP-01 on port 80, nginx
// webroot, or TLS-ALPN-01 on port 443; see ObtainCert). Never
// self-signed. Certificates are reloaded
// automatically when their files change (e.g. after certbot renews).

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme"
)

type FoundCert struct {
	Domain   string    `json:"domain"`
	CertFile string    `json:"certFile"`
	KeyFile  string    `json:"keyFile"`
	Source   string    `json:"source"`
	Expires  time.Time `json:"expires"`
}

func certExpiry(certFile string) (time.Time, []string, error) {
	data, err := os.ReadFile(certFile)
	if err != nil {
		return time.Time{}, nil, err
	}
	b, _ := pem.Decode(data)
	if b == nil {
		return time.Time{}, nil, errors.New("not a PEM certificate")
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return time.Time{}, nil, err
	}
	return c.NotAfter, c.DNSNames, nil
}

// FindCerts lists certificates already on this server.
func FindCerts(dataDir string) []FoundCert {
	out := []FoundCert{}
	add := func(domain, cf, kf, src string) {
		if _, err := os.Stat(kf); err != nil {
			return
		}
		exp, names, err := certExpiry(cf)
		if err != nil {
			return
		}
		if domain == "" && len(names) > 0 {
			domain = names[0]
		}
		for _, f := range out {
			if f.CertFile == cf {
				return
			}
		}
		out = append(out, FoundCert{domain, cf, kf, src, exp})
	}
	dirs, _ := filepath.Glob("/etc/letsencrypt/live/*")
	for _, d := range dirs {
		add(filepath.Base(d), filepath.Join(d, "fullchain.pem"), filepath.Join(d, "privkey.pem"), "certbot")
	}
	homes, _ := filepath.Glob("/home/*")
	homes = append(homes, "/root")
	for _, h := range homes {
		ac, _ := filepath.Glob(filepath.Join(h, ".acme.sh/*"))
		for _, d := range ac {
			dom := strings.TrimSuffix(filepath.Base(d), "_ecc")
			add(dom, filepath.Join(d, "fullchain.cer"), filepath.Join(d, dom+".key"), "acme.sh")
		}
	}
	own, _ := filepath.Glob(filepath.Join(dataDir, "certs/*"))
	for _, d := range own {
		add(filepath.Base(d), filepath.Join(d, "fullchain.pem"), filepath.Join(d, "privkey.pem"), "sixray")
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Domain < out[j].Domain })
	return out
}

// certReloader serves the cert and reloads it when the files change.
type certReloader struct {
	mu       sync.Mutex
	certFile string
	keyFile  string
	mtime    time.Time
	cert     *tls.Certificate
}

func (r *certReloader) Get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	st, err := os.Stat(r.certFile)
	if err == nil && (r.cert == nil || st.ModTime().After(r.mtime)) {
		c, err := tls.LoadX509KeyPair(r.certFile, r.keyFile)
		if err == nil {
			r.cert, r.mtime = &c, st.ModTime()
		} else if r.cert == nil {
			return nil, err
		}
	}
	if r.cert == nil {
		return nil, errors.New("no certificate")
	}
	return r.cert, nil
}

func tcpFree(port int) bool {
	for _, nw := range []string{"tcp", "tcp6"} {
		l, err := net.Listen(nw, fmt.Sprintf(":%d", port))
		if err != nil {
			if nw == "tcp6" && isNoIPv6(err) {
				continue
			}
			return false
		}
		l.Close()
	}
	return true
}

var certMu sync.Mutex

// The challenge ports (80, 443) and the ACME HTTP client; only tests change them.
var (
	acmeHTTPPort   = 80
	acmeTLSPort    = 443
	acmeHTTPClient *http.Client
)

// ObtainCert gets a Let's Encrypt certificate for domain and stores it in
// <dataDir>/certs/<domain>/. It asks nothing and prints every step:
//
//  1. port 80 free: SixRay answers the HTTP-01 check itself;
//  2. nginx holds port 80 and serves this domain: webroot (the check file
//     is put in that site's root, checked locally first);
//  3. another service holds port 80: it is stopped for about a minute and
//     ALWAYS started again afterwards, whatever happens; proxy cores and
//     panels (xray, x-ui, …), docker, ssh and SixRay are never stopped;
//  4. otherwise: TLS-ALPN-01 on port 443 when 443 is free.
//
// The firewall (ufw, firewalld or iptables) is opened for the port used and
// put back afterwards.
func ObtainCert(dataDir, domain, email string, logf func(string, ...any)) (string, string, error) {
	cf, kf, _, err := ObtainCertMethod(dataDir, domain, email, logf)
	return cf, kf, err
}

func ObtainCertMethod(dataDir, domain, email string, logf func(string, ...any)) (cf, kf, method string, err error) {
	certMu.Lock()
	defer certMu.Unlock()
	logf("Let's Encrypt certificate for %s", domain)
	h := portHolderFull(acmeHTTPPort)
	tryALPN := func(why string) (string, string, string, error) {
		if !tcpFree(acmeTLSPort) {
			u, n := portHolder(acmeTLSPort)
			return "", "", "", fmt.Errorf("%s, and port 443 is also busy (%s) so TLS-ALPN-01 cannot be used either; free port 80 or 443 for a minute", why, orDefault(u, n))
		}
		logf("%s: using TLS-ALPN-01 on port 443 instead", why)
		cf, kf, err := acmeIssue(dataDir, domain, email, "tls-alpn-01", "", logf)
		return cf, kf, "tls-alpn-01", err
	}
	if h.free {
		logf("Port 80 is free: SixRay answers the check itself (HTTP-01)")
		cf, kf, err = acmeIssue(dataDir, domain, email, "http-01", "", logf)
		if err != nil && tcpFree(acmeTLSPort) {
			logf("HTTP-01 failed (%v)", err)
			return tryALPN("HTTP-01 did not pass")
		}
		return cf, kf, "http-01", err
	}
	logf("Port 80 is used by %s", h.describe())
	for _, l := range h.lines {
		logf("  ss: %s", l)
	}
	if h.isNginx() {
		if root := nginxWebroot(domain); root != "" {
			logf("nginx serves %s on port 80: webroot %s", domain, root)
			cf, kf, err = acmeIssue(dataDir, domain, email, "webroot", root, logf)
			if err == nil {
				return cf, kf, "webroot", nil
			}
			logf("Webroot did not work: %v", err)
		} else {
			logf("nginx does not serve %s on port 80 (no matching server block with a root)", domain)
		}
	}
	if why := h.protected(); why != "" {
		return tryALPN(fmt.Sprintf("%s is not stopped (%s)", h.describe(), why))
	}
	// stop the holder for the check, start it again in every case
	logf("Stopping %s for about a minute ...", h.unit)
	if out, e := run(40*time.Second, "systemctl", "stop", h.unit); e != nil {
		svc("start", h.unit)
		return tryALPN(fmt.Sprintf("could not stop %s (%s)", h.unit, lastLines(out, 2)))
	}
	defer func() {
		logf("Starting %s again ...", h.unit)
		out, e := run(60*time.Second, "systemctl", "start", h.unit)
		if e != nil {
			logf("WARNING: %s did not start again: %s (run: systemctl start %s)", h.unit, lastLines(out, 3), h.unit)
		} else {
			logf("%s is running again", h.unit)
		}
	}()
	for i := 0; i < 40 && !tcpFree(acmeHTTPPort); i++ {
		time.Sleep(250 * time.Millisecond)
	}
	if !tcpFree(acmeHTTPPort) {
		u, n := portHolder(acmeHTTPPort)
		return "", "", "", fmt.Errorf("port 80 is still busy after stopping %s (now %s)", h.unit, orDefault(u, n))
	}
	cf, kf, err = acmeIssue(dataDir, domain, email, "http-01", "", logf)
	return cf, kf, "http-01 (" + h.unit + " stopped for the check)", err
}

// ---------- who holds a port ----------

type holder struct {
	free  bool
	unit  string // systemd service, "" when not one
	name  string // program
	scope string // cgroup leaf (docker-….scope etc.)
	lines []string
}

func (h holder) describe() string {
	if h.unit != "" {
		return h.name + " (" + h.unit + ")"
	}
	if h.scope != "" {
		return h.name + " (" + h.scope + ")"
	}
	return h.name
}

func (h holder) isNginx() bool {
	return strings.HasPrefix(h.name, "nginx") || strings.HasPrefix(h.unit, "nginx")
}

// neverStop: services that must keep running even for a minute: proxy
// cores and panels (their users would be cut off), containers, ssh and
// SixRay itself.
var neverStop = []string{"xray", "x-ui", "3x-ui", "marzban", "marzneshin", "pasarguard", "hiddify", "s-ui", "sing-box",
	"hysteria", "v2ray", "trojan", "tuic", "docker", "containerd", "podman", "ssh", "sixray", "wireguard", "wg-quick", "openvpn"}

func (h holder) protected() string {
	if h.unit == "" {
		if h.scope != "" {
			return "it runs in " + h.scope + ", not as a service SixRay can stop and start"
		}
		return "it is not a systemd service SixRay can stop and start"
	}
	low := strings.ToLower(h.unit + " " + h.name)
	for _, no := range neverStop {
		if strings.Contains(low, no) {
			return "SixRay never stops " + no + " services"
		}
	}
	if strings.HasPrefix(h.scope, "docker") || strings.Contains(h.scope, "containerd") {
		return "it runs in a container"
	}
	return ""
}

var ssUserRe = regexp.MustCompile(`\("([^"]+)",pid=(\d+)`)

// portHolder: the systemd service and program listening on TCP port p.
func portHolder(p int) (unit, name string) {
	h := portHolderFull(p)
	if h.free {
		return "", "nobody"
	}
	return h.unit, h.name
}

func portHolderFull(p int) holder {
	h := holder{name: "another program"}
	if tcpFree(p) {
		h.free = true
		return h
	}
	out, err := run(5*time.Second, "ss", "-Hltnp", "sport", "=", fmt.Sprintf(":%d", p))
	pids := []string{}
	if err == nil {
		for _, l := range strings.Split(out, "\n") {
			if l = strings.TrimSpace(l); l == "" {
				continue
			}
			h.lines = append(h.lines, strings.Join(strings.Fields(l), " "))
			for _, m := range ssUserRe.FindAllStringSubmatch(l, -1) {
				if h.name == "another program" {
					h.name = m[1]
				}
				pids = append(pids, m[2])
			}
		}
	}
	for _, pid := range pids {
		cg, err := os.ReadFile("/proc/" + pid + "/cgroup")
		if err != nil {
			continue
		}
		h.name += " (pid " + pid + ")"
		for _, part := range strings.Split(strings.TrimSpace(string(cg)), "/") {
			switch {
			case strings.HasSuffix(part, ".service"):
				h.unit = part
			case strings.HasSuffix(part, ".scope"):
				h.scope = part
			}
		}
		break
	}
	if strings.Contains(h.unit, "@") || strings.HasPrefix(h.unit, "user@") {
		h.unit = "" // user sessions are not stopped
	}
	return h
}

// ---------- nginx webroot ----------

var nginxServerName = regexp.MustCompile(`(?m)^\s*server_name\s+([^;]+);`)
var nginxRoot = regexp.MustCompile(`(?m)^\s*root\s+([^;]+);`)
var nginxListen = regexp.MustCompile(`(?m)^\s*listen\s+([^;]+);`)

// nginxWebroot finds the root of the nginx server block that serves domain
// on port 80 ("" when there is none).
func nginxWebroot(domain string) string {
	out, err := run(15*time.Second, "nginx", "-T")
	if err != nil {
		return ""
	}
	for _, blk := range nginxServerBlocks(out) {
		if !nginxNameMatch(blk, domain) {
			continue
		}
		on80 := false
		ls := nginxListen.FindAllStringSubmatch(blk, -1)
		if len(ls) == 0 {
			on80 = true // nginx default: listen 80
		}
		for _, l := range ls {
			f := strings.Fields(l[1])
			if len(f) == 0 {
				continue
			}
			a := f[0]
			if i := strings.LastIndex(a, ":"); i >= 0 {
				a = a[i+1:]
			}
			if a == "80" && !strings.Contains(l[1], "ssl") {
				on80 = true
			}
		}
		if !on80 {
			continue
		}
		// the server-level root (the first root that is not inside a location)
		if r := nginxRoot.FindStringSubmatch(stripLocations(blk)); r != nil {
			root := strings.Trim(strings.TrimSpace(r[1]), `"'`)
			if strings.HasPrefix(root, "/") {
				return root
			}
		}
	}
	return ""
}

func nginxNameMatch(blk, domain string) bool {
	for _, m := range nginxServerName.FindAllStringSubmatch(stripLocations(blk), -1) {
		for _, n := range strings.Fields(m[1]) {
			n = strings.ToLower(n)
			if n == domain || (strings.HasPrefix(n, "*.") && strings.HasSuffix(domain, n[1:])) || (strings.HasPrefix(n, ".") && (domain == n[1:] || strings.HasSuffix(domain, n))) {
				return true
			}
		}
	}
	return false
}

// nginxServerBlocks returns the text of every "server { … }" block.
func nginxServerBlocks(conf string) []string {
	out := []string{}
	re := regexp.MustCompile(`(?m)^\s*server\s*\{`)
	for _, loc := range re.FindAllStringIndex(conf, -1) {
		depth, i := 0, loc[1]-1
		for ; i < len(conf); i++ {
			if conf[i] == '#' {
				for i < len(conf) && conf[i] != '\n' {
					i++
				}
				continue
			}
			if conf[i] == '{' {
				depth++
			} else if conf[i] == '}' {
				depth--
				if depth == 0 {
					break
				}
			}
		}
		if i <= len(conf) {
			out = append(out, conf[loc[1]:min(i, len(conf))])
		}
	}
	return out
}

// stripLocations drops nested blocks (location { … }) so only the block's
// own directives are left.
func stripLocations(blk string) string {
	var b strings.Builder
	depth := 0
	for i := 0; i < len(blk); i++ {
		switch blk[i] {
		case '{':
			depth++
			continue
		case '}':
			depth--
			continue
		}
		if depth == 0 {
			b.WriteByte(blk[i])
		}
	}
	return b.String()
}

// ---------- firewall ----------

// openFirewall opens TCP port p in the active firewall for the check and
// returns how to put it back. Nothing is changed when the port is already
// open or no firewall is active.
func openFirewall(p int, logf func(string, ...any)) func() {
	nop := func() {}
	if _, err := exec.LookPath("ufw"); err == nil {
		if out, _ := run(10*time.Second, "ufw", "status"); strings.Contains(out, "Status: active") {
			rule := fmt.Sprintf("%d/tcp", p)
			for _, l := range strings.Split(out, "\n") {
				f := strings.Fields(l)
				if len(f) >= 2 && (f[0] == rule || f[0] == strconv.Itoa(p)) && strings.Contains(l, "ALLOW") {
					logf("ufw: port %d is already open", p)
					return nop
				}
			}
			if _, err := run(20*time.Second, "ufw", "allow", rule); err == nil {
				logf("ufw: opened %s for the check", rule)
				return func() {
					_, _ = run(20*time.Second, "ufw", "delete", "allow", rule)
					logf("ufw: closed %s again", rule)
				}
			}
		}
	}
	if _, err := exec.LookPath("firewall-cmd"); err == nil {
		if out, _ := run(10*time.Second, "firewall-cmd", "--state"); strings.TrimSpace(out) == "running" {
			port := fmt.Sprintf("%d/tcp", p)
			if out, _ := run(10*time.Second, "firewall-cmd", "--query-port="+port); strings.TrimSpace(out) == "yes" {
				logf("firewalld: port %d is already open", p)
				return nop
			}
			if _, err := run(20*time.Second, "firewall-cmd", "--add-port="+port); err == nil {
				logf("firewalld: opened %s for the check (runtime only)", port)
				return func() {
					_, _ = run(20*time.Second, "firewall-cmd", "--remove-port="+port)
					logf("firewalld: closed %s again", port)
				}
			}
		}
	}
	undo := []func(){}
	for _, ipt := range []string{"iptables", "ip6tables"} {
		if _, err := exec.LookPath(ipt); err != nil {
			continue
		}
		rule := []string{"INPUT", "-p", "tcp", "--dport", strconv.Itoa(p), "-m", "comment", "--comment", "sixray-acme", "-j", "ACCEPT"}
		if _, err := run(10*time.Second, ipt, append([]string{"-C"}, rule...)...); err == nil {
			continue
		}
		if _, err := run(10*time.Second, ipt, append([]string{"-I", "INPUT", "1"}, rule[1:]...)...); err == nil {
			logf("%s: allowed TCP %d for the check", ipt, p)
			ipt := ipt
			undo = append(undo, func() {
				_, _ = run(10*time.Second, ipt, append([]string{"-D"}, rule...)...)
				logf("%s: rule for TCP %d removed again", ipt, p)
			})
		}
	}
	return func() {
		for _, u := range undo {
			u()
		}
	}
}

// ---------- ACME ----------

// acmeIssue runs one Let's Encrypt order with the given challenge:
// "http-01" (SixRay listens on :80), "webroot" (files under root) or
// "tls-alpn-01" (SixRay listens on :443).
func acmeIssue(dataDir, domain, email, method, root string, logf func(string, ...any)) (string, string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	accKey, err := loadOrCreateKey(filepath.Join(dataDir, "acme-account.key"))
	if err != nil {
		return "", "", err
	}
	client := &acme.Client{Key: accKey, DirectoryURL: acmeDirectory(), HTTPClient: acmeHTTPClient}
	acct := &acme.Account{}
	if email != "" {
		acct.Contact = []string{"mailto:" + email}
	}
	if _, err := client.Register(ctx, acct, acme.AcceptTOS); err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return "", "", fmt.Errorf("register: %w", err)
	}
	chType, port := "http-01", acmeHTTPPort
	if method == "tls-alpn-01" {
		chType, port = "tls-alpn-01", acmeTLSPort
	}
	defer openFirewall(port, logf)()

	// what answers the check
	var (
		tmu    sync.Mutex
		tokens = map[string]string{}
		alpn   *tls.Certificate
	)
	cleanup := []func(){}
	defer func() {
		for _, f := range cleanup {
			f()
		}
	}()
	switch method {
	case "http-01":
		srv := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tmu.Lock()
			body, ok := tokens[r.URL.Path]
			tmu.Unlock()
			if !ok {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write([]byte(body))
		})}
		ln, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
		if err != nil {
			return "", "", fmt.Errorf("listen on port %d: %v", port, err)
		}
		go srv.Serve(ln)
		cleanup = append(cleanup, func() { srv.Close() })
		logf("Listening on port %d for the check", port)
	case "tls-alpn-01":
		ln, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
		if err != nil {
			return "", "", fmt.Errorf("listen on port %d: %v", port, err)
		}
		tl := tls.NewListener(ln, &tls.Config{NextProtos: []string{acme.ALPNProto}, MinVersion: tls.VersionTLS12,
			GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
				tmu.Lock()
				defer tmu.Unlock()
				if alpn == nil {
					return nil, errors.New("no challenge yet")
				}
				return alpn, nil
			}})
		go func() {
			for {
				c, err := tl.Accept()
				if err != nil {
					return
				}
				go func() {
					_ = c.SetDeadline(time.Now().Add(10 * time.Second))
					_ = c.(*tls.Conn).Handshake()
					c.Close()
				}()
			}
		}()
		cleanup = append(cleanup, func() { ln.Close() })
		logf("Listening on port %d for the check (TLS-ALPN-01)", port)
	}

	logf("Requesting the certificate ...")
	order, err := client.AuthorizeOrder(ctx, acme.DomainIDs(domain))
	if err != nil {
		return "", "", fmt.Errorf("order: %w", err)
	}
	for _, zurl := range order.AuthzURLs {
		z, err := client.GetAuthorization(ctx, zurl)
		if err != nil {
			return "", "", err
		}
		if z.Status == acme.StatusValid {
			continue
		}
		var chal *acme.Challenge
		for _, c := range z.Challenges {
			if c.Type == chType {
				chal = c
			}
		}
		if chal == nil {
			return "", "", fmt.Errorf("Let's Encrypt did not offer %s", chType)
		}
		switch method {
		case "http-01", "webroot":
			resp, err := client.HTTP01ChallengeResponse(chal.Token)
			if err != nil {
				return "", "", err
			}
			path := client.HTTP01ChallengePath(chal.Token)
			if method == "webroot" {
				f := filepath.Join(root, filepath.FromSlash(strings.TrimPrefix(path, "/")))
				if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
					return "", "", err
				}
				if err := os.WriteFile(f, []byte(resp), 0o644); err != nil {
					return "", "", err
				}
				cleanup = append(cleanup, func() { os.Remove(f) })
				logf("Check file written: %s", f)
				if got := localHTTPGet(domain, path); got != resp {
					return "", "", errors.New("nginx does not serve the check file from that root (a location or redirect sends it elsewhere)")
				}
				logf("nginx serves the check file (checked locally)")
			} else {
				tmu.Lock()
				tokens[path] = resp
				tmu.Unlock()
			}
		case "tls-alpn-01":
			c, err := client.TLSALPN01ChallengeCert(chal.Token, domain)
			if err != nil {
				return "", "", err
			}
			tmu.Lock()
			alpn = &c
			tmu.Unlock()
		}
		if _, err := client.Accept(ctx, chal); err != nil {
			return "", "", err
		}
		logf("Waiting for Let's Encrypt to check %s on port %d ...", domain, port)
		if _, err := client.WaitAuthorization(ctx, z.URI); err != nil {
			return "", "", fmt.Errorf("validation failed (does %s point to this server, and is port %d reachable from the internet?): %w", domain, port, err)
		}
		logf("Check passed")
	}
	if order, err = client.WaitOrder(ctx, order.URI); err != nil {
		return "", "", err
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{domain}}, key)
	if err != nil {
		return "", "", err
	}
	ders, _, err := client.CreateOrderCert(ctx, order.FinalizeURL, csr, true)
	if err != nil {
		return "", "", err
	}
	dir := filepath.Join(dataDir, "certs", domain)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", "", err
	}
	var chain []byte
	for _, d := range ders {
		chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: d})...)
	}
	kb, _ := x509.MarshalECPrivateKey(key)
	cf, kf := filepath.Join(dir, "fullchain.pem"), filepath.Join(dir, "privkey.pem")
	if err := writeAtomic(kf, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
		return "", "", err
	}
	if err := writeAtomic(cf, chain, 0o644); err != nil {
		return "", "", err
	}
	logf("Certificate saved: %s", cf)
	return cf, kf, nil
}

// acmeDirectory: Let's Encrypt production; SIXRAY_ACME_DIR can point to a
// test CA (staging, pebble).
func acmeDirectory() string {
	return orDefault(os.Getenv("SIXRAY_ACME_DIR"), acme.LetsEncryptURL)
}

// localHTTPGet fetches http://127.0.0.1<path> with Host: domain.
func localHTTPGet(domain, path string) string {
	c := &http.Client{Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, _ := http.NewRequest("GET", "http://127.0.0.1"+path, nil)
	req.Host = domain
	resp, err := c.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	b := make([]byte, 512)
	n, _ := io.ReadFull(resp.Body, b)
	return strings.TrimSpace(string(b[:n]))
}

func loadOrCreateKey(p string) (crypto.Signer, error) {
	if data, err := os.ReadFile(p); err == nil {
		if b, _ := pem.Decode(data); b != nil {
			return x509.ParseECPrivateKey(b.Bytes)
		}
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	b, _ := x509.MarshalECPrivateKey(k)
	if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: b}), 0o600); err != nil {
		return nil, err
	}
	return k, nil
}
