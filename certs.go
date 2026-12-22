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
//  2. nginx holds port 80 and serves this domain: webroot (no downtime;
//     the check file is put in that site's root, checked locally first);
//  3. any other program holds port 80 (another Xray such as XRay One's
//     xray-one-agent, xray.service, nginx, a panel, a docker container …):
//     it is found with ss (IPv4 + IPv6), mapped from its pid to its systemd
//     service or container, stopped for the few seconds of the check and
//     ALWAYS started again (also on error, panic or Ctrl-C) and confirmed
//     active. sshd is never stopped; SixRay's own panel just releases its
//     listener. If HTTP-01 fails while port 443 is free, TLS-ALPN-01 is
//     tried in the same window;
//  4. a holder that is no service/container (or sshd): TLS-ALPN-01 on port
//     443, freeing 443 the same way when needed.
//
// The firewall (ufw, firewalld or iptables) is opened for the port used and
// put back afterwards. Never self-signed.
func ObtainCert(dataDir, domain, email string, logf func(string, ...any)) (string, string, error) {
	cf, kf, _, err := ObtainCertMethod(dataDir, domain, email, logf)
	return cf, kf, err
}

func ObtainCertMethod(dataDir, domain, email string, logf func(string, ...any)) (cf, kf, method string, err error) {
	certMu.Lock()
	defer certMu.Unlock()
	logf("Let's Encrypt certificate for %s", domain)
	s80 := scanPort(acmeHTTPPort)
	if s80.free {
		logf("Port 80 is free: SixRay answers the check itself (HTTP-01)")
		cf, kf, err = acmeIssue(dataDir, domain, email, "http-01", "", logf)
		if err != nil {
			logf("HTTP-01 failed (%v)", err)
			return obtainALPN(dataDir, domain, email, "HTTP-01 did not pass", logf)
		}
		return cf, kf, "http-01", nil
	}
	logf("Port 80 is used by %s", s80.describe())
	for _, l := range s80.lines {
		logf("  ss: %s", l)
	}
	if s80.hasNginx() {
		if root := nginxWebroot(domain); root != "" {
			logf("nginx serves %s on port 80: webroot %s (nothing is stopped)", domain, root)
			cf, kf, err = acmeIssue(dataDir, domain, email, "webroot", root, logf)
			if err == nil {
				return cf, kf, "webroot", nil
			}
			logf("Webroot did not work: %v", err)
		} else {
			logf("nginx does not serve %s on port 80 (no matching server block with a root)", domain)
		}
	}
	if why := unstoppableReason(s80.targets, selfRelease != nil); why != "" {
		logf("Port 80 cannot be freed: %s", why)
		return obtainALPN(dataDir, domain, email, "port 80 cannot be freed ("+why+")", logf)
	}
	restore, ferr := freePortFor(s80, logf)
	if ferr != nil {
		logf("%v", ferr)
		return obtainALPN(dataDir, domain, email, "port 80 could not be freed", logf)
	}
	defer restore() // ALWAYS start the holders again
	stopped := stoppedNames(s80.targets)
	cf, kf, err = acmeIssueTimeout(dataDir, domain, email, "http-01", "", 2*time.Minute, logf)
	if err == nil {
		logf("Certificate OK (HTTP-01)")
		return cf, kf, "http-01 (" + stopped + " stopped for the check)", nil
	}
	logf("HTTP-01 failed: %v", err)
	if tcpFree(acmeTLSPort) {
		logf("Port 443 is free now too: trying TLS-ALPN-01 before starting %s again", stopped)
		cf2, kf2, err2 := acmeIssueTimeout(dataDir, domain, email, "tls-alpn-01", "", 2*time.Minute, logf)
		if err2 == nil {
			logf("Certificate OK (TLS-ALPN-01)")
			return cf2, kf2, "tls-alpn-01 (" + stopped + " stopped for the check)", nil
		}
		return "", "", "", fmt.Errorf("HTTP-01: %v; TLS-ALPN-01: %v", err, err2)
	}
	return "", "", "", err
}

func stoppedNames(ts []portTarget) string {
	n := []string{}
	for _, t := range ts {
		switch t.kind {
		case kindUnit:
			n = append(n, t.unit)
		case kindContainer:
			n = append(n, "container "+t.name)
		default:
			n = append(n, "SixRay panel listener")
		}
	}
	return strings.Join(n, ", ")
}

// obtainALPN: TLS-ALPN-01 on port 443, freeing 443 the same way (stop and
// always start again) when another program holds it.
func obtainALPN(dataDir, domain, email, why string, logf func(string, ...any)) (string, string, string, error) {
	s := scanPort(acmeTLSPort)
	if s.free {
		logf("%s: using TLS-ALPN-01 on port 443 instead", why)
		cf, kf, err := acmeIssue(dataDir, domain, email, "tls-alpn-01", "", logf)
		return cf, kf, "tls-alpn-01", err
	}
	logf("Port 443 is used by %s", s.describe())
	if r := unstoppableReason(s.targets, selfRelease != nil); r != "" {
		return "", "", "", fmt.Errorf("%s, and port 443 is also busy (%s) so TLS-ALPN-01 cannot be used either; stop that program for a minute or point the domain at nginx", why, r)
	}
	logf("%s: using TLS-ALPN-01 on port 443 (freed for the check)", why)
	restore, err := freePortFor(s, logf)
	if err != nil {
		return "", "", "", fmt.Errorf("%s, and port 443 is also busy: %v", why, err)
	}
	defer restore()
	cf, kf, err := acmeIssueTimeout(dataDir, domain, email, "tls-alpn-01", "", 2*time.Minute, logf)
	if err == nil {
		logf("Certificate OK (TLS-ALPN-01)")
	}
	return cf, kf, "tls-alpn-01 (" + stoppedNames(s.targets) + " stopped for the check)", err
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
	return acmeIssueTimeout(dataDir, domain, email, method, root, 4*time.Minute, logf)
}

// acmeIssueTimeout is acmeIssue with a shorter limit, used while another
// program is stopped so its downtime stays short.
func acmeIssueTimeout(dataDir, domain, email, method, root string, limit time.Duration, logf func(string, ...any)) (string, string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), limit)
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
