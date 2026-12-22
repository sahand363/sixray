package main

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestACMEWithPebble runs the Let's Encrypt code against Pebble (a test
// ACME server): HTTP-01 with the port free, then TLS-ALPN-01 when the HTTP
// port is held by a program SixRay must not stop. Needs SIXRAY_PEBBLE=<dir
// with pebble + pebble-challtestsrv> and SIXRAY_PEBBLE_CERTS=<pebble's
// test/certs/localhost>.
func TestACMEWithPebble(t *testing.T) {
	pb, certs := os.Getenv("SIXRAY_PEBBLE"), os.Getenv("SIXRAY_PEBBLE_CERTS")
	if pb == "" || certs == "" {
		t.Skip("set SIXRAY_PEBBLE and SIXRAY_PEBBLE_CERTS")
	}
	dir := t.TempDir()
	httpPort, tlsPort := freePort(20000, 30000, nil), freePort(30000, 40000, nil)
	dnsPort, apiPort := freePort(40000, 45000, nil), freePort(45000, 50000, nil)
	cfg := fmt.Sprintf(`{"pebble":{"listenAddress":"127.0.0.1:%d","managementListenAddress":"127.0.0.1:%d","certificate":"%s/cert.pem","privateKey":"%s/key.pem","httpPort":%d,"tlsPort":%d,"ocspResponderURL":"","externalAccountBindingRequired":false}}`,
		apiPort, freePort(50000, 55000, nil), certs, certs, httpPort, tlsPort)
	_ = os.WriteFile(filepath.Join(dir, "pebble.json"), []byte(cfg), 0o600)
	start := func(name string, args ...string) {
		c := exec.Command(filepath.Join(pb, name), args...)
		c.Env = append(os.Environ(), "PEBBLE_VA_NOSLEEP=1", "PEBBLE_WFE_NONCEREJECT=0", "PEBBLE_AUTHZREUSE=0")
		lf, _ := os.Create(filepath.Join(dir, name+".log"))
		c.Stdout, c.Stderr = lf, lf
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Process.Kill() })
	}
	start("pebble-challtestsrv", "-dns01", fmt.Sprintf(":%d", dnsPort), "-http01", "", "-https01", "", "-tlsalpn01", "", "-doh", "", "-defaultIPv4", "127.0.0.1", "-defaultIPv6", "")
	start("pebble", "-config", filepath.Join(dir, "pebble.json"), "-dnsserver", fmt.Sprintf("127.0.0.1:%d", dnsPort))
	time.Sleep(2 * time.Second)

	oldH, oldT, oldC := acmeHTTPPort, acmeTLSPort, acmeHTTPClient
	defer func() { acmeHTTPPort, acmeTLSPort, acmeHTTPClient = oldH, oldT, oldC }()
	acmeHTTPPort, acmeTLSPort = httpPort, tlsPort
	acmeHTTPClient = &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	t.Setenv("SIXRAY_ACME_DIR", fmt.Sprintf("https://127.0.0.1:%d/dir", apiPort))

	var lg strings.Builder
	logf := func(f string, a ...any) { fmt.Fprintf(&lg, f+"\n", a...) }
	data := t.TempDir()

	// 1) HTTP port free: HTTP-01
	cf, kf, method, err := ObtainCertMethod(data, "panel.example.test", "", logf)
	t.Log(lg.String())
	if err != nil || method != "http-01" {
		t.Fatalf("http-01: %v (%s)", err, method)
	}
	if _, err := tls.LoadX509KeyPair(cf, kf); err != nil {
		t.Fatal(err)
	}
	// 2) HTTP port held by something SixRay does not stop: TLS-ALPN-01
	busy, err := net.Listen("tcp", fmt.Sprintf(":%d", httpPort))
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	lg.Reset()
	_, _, method, err = ObtainCertMethod(data, "sub.example.test", "", logf)
	t.Log(lg.String())
	if err != nil || method != "tls-alpn-01" {
		t.Fatalf("tls-alpn-01: %v (%s)", err, method)
	}
	if _, names, err := certExpiry(filepath.Join(data, "certs", "sub.example.test", "fullchain.pem")); err != nil || names[0] != "sub.example.test" {
		t.Fatal("cert", err, names)
	}
	// 3) both busy: a clear error, nothing stopped
	busy2, _ := net.Listen("tcp", fmt.Sprintf(":%d", tlsPort))
	defer busy2.Close()
	lg.Reset()
	if _, _, _, err = ObtainCertMethod(data, "x.example.test", "", logf); err == nil || !strings.Contains(err.Error(), "443 is also busy") {
		t.Fatalf("want a clear error, got %v", err)
	}
	t.Log(err)

	// 4) HTTP port held by SixRay's own panel: it releases its listener,
	//    HTTP-01 runs, the panel listens again (v0.2.1)
	busy.Close()
	panel, err := newReleasableListener(httpPort)
	if err != nil {
		t.Fatal(err)
	}
	psrv := &http.Server{Handler: http.NotFoundHandler()}
	go panel.serve(psrv.Serve)
	defer psrv.Close()
	oldRel, oldPort := selfRelease, selfPanelPort
	defer func() { selfRelease, selfPanelPort = oldRel, oldPort }()
	installPanelRelease(panel)
	lg.Reset()
	_, _, method, err = ObtainCertMethod(data, "self.example.test", "", logf)
	t.Log(lg.String())
	if err != nil || !strings.HasPrefix(method, "http-01 (SixRay panel listener") {
		t.Fatalf("self release: %v (%s)", err, method)
	}
	if tcpFree(httpPort) {
		t.Fatal("panel did not take its port back")
	}
}
