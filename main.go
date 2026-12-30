package main

// SixRay: a small panel for  client → Iran (IPv4+IPv6) → IPv6 → foreign
// node (IPv6 only) → IPv6 direct / IPv4 via Cloudflare WARP → internet.

import (
	"crypto/tls"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/term"
)

var version = "0.5.10"

func dataDir() string {
	if d := os.Getenv("SIXRAY_DIR"); d != "" {
		return d
	}
	return "/etc/sixray"
}

func main() {
	dir := dataDir()
	cmd := ""
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	switch cmd {
	case "serve":
		serve(dir)
	case "init":
		initDefaults(dir, true)
	case "", "menu":
		if cmd == "" && !term.IsTerminal(int(os.Stdin.Fd())) {
			fmt.Println("usage: sixray [menu|serve|init|node|update|install-xray|update-xray|port-free|uninstall|version]")
			return
		}
		runMenu(dir)
	case "node":
		nodeMain(os.Args[2:])
	case "psiphon":
		// one country exit on a node (run by sixray-psiphon@XX.service)
		psiphonMain(os.Args[2:])
	case "update":
		if err := selfUpdate(); err != nil {
			fmt.Println("Update failed:", err)
			os.Exit(1)
		}
	case "update-xray", "install-xray":
		o := xrayInstallOpts{}
		args := os.Args[2:]
		for i := 0; i < len(args); i++ {
			switch a := args[i]; {
			case a == "--url" && i+1 < len(args):
				i++
				o.URL = args[i]
			case strings.HasPrefix(a, "--url="):
				o.URL = strings.TrimPrefix(a, "--url=")
			case a == "--keep":
				o.Keep = true
			case strings.HasPrefix(a, "-"):
				fmt.Println("usage: sixray install-xray [VERSION] [--url ZIP_URL_OR_PATH] [--keep]")
				os.Exit(2)
			default:
				o.Version = a
			}
		}
		if err := installOwnXray(dir, o, os.Stdout); err != nil {
			fmt.Println("Xray install failed:", err)
			os.Exit(1)
		}
	case "port-free":
		if len(os.Args) < 3 {
			fmt.Println("usage: sixray port-free PORT")
			os.Exit(2)
		}
		p, _ := strconv.Atoi(os.Args[2])
		if portFree(p) {
			fmt.Println("free")
			return
		}
		fmt.Println("busy")
		os.Exit(1)
	case "gen-config":
		st, err := OpenStore(dir)
		if err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
		s, _ := st.Get()
		os.Stdout.Write(mustJSON(BuildIranConfig(s)))
		fmt.Println()
	case "uninstall":
		uninstall(dir)
	case "version", "-v", "--version":
		fmt.Println("SixRay", version)
	default:
		fmt.Println("usage: sixray [menu|serve|init|node|update|install-xray|update-xray|port-free|uninstall|version]")
		os.Exit(2)
	}
}

func serve(dir string) {
	app, err := NewApp(dir)
	if err != nil {
		log.Fatal(err)
	}
	if app.cfg.User == "" || app.cfg.Port == 0 {
		log.Fatal("not initialised yet: run `sixray init`")
	}
	if xrayBin() == "" {
		// the installer could not get Xray: try once more in the background
		go func() {
			if err := installOwnXray(dir, xrayInstallOpts{}, log.Writer()); err != nil {
				log.Printf("SixRay Xray install: %v", err)
				return
			}
			if st, _ := app.store.Get(); len(st.Inbounds) > 0 || len(st.Nodes) > 0 {
				if err := app.applyIran(); err != nil {
					log.Printf("xray config: %v", err)
				}
			}
		}()
	} else if st, _ := app.store.Get(); len(st.Inbounds) > 0 || len(st.Nodes) > 0 {
		go func() {
			if err := app.applyIran(); err != nil {
				log.Printf("xray config: %v", err)
			}
		}()
	}
	go app.statsLoop()
	go app.smNodeLoop()
	startSampler(dir)
	// 0.2.0/0.2.1 cached warp-plus here for the nodes; not used any more
	if old, _ := filepath.Glob(filepath.Join(dir, "cache", "warp-plus-*")); len(old) > 0 {
		for _, p := range old {
			os.RemoveAll(p)
		}
	}
	go app.pollLoop()
	// IPv4 + IPv6; the panel can release it for a Let's Encrypt check on
	// its own port (since 0.2.1)
	ln, err := newReleasableListener(app.cfg.Port)
	if err != nil {
		log.Fatal(err)
	}
	installPanelRelease(ln)
	srv := &http.Server{ReadHeaderTimeout: 10 * time.Second}
	cfg := app.cfg
	if cfg.CertFile != "" && cfg.KeyFile != "" {
		if _, err := os.Stat(cfg.CertFile); err == nil {
			r := &certReloader{certFile: cfg.CertFile, keyFile: cfg.KeyFile}
			srv.TLSConfig = &tls.Config{GetCertificate: r.Get, MinVersion: tls.VersionTLS12}
			app.tls = true
			if cfg.Managed && cfg.Domain != "" {
				go app.renewLoop()
			}
			go app.certSyncLoop()
			srv.Handler = app.Routes()
			log.Printf("SixRay %s on %s", version, app.panelURL())
			log.Fatal(ln.serve(func(l net.Listener) error { return srv.ServeTLS(l, "", "") }))
		}
		log.Printf("certificate %s not found, serving plain HTTP", cfg.CertFile)
	}
	srv.Handler = app.Routes()
	log.Printf("SixRay %s on %s", version, app.panelURL())
	log.Fatal(ln.serve(srv.Serve))
}

// renewLoop renews a certificate SixRay issued itself, 30 days before
// expiry, with the same steps as the menu (port 80 holder stopped and
// always started again); after a failure it tries again in 6 hours.
func (a *App) renewLoop() {
	for {
		time.Sleep(time.Minute)
		if exp, _, err := certExpiry(a.cfg.CertFile); err == nil && time.Until(exp) < 30*24*time.Hour {
			log.Printf("renewing the certificate of %s (expires %s)", a.cfg.Domain, exp.Format("2006-01-02"))
			if _, _, err := ObtainCert(a.dir, a.cfg.Domain, a.cfg.AcmeEmail, func(f string, x ...any) { log.Printf("acme: "+f, x...) }); err != nil {
				log.Printf("certificate renewal failed: %v", err)
				time.Sleep(6 * time.Hour) // try again sooner than the normal 12 h
				continue
			}
		}
		time.Sleep(12 * time.Hour)
	}
}

// certSyncLoop keeps the copy xray reads (/etc/sixray/certs/<domain>) in
// step with the panel's certificate (e.g. after certbot renews it).
func (a *App) certSyncLoop() {
	for {
		time.Sleep(2 * time.Minute)
		st, err := a.store.Get()
		if err != nil {
			continue
		}
		uses := false
		for _, ib := range st.Inbounds {
			if ib.Security == "tls" {
				uses = true
			}
		}
		if !uses || a.cfg.Domain == "" {
			time.Sleep(time.Hour)
			continue
		}
		cf, _, _ := shareCert(a.dir, a.cfg.Domain, a.cfg.CertFile, a.cfg.KeyFile)
		if cf != "" && cf != a.cfg.CertFile {
			old, _ := os.ReadFile(cf + ".loaded")
			cur, _ := os.ReadFile(cf)
			if string(old) != string(cur) {
				_ = os.WriteFile(cf+".loaded", cur, 0o600)
				if len(old) > 0 {
					_ = restartAndCheck(iranXrayUnit)
				}
			}
		}
		time.Sleep(6 * time.Hour)
	}
}
