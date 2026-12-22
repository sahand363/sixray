package main

// SSH (terminal) menu on the Iran server. The installer asks nothing; every
// panel setting is changed here, and each action returns to the menu.

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/term"
)

var stdin = bufio.NewReader(os.Stdin)

func prompt(q, def string) string {
	if def != "" {
		fmt.Printf("  %s [%s]: ", q, def)
	} else {
		fmt.Printf("  %s: ", q)
	}
	s, _ := stdin.ReadString('\n')
	s = strings.TrimSpace(s)
	if s == "" {
		return def
	}
	return s
}

func yes(q string) bool {
	a := strings.ToLower(prompt(q+" (y/N)", ""))
	return a == "y" || a == "yes"
}

func readSecret(q string) string {
	fmt.Print("  " + q + ": ")
	if term.IsTerminal(int(os.Stdin.Fd())) {
		b, _ := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Println()
		return string(b)
	}
	s, _ := stdin.ReadString('\n')
	return strings.TrimSpace(s)
}

func setPassword(c *PanelConfig, pass string) {
	h, _ := bcrypt.GenerateFromPassword([]byte(pass), bcrypt.DefaultCost)
	c.PassHash = string(h)
}

// initDefaults gives a fresh install working settings without questions:
// a random free port (TCP+UDP), a secret path and a random login.
func initDefaults(dir string, verbose bool) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	c := LoadPanelConfig(dir)
	if c.User != "" && c.PassHash != "" && c.Port != 0 {
		if verbose {
			fmt.Println("  Existing settings kept.")
		}
		return
	}
	st, _ := OpenStore(dir)
	used := map[int]bool{}
	if s, err := st.Get(); err == nil {
		used = s.UsedPorts(0)
	}
	c.Port = freePort(20000, 60000, used)
	pass := randWord(14)
	c.User = "u" + strings.ToLower(randWord(6))
	setPassword(&c, pass)
	c.InitPass = pass
	c.BasePath = "/" + randHex(8) + "/"
	if c.PublicHost == "" {
		c.PublicHost = lookupOwnIP("tcp4")
	}
	if err := SavePanelConfig(dir, c); err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	if verbose {
		a := &App{cfg: c}
		fmt.Println()
		fmt.Println("  SixRay is ready")
		fmt.Println("  ─────────────────────────────────────────")
		fmt.Println("  URL:      " + a.panelURL())
		fmt.Println("  Username: " + c.User)
		fmt.Println("  Password: " + pass)
		fmt.Println("  ─────────────────────────────────────────")
	}
}

const (
	cReset = "\033[0m"
	cBold  = "\033[1m"
	cDim   = "\033[2m"
	cCyan  = "\033[36m"
	cGreen = "\033[32m"
	cRed   = "\033[31m"
	cYel   = "\033[33m"
)

func bold(s string) string { return cBold + s + cReset }
func dim(s string) string  { return cDim + s + cReset }
func clearScreen()         { fmt.Print("\033[H\033[2J") }

func dot(ok bool, label string) string {
	if ok {
		return cGreen + "● " + label + cReset
	}
	return cRed + "● " + label + cReset
}

func restartPanel() {
	if _, err := exec.LookPath("systemctl"); err == nil {
		svc("restart", "sixray")
		fmt.Println("  Panel restarted.")
	}
}

func saveAndRestart(dir string, c PanelConfig) {
	if err := SavePanelConfig(dir, c); err != nil {
		fmt.Println("  Save failed:", err)
		return
	}
	fmt.Println("  Saved.")
	restartPanel()
}

var menuItems = []string{
	"Show panel URL / login",
	"Change username / password",
	"Change panel port",
	"Change secret path",
	"SSL certificate",
	"Address used in client links",
	"Add foreign node (SSH over IPv6)",
	"List nodes",
	"Remove node",
	"Update SixRay",
	"Update Xray core",
	"Restart panel + Xray",
	"Status / logs",
	"Uninstall SixRay",
}

func drawMenu(dir string) {
	clearScreen()
	a, _ := NewApp(dir)
	c := a.cfg
	panel := svc("is-active", "sixray")
	core := DetectCore(iranXrayUnit)
	coreS := cRed + "not installed" + cReset
	if core.Installed {
		coreS = core.Version + "  " + dot(core.Active, orDefault(core.State, "?"))
	}
	ssl := cYel + "off" + cReset
	if c.CertFile != "" {
		ssl = c.Domain
		if exp, _, err := certExpiry(c.CertFile); err == nil {
			ssl += dim("  until " + exp.Format("2006-01-02"))
		}
	}
	nodes := "0"
	if st, err := a.store.Get(); err == nil {
		on := 0
		for _, n := range st.Nodes {
			if n.Online() {
				on++
			}
		}
		nodes = fmt.Sprintf("%d (%d online)", len(st.Nodes), on)
	}
	line := dim("  ─────────────────────────────────────────────────")
	fmt.Println()
	fmt.Println("  " + cCyan + cBold + "✦ SixRay" + cReset + dim("  v"+version+"   Iran → IPv6 → node → WARP"))
	fmt.Println(line)
	row := func(k, v string) { fmt.Printf("  %s%-7s%s %s\n", cDim, k, cReset, v) }
	row("Panel", a.panelURL()+"  "+dot(panel == "active", orDefault(panel, "?")))
	row("User", c.User)
	row("SSL", ssl)
	row("Xray", coreS)
	row("IPv6", orDefault(globalIPv6(), cRed+"none found"+cReset))
	row("Nodes", nodes)
	fmt.Println(line)
	for i, it := range menuItems {
		fmt.Printf("  %2d  %s\n", i+1, it)
	}
	fmt.Printf("  %2d  %s\n", 0, "Exit")
	fmt.Println()
}

func runMenu(dir string) {
	if os.Geteuid() != 0 && os.Getenv("SIXRAY_DIR") == "" {
		fmt.Println("Run as root.")
		return
	}
	initDefaults(dir, false)
	log.SetFlags(0)
	for {
		drawMenu(dir)
		choice := prompt(bold("›")+" Choose", "")
		fmt.Println()
		c := LoadPanelConfig(dir)
		switch choice {
		case "1":
			a := &App{cfg: c}
			fmt.Println("  URL:      " + a.panelURL())
			fmt.Println("  Username: " + c.User)
			if c.InitPass != "" {
				fmt.Println("  Password: " + c.InitPass + dim("   (installer password; change it with option 2)"))
			} else {
				fmt.Println("  Password: " + dim("(your own; set a new one with option 2)"))
			}
			if v6 := globalIPv6(); v6 != "" {
				fmt.Printf("  IPv6:     http%s://[%s]:%d%s\n", map[bool]string{true: "s", false: ""}[c.CertFile != ""], v6, c.Port, c.BasePath)
			}
		case "2":
			c.User = prompt("Username", c.User)
			p := readSecret("New password (empty = keep, min 8 chars)")
			if p != "" {
				if len(p) < 8 || readSecret("Repeat password") != p {
					fmt.Println("  Too short or not matching. Password not changed.")
				} else {
					setPassword(&c, p)
					c.InitPass = ""
				}
			}
			saveAndRestart(dir, c)
		case "3":
			st, _ := OpenStore(dir)
			s, _ := st.Get()
			sug := freePort(20000, 60000, s.UsedPorts(c.Port))
			p, err := strconv.Atoi(prompt(fmt.Sprintf("New port (current %d)", c.Port), strconv.Itoa(sug)))
			if err != nil || p < 1 || p > 65535 {
				fmt.Println("  Invalid port.")
				break
			}
			if p != c.Port && (s.UsedPorts(0)[p] || !portFree(p)) {
				fmt.Printf("  Port %d is in use (TCP or UDP). Nothing changed.\n", p)
				break
			}
			c.Port = p
			saveAndRestart(dir, c)
		case "4":
			c.BasePath = normBase(prompt("Secret path", "/"+randHex(8)+"/"))
			saveAndRestart(dir, c)
		case "5":
			sslMenu(dir, c)
		case "6":
			fmt.Println("  Client links use this address to reach this server (IPv4 or a domain).")
			c.PublicHost = prompt("Address", orDefault(c.PublicHost, lookupOwnIP("tcp4")))
			saveAndRestart(dir, c)
		case "7":
			menuAddNode(dir)
		case "8":
			menuListNodes(dir)
		case "9":
			menuRemoveNode(dir)
		case "10":
			if err := selfUpdate(); err != nil {
				fmt.Println("  Update failed:", err)
			} else {
				fmt.Println("  Updated. Run `sixray` again to open the new menu.")
				return
			}
		case "11":
			fmt.Println("  Updates only SixRay's own Xray (" + iranXrayDir + "). Other Xray installs are not touched.")
			v := prompt("Xray version (empty = latest)", "")
			u := prompt("Mirror URL or local zip (empty = GitHub)", os.Getenv("SIXRAY_XRAY_URL"))
			if err := installOwnXray(dir, xrayInstallOpts{Version: v, URL: u}, os.Stdout); err != nil {
				fmt.Println("  Xray install failed:", err)
				break
			}
			a, _ := NewApp(dir)
			if st, _ := a.store.Get(); len(st.Inbounds) > 0 || len(st.Nodes) > 0 {
				if err := a.applyIran(); err != nil {
					fmt.Println("  Config:", err)
				}
			}
			_ = restartAndCheck(iranXrayUnit)
			fmt.Println("  Xray:", DetectCore(iranXrayUnit).Version)
		case "12":
			restartPanel()
			if err := restartAndCheck(iranXrayUnit); err != nil {
				fmt.Println("  Xray:", err)
			} else {
				fmt.Println("  Xray restarted.")
			}
		case "13":
			fmt.Println("  sixray: " + svc("is-active", "sixray") + "    sixray-xray: " + svc("is-active", iranXrayUnit))
			cmd := exec.Command("journalctl", "-u", "sixray", "-u", iranXrayUnit, "-n", "30", "--no-pager")
			cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
			_ = cmd.Run()
		case "14":
			uninstall(dir)
			return
		case "0", "q", "exit":
			clearScreen()
			return
		default:
			continue
		}
		fmt.Print("\n  " + dim("Press Enter to go back…"))
		_, _ = stdin.ReadString('\n')
	}
}

func sslMenu(dir string, c PanelConfig) {
	found := FindCerts(dir)
	fmt.Println("  SSL for the panel, subscriptions and TLS inbounds (never self-signed)")
	fmt.Println("   1) New Let's Encrypt certificate (domain must point here; whatever holds port 80 is stopped for seconds and always started again)")
	fmt.Println("   2) Use a certificate already on this server")
	fmt.Println("   3) Enter certificate and key paths")
	fmt.Println("   4) Turn SSL off")
	fmt.Println("   0) Back")
	switch prompt("Choose", "") {
	case "1":
		dom := strings.ToLower(prompt("Domain", c.Domain))
		if dom == "" {
			return
		}
		email := prompt("Email for Let's Encrypt notices (optional)", c.AcmeEmail)
		cf, kf, method, err := ObtainCertMethod(dir, dom, email, func(f string, a ...any) { fmt.Printf("  "+f+"\n", a...) })
		if err != nil {
			fmt.Println("  Could not get a certificate:", err)
			return
		}
		c.Domain, c.AcmeEmail, c.CertFile, c.KeyFile, c.Managed, c.AcmeMethod = dom, email, cf, kf, true, method
		fmt.Println("  Done. SixRay renews it automatically.")
	case "2":
		if len(found) == 0 {
			fmt.Println("  No certificates found (certbot, acme.sh, " + dir + "/certs).")
			return
		}
		for i, f := range found {
			fmt.Printf("   %2d) %-30s %s, expires %s\n", i+1, f.Domain, f.Source, f.Expires.Format("2006-01-02"))
		}
		i := atoi(prompt("Which one", "1")) - 1
		if i < 0 || i >= len(found) {
			fmt.Println("  Invalid choice.")
			return
		}
		f := found[i]
		c.Domain, c.CertFile, c.KeyFile, c.Managed = f.Domain, f.CertFile, f.KeyFile, f.Source == "sixray"
	case "3":
		cf := prompt("Certificate (fullchain) path", "")
		kf := prompt("Private key path", "")
		exp, names, err := certExpiry(cf)
		if err != nil {
			fmt.Println("  Not a valid certificate:", err)
			return
		}
		if _, err := os.Stat(kf); err != nil {
			fmt.Println("  Key not found:", err)
			return
		}
		dom := ""
		if len(names) > 0 {
			dom = names[0]
		}
		c.Domain = strings.ToLower(prompt("Domain", dom))
		c.CertFile, c.KeyFile, c.Managed = cf, kf, false
		fmt.Println("  Expires", exp.Format("2006-01-02"))
	case "4":
		c.CertFile, c.KeyFile, c.Managed = "", "", false
	default:
		return
	}
	if c.Domain != "" && c.CertFile != "" {
		if _, _, err := shareCert(dir, c.Domain, c.CertFile, c.KeyFile); err != nil {
			fmt.Println("  Warning: could not share the certificate with xray:", err)
		}
	}
	saveAndRestart(dir, c)
}

func menuAddNode(dir string) {
	a, err := NewApp(dir)
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println("  The Iran server connects to the node over IPv6, uploads sixray + xray itself")
	fmt.Println("  (the node needs no GitHub access) and sets up the Reality link and WARP.")
	ip := strings.Trim(prompt("Node IPv6 address (or domain with AAAA)", ""), "[]")
	if ip == "" {
		return
	}
	if !isIPv6Literal(ip) && strings.Count(ip, ".") == 3 {
		fmt.Println("  That looks like IPv4. Nodes are reached over IPv6 only.")
		return
	}
	n := &Node{ID: randHex(4), Name: prompt("Name", "node-"+randHex(2)), IPv6: ip, Method: "ssh",
		SSHPort: atoi(prompt("SSH port", "22")), SSHUser: prompt("SSH user", "root"), State: "new", Created: time.Now().Unix()}
	pass := readSecret("SSH password (empty = key already installed)")
	if strings.HasPrefix(strings.ToLower(prompt("Link transport: 1) Reality TCP  2) XHTTP + Reality", "1")), "2") {
		n.Transport = "xhttp"
	}
	n.IPv4Block = yes("IPv6-only test mode (block new outgoing IPv4 on the node)?")
	newNodeLink(n)
	if err := a.store.Update(func(st *State) error {
		n.TestPort = freePort(10000, 20000, st.UsedPorts(a.cfg.Port))
		st.Nodes = append(st.Nodes, n)
		return nil
	}); err != nil {
		fmt.Println(err)
		return
	}
	a.deployNode(n.ID, pass)
	st, _ := a.store.Get()
	if x := st.Node(n.ID); x != nil && x.State == "ready" {
		fmt.Println("  " + dot(true, "Node ready") + ". Choose it as the exit of an inbound in the web panel.")
	} else if x != nil {
		fmt.Println("  " + dot(false, "Deploy failed: "+x.LastError))
	}
}

func menuListNodes(dir string) []*Node {
	st, err := OpenStore(dir)
	if err != nil {
		fmt.Println(err)
		return nil
	}
	s, _ := st.Get()
	if len(s.Nodes) == 0 {
		fmt.Println("  No nodes yet.")
		return nil
	}
	for i, n := range s.Nodes {
		warp := "-"
		v4 := ""
		if n.Agent != nil {
			warp = map[bool]string{true: "WARP ok", false: "WARP down"}[n.Agent.WarpOK]
		}
		if n.IPv4Block {
			v4 = "  " + cYel + "IPv6-only test" + cReset
		}
		fmt.Printf("  %2d  %s  %-14s [%s]:%d  %s  %s%s\n", i+1, dot(n.Online(), ""), n.Name, n.IPv6, n.LinkPort, n.State, warp, v4)
		if n.LastError != "" {
			fmt.Println("        " + dim(n.LastError))
		}
	}
	return s.Nodes
}

func menuRemoveNode(dir string) {
	nodes := menuListNodes(dir)
	if len(nodes) == 0 {
		return
	}
	i := atoi(prompt("Remove which node (number)", "")) - 1
	if i < 0 || i >= len(nodes) {
		return
	}
	n := nodes[i]
	if !yes("Remove " + n.Name + "? Inbounds using it go back to direct") {
		return
	}
	if n.APIFP != "" && yes("Also uninstall SixRay from the node itself") {
		if err := agentCall(n, "POST", "/v1/uninstall", nil, nil, nil, 20*time.Second); err != nil {
			fmt.Println("  Could not reach the node:", err)
		}
	}
	a, _ := NewApp(dir)
	_ = a.store.Update(func(st *State) error {
		out := st.Nodes[:0]
		for _, x := range st.Nodes {
			if x.ID != n.ID {
				out = append(out, x)
			}
		}
		st.Nodes = out
		for _, ib := range st.Inbounds {
			if ib.Exit == n.ID {
				ib.Exit = ""
			}
		}
		return nil
	})
	if err := a.applyIran(); err != nil {
		fmt.Println("  Xray:", err)
	}
	fmt.Println("  Removed.")
}

// selfUpdate downloads the latest release, checks its SHA256 and swaps the binary.
func selfUpdate() error {
	name := "sixray-linux-" + runtime.GOARCH
	base := "https://github.com/" + repo + "/releases/latest/download/"
	get := func(u string) ([]byte, error) {
		c := &http.Client{Timeout: 3 * time.Minute}
		resp, err := c.Get(u)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			return nil, fmt.Errorf("%s: %s", u, resp.Status)
		}
		return io.ReadAll(resp.Body)
	}
	fmt.Println("  Downloading", name, "…")
	bin, err := get(base + name)
	if err != nil {
		return err
	}
	sums, err := get(base + "SHA256SUMS")
	if err != nil {
		return err
	}
	sum := sha256.Sum256(bin)
	if !strings.Contains(string(sums), hex.EncodeToString(sum[:])+"  "+name) {
		return errors.New("checksum mismatch, update cancelled")
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	exe, _ = filepath.EvalSymlinks(exe)
	if err := writeAtomic(exe, bin, 0o755); err != nil {
		return err
	}
	out, _ := run(5*time.Second, exe, "version")
	fmt.Println("  Installed:", out)
	restartPanel()
	return nil
}

func uninstall(dir string) {
	fmt.Println("  This removes the SixRay panel and SixRay's own Xray (sixray-xray.service, " + iranXrayDir + ").")
	fmt.Println("  Any other Xray on this server (xray.service, XRay One, ...) is not touched.")
	fmt.Println("  Foreign nodes keep running until you remove them (sixray node uninstall on each).")
	if !yes("Uninstall SixRay?") {
		return
	}
	svc("disable", "--now", "sixray")
	os.Remove("/etc/systemd/system/sixray.service")
	removeOwnXray()
	svc("daemon-reload")
	if yes("Also delete panel data (" + dir + ": login, nodes, clients, certificates)?") {
		os.RemoveAll(dir)
	}
	if exe, err := os.Executable(); err == nil {
		os.Remove(exe)
	}
	fmt.Println("  SixRay removed.")
}
