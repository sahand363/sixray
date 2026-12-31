package main

// The web panel on the Iran server: login, dashboard, nodes, inbounds,
// clients, subscriptions and the download mirror for joining nodes.

import (
	"bytes"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/skip2/go-qrcode"
	"golang.org/x/crypto/bcrypt"
)

//go:embed web
var webFS embed.FS

type App struct {
	usage *usageLog // SixRay's own traffic per day (since 0.4.1)
	dir   string
	cfg   PanelConfig
	store *Store
	tls   bool
	ib    *ibStore // clean IP bank (since 0.5.9)

	sessMu   sync.Mutex
	sessions map[string]time.Time
	fails    map[string][]time.Time

	errMu    sync.Mutex
	applyErr string

	job coreJob

	// clients with traffic in the last stats rounds (dashboard "online")
	seenMu sync.Mutex
	seen   map[string]time.Time
}

type coreJob struct {
	mu      sync.Mutex
	Running bool   `json:"running"`
	Log     string `json:"log"`
	OK      bool   `json:"ok"`
	Done    int64  `json:"done"`
}

func (j *coreJob) Write(p []byte) (int, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.Log += string(bytes.ReplaceAll(p, []byte("\r"), []byte("\n")))
	if len(j.Log) > 100000 {
		j.Log = j.Log[len(j.Log)-100000:]
	}
	return len(p), nil
}

func NewApp(dir string) (*App, error) {
	st, err := OpenStore(dir)
	if err != nil {
		return nil, err
	}
	return &App{usage: openUsageLog(dir), dir: dir, cfg: LoadPanelConfig(dir), store: st, ib: &ibStore{dir: dir}, sessions: map[string]time.Time{}, fails: map[string][]time.Time{}}, nil
}

// ---------- apply ----------

func (a *App) applyIran() error {
	if err := ensureIranXray(a.dir); err != nil {
		return err
	}
	if err := a.store.Update(func(st *State) error {
		if st.StatsPort == 0 {
			st.StatsPort = freePort(10000, 20000, st.UsedPorts(a.cfg.Port))
		}
		return nil
	}); err != nil {
		return err
	}
	st, err := a.store.Get()
	if err != nil {
		return err
	}
	setXrayForms(xrayVersion(xrayBin()))
	err = applyXrayConfig(xrayBin(), xrayConfigPath(a.dir), iranXrayUnit, BuildIranConfig(st), a.dir+"/backup")
	a.syncCDNNodes(st)
	a.errMu.Lock()
	if err != nil {
		a.applyErr = err.Error()
	} else {
		a.applyErr = ""
	}
	a.errMu.Unlock()
	return err
}

// ---------- traffic + limits ----------

func (a *App) statsLoop() {
	for {
		time.Sleep(time.Minute)
		a.collectStats()
	}
}

func (a *App) collectStats() {
	st, err := a.store.Get()
	if err != nil || st.StatsPort == 0 || xrayBin() == "" {
		return
	}
	m, err := queryStats(xrayBin(), st.StatsPort)
	if err != nil {
		m = map[string]int64{}
	}
	changed := false
	now := time.Now().Unix()
	userUp, userDown, nodeUp, nodeDown := splitStats(m)
	// CDN clients are counted on their node (since 0.5.0)
	cu, cd, cn := a.nodeCDNStats(st)
	for k, v := range cu {
		userUp[k] += v
	}
	for k, v := range cd {
		userDown[k] += v
	}
	for id, v := range cn {
		nodeUp[id] += v[0]
		nodeDown[id] += v[1]
	}
	a.markSeen(userUp, userDown)
	var sumUp, sumDown int64
	for _, v := range userUp {
		sumUp += v
	}
	for _, v := range userDown {
		sumDown += v
	}
	if a.usage != nil {
		a.usage.add(time.Now(), sumDown, sumUp)
	}
	_ = a.store.Update(func(st *State) error {
		for _, c := range st.Clients {
			c.Up += userUp[c.Name]
			c.Down += userDown[c.Name]
			reason := ""
			if c.Expiry > 0 && now > c.Expiry {
				reason = "expired"
			} else if c.Limit > 0 && c.Up+c.Down >= c.Limit {
				reason = "limit"
			}
			if reason != c.Reason {
				c.Reason = reason
				changed = true
			}
		}
		for _, n := range st.Nodes {
			n.Up += nodeUp[n.ID]
			n.Down += nodeDown[n.ID]
		}
		return nil
	})
	if changed {
		if err := a.applyIran(); err != nil {
			log.Printf("apply after limits: %v", err)
		}
	}
}

// markSeen remembers which clients moved traffic in this stats round.
func (a *App) markSeen(up, down map[string]int64) {
	a.seenMu.Lock()
	defer a.seenMu.Unlock()
	if a.seen == nil {
		a.seen = map[string]time.Time{}
	}
	now := time.Now()
	for _, m := range []map[string]int64{up, down} {
		for k, v := range m {
			if v > 0 {
				a.seen[k] = now
			}
		}
	}
}

// onlineClients: clients that moved traffic in the last 2 minutes (stats
// are read every minute).
func (a *App) onlineClients() int {
	a.seenMu.Lock()
	defer a.seenMu.Unlock()
	n := 0
	for k, t := range a.seen {
		if time.Since(t) < 2*time.Minute+10*time.Second {
			n++
		} else {
			delete(a.seen, k)
		}
	}
	return n
}

// ---------- sessions ----------

const cookieName = "sixray_s"

func clientIP(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

func (a *App) authed(r *http.Request) bool {
	c, err := r.Cookie(cookieName)
	if err != nil {
		return false
	}
	a.sessMu.Lock()
	defer a.sessMu.Unlock()
	exp, ok := a.sessions[c.Value]
	if !ok || time.Now().After(exp) {
		delete(a.sessions, c.Value)
		return false
	}
	return true
}

func (a *App) api(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !a.authed(r) {
			jsonErr(w, 401, "login required")
			return
		}
		if r.Method != "GET" && r.Header.Get("X-Requested-With") != "sixray" {
			jsonErr(w, 403, "bad request origin")
			return
		}
		h(w, r)
	}
}

func (a *App) handleLogin(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	a.sessMu.Lock()
	recent := []time.Time{}
	for _, t := range a.fails[ip] {
		if time.Since(t) < 5*time.Minute {
			recent = append(recent, t)
		}
	}
	a.fails[ip] = recent
	a.sessMu.Unlock()
	if len(recent) >= 5 {
		jsonErr(w, 429, "too many attempts, wait a few minutes")
		return
	}
	var b struct{ User, Pass string }
	_ = json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&b)
	okUser := subtle.ConstantTimeCompare([]byte(b.User), []byte(a.cfg.User)) == 1
	okPass := bcrypt.CompareHashAndPassword([]byte(a.cfg.PassHash), []byte(b.Pass)) == nil
	if !okUser || !okPass {
		a.sessMu.Lock()
		a.fails[ip] = append(a.fails[ip], time.Now())
		a.sessMu.Unlock()
		time.Sleep(700 * time.Millisecond)
		jsonErr(w, 401, "wrong username or password")
		return
	}
	tok := randHex(24)
	a.sessMu.Lock()
	a.sessions[tok] = time.Now().Add(7 * 24 * time.Hour)
	a.sessMu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: tok, Path: a.cfg.BasePath, HttpOnly: true,
		Secure: a.tls, SameSite: http.SameSiteStrictMode, MaxAge: 7 * 24 * 3600})
	writeJSON(w, map[string]bool{"ok": true})
}

func (a *App) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(cookieName); err == nil {
		a.sessMu.Lock()
		delete(a.sessions, c.Value)
		a.sessMu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: a.cfg.BasePath, MaxAge: -1})
	writeJSON(w, map[string]bool{"ok": true})
}

func decode(r *http.Request, v any) error {
	return json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(v)
}

// ---------- routes ----------

func (a *App) Routes() http.Handler {
	p := a.cfg.BasePath
	mux := http.NewServeMux()
	sub, _ := fs.Sub(webFS, "web")
	files := http.StripPrefix(p, http.FileServer(http.FS(sub)))
	mux.HandleFunc("GET "+p+"{$}", func(w http.ResponseWriter, r *http.Request) {
		b, _ := fs.ReadFile(sub, "index.html")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(b)
	})
	mux.Handle("GET "+p+"{file}", files)
	mux.Handle("GET "+p+"fonts/{file}", files) // Vazirmatn (since 0.2.3)
	if p != "/" {
		mux.HandleFunc("GET "+strings.TrimSuffix(p, "/"), func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, p, http.StatusFound)
		})
	}
	mux.HandleFunc("POST "+p+"api/login", a.handleLogin)
	mux.HandleFunc("POST "+p+"api/logout", a.handleLogout)
	mux.HandleFunc("GET "+p+"api/status", a.api(a.handleStatus))
	mux.HandleFunc("GET "+p+"api/qr", a.api(handleQR))
	mux.HandleFunc("GET "+p+"api/server", a.api(a.handleServer))
	mux.HandleFunc("GET "+p+"api/traffic/daily", a.api(a.handleDaily))
	mux.HandleFunc("GET "+p+"api/traffic/sixray", a.api(a.handleUsageDaily))
	mux.HandleFunc("POST "+p+"api/core/update", a.api(a.handleCoreUpdate))
	mux.HandleFunc("GET "+p+"api/core/job", a.api(a.handleCoreJob))
	mux.HandleFunc("POST "+p+"api/core/restart", a.api(a.handleCoreRestart))
	mux.HandleFunc("POST "+p+"api/apply", a.api(func(w http.ResponseWriter, r *http.Request) {
		if err := a.applyIran(); err != nil {
			jsonErr(w, 500, err.Error())
			return
		}
		writeJSON(w, map[string]bool{"ok": true})
	}))

	mux.HandleFunc("GET "+p+"api/nodes", a.api(a.handleNodes))
	mux.HandleFunc("POST "+p+"api/nodes", a.api(a.handleNodeAdd))
	mux.HandleFunc("POST "+p+"api/nodes/{id}/deploy", a.api(a.handleNodeDeploy))
	mux.HandleFunc("POST "+p+"api/nodes/{id}/test", a.api(a.handleNodeTest))
	mux.HandleFunc("POST "+p+"api/nodes/{id}/ipv4block", a.api(a.handleNodeV4))
	mux.HandleFunc("POST "+p+"api/nodes/{id}/refresh", a.api(a.handleNodeRefresh))
	mux.HandleFunc("POST "+p+"api/nodes/{id}/update", a.api(a.handleNodeUpdate))
	mux.HandleFunc("POST "+p+"api/nodes/{id}/countries", a.api(a.handleNodeCountries))
	mux.HandleFunc("POST "+p+"api/nodes/{id}/countries/{cc}/test", a.api(a.handleCountryTest))
	mux.HandleFunc("DELETE "+p+"api/nodes/{id}", a.api(a.handleNodeDelete))

	mux.HandleFunc("GET "+p+"api/inbounds", a.api(a.handleInbounds))
	mux.HandleFunc("POST "+p+"api/inbounds", a.api(a.handleInboundAdd))
	mux.HandleFunc("PUT "+p+"api/inbounds/{id}", a.api(a.handleInboundEdit))
	mux.HandleFunc("DELETE "+p+"api/inbounds/{id}", a.api(a.handleInboundDelete))
	mux.HandleFunc("POST "+p+"api/inbounds/{id}/test", a.api(a.handleCDNTest))

	mux.HandleFunc("GET "+p+"api/clients", a.api(a.handleClients))
	mux.HandleFunc("POST "+p+"api/clients", a.api(a.handleClientAdd))
	mux.HandleFunc("PUT "+p+"api/clients/{id}", a.api(a.handleClientEdit))
	mux.HandleFunc("DELETE "+p+"api/clients/{id}", a.api(a.handleClientDelete))
	mux.HandleFunc("POST "+p+"api/sub/reset", a.api(a.handleAllSubReset))
	mux.HandleFunc("GET "+p+"api/smnode", a.api(a.handleSMNodeGet))
	mux.HandleFunc("POST "+p+"api/smnode", a.api(a.handleSMNodeSet))

	a.ibRoutes(mux, p)

	mux.HandleFunc("GET "+p+"sub/{token}", a.handleSub)
	mux.HandleFunc("GET "+p+"dl/{token}/{file}", a.handleMirror)
	mux.HandleFunc("POST "+p+"dl/{token}/register", a.handleJoinRegister)
	return securityHeaders(mux)
}

func securityHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Frame-Options", "DENY")
		h.ServeHTTP(w, r)
	})
}

func handleQR(w http.ResponseWriter, r *http.Request) {
	t := r.URL.Query().Get("text")
	if t == "" || len(t) > 2900 {
		http.Error(w, "bad text", 400)
		return
	}
	png, err := qrcode.Encode(t, qrcode.Medium, 360)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	_, _ = w.Write(png)
}

// ---------- status / core ----------

func (a *App) handleStatus(w http.ResponseWriter, r *http.Request) {
	st, _ := a.store.Get()
	core := DetectCore(iranXrayUnit)
	a.errMu.Lock()
	ae := a.applyErr
	a.errMu.Unlock()
	online := 0
	for _, n := range st.Nodes {
		if n.Online() {
			online++
		}
	}
	var up, down int64
	active := 0
	for _, c := range st.Clients {
		up += c.Up
		down += c.Down
		if c.Active() {
			active++
		}
	}
	writeJSON(w, map[string]any{
		"version": version, "core": core, "panelUrl": a.panelURL(), "applyError": ae,
		"ipv6": globalIPv6(), "publicHost": a.cfg.PublicHost, "domain": a.cfg.Domain, "tls": a.tls,
		"nodes": len(st.Nodes), "nodesOnline": online, "inbounds": len(st.Inbounds),
		"clients": len(st.Clients), "clientsActive": active, "clientsOnline": a.onlineClients(), "up": up, "down": down,
		"allSub": a.subURL(st.AllToken), "hasCert": a.cfg.CertFile != "",
		"countries": cfonCountries,
	})
}

func (a *App) handleCoreUpdate(w http.ResponseWriter, r *http.Request) {
	var b struct{ Version, URL string }
	_ = decode(r, &b)
	v := strings.TrimSpace(b.Version)
	u := strings.TrimSpace(b.URL)
	if u != "" && !strings.HasPrefix(u, "https://") && !strings.HasPrefix(u, "http://") {
		jsonErr(w, 400, "mirror must be an http(s) URL of the Xray zip")
		return
	}
	if v != "" && !regexp.MustCompile(`^v?[0-9][0-9.]*$`).MatchString(v) {
		jsonErr(w, 400, "bad version")
		return
	}
	if v != "" && !strings.HasPrefix(v, "v") {
		v = "v" + v
	}
	j := &a.job
	j.mu.Lock()
	if j.Running {
		j.mu.Unlock()
		jsonErr(w, 409, "already running")
		return
	}
	j.Running, j.Log, j.OK = true, "", false
	j.mu.Unlock()
	go func() {
		err := installOwnXray(a.dir, xrayInstallOpts{Version: v, URL: u}, j)
		if err == nil {
			if st, _ := a.store.Get(); len(st.Inbounds) > 0 || len(st.Nodes) > 0 {
				err = a.applyIran()
			}
			if err == nil {
				err = restartAndCheck(iranXrayUnit)
			}
		}
		j.mu.Lock()
		j.Running, j.OK, j.Done = false, err == nil, time.Now().Unix()
		if err != nil {
			j.Log += "\nERROR: " + err.Error()
		}
		j.mu.Unlock()
	}()
	writeJSON(w, map[string]bool{"ok": true})
}

func (a *App) handleCoreJob(w http.ResponseWriter, r *http.Request) {
	j := &a.job
	j.mu.Lock()
	defer j.mu.Unlock()
	writeJSON(w, map[string]any{"running": j.Running, "log": j.Log, "ok": j.OK, "done": j.Done})
}

func (a *App) handleCoreRestart(w http.ResponseWriter, r *http.Request) {
	if err := restartAndCheck(iranXrayUnit); err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

// ---------- nodes ----------

type nodeView struct {
	*Node
	Online  bool   `json:"online"`
	JoinCmd string `json:"joinCmd,omitempty"`
	JoinErr string `json:"joinErr,omitempty"`
	Inbound int    `json:"inboundCount"`
}

func (a *App) handleNodes(w http.ResponseWriter, r *http.Request) {
	st, _ := a.store.Get()
	out := []nodeView{}
	for _, n := range st.Nodes {
		v := nodeView{Node: n, Online: n.Online()}
		if n.JoinToken != "" && n.JoinExp > time.Now().Unix() {
			v.JoinCmd, _ = a.joinCommand(n)
			if v.JoinCmd == "" {
				_, err := a.joinCommand(n)
				v.JoinErr = err.Error()
			}
		}
		for _, ib := range st.Inbounds {
			if ib.Exit == n.ID {
				v.Inbound++
			}
		}
		// never send secrets the browser does not need
		cp := *n
		cp.APIToken, cp.RealityPriv, cp.HostKey = "", "", ""
		v.Node = &cp
		out = append(out, v)
	}
	writeJSON(w, out)
}

var nameRe = regexp.MustCompile(`^[\p{L}\p{N} ._@-]{1,40}$`)

func (a *App) handleNodeAdd(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Name      string `json:"name"`
		IPv6      string `json:"ipv6"`
		SSHPort   int    `json:"sshPort"`
		SSHUser   string `json:"sshUser"`
		Password  string `json:"password"`
		Method    string `json:"method"` // ssh | join
		Transport string `json:"transport"`
		SNI       string `json:"sni"`
		IPv4Block bool   `json:"ipv4Block"`
	}
	if err := decode(r, &b); err != nil {
		jsonErr(w, 400, err.Error())
		return
	}
	b.IPv6 = strings.Trim(strings.TrimSpace(b.IPv6), "[]")
	if b.Name == "" {
		b.Name = "node-" + randHex(2)
	}
	if !nameRe.MatchString(b.Name) {
		jsonErr(w, 400, "bad name")
		return
	}
	if b.Method != "join" {
		b.Method = "ssh"
		if b.IPv6 == "" {
			jsonErr(w, 400, "the node's IPv6 address is required")
			return
		}
	}
	if b.IPv6 != "" {
		if ip := net.ParseIP(b.IPv6); ip != nil && ip.To4() != nil {
			jsonErr(w, 400, "enter the node's IPv6 address (IPv4 is not used for nodes)")
			return
		}
		if net.ParseIP(b.IPv6) == nil && !regexp.MustCompile(`^[a-zA-Z0-9.-]+$`).MatchString(b.IPv6) {
			jsonErr(w, 400, "bad IPv6 address or domain")
			return
		}
	}
	if b.SNI != "" && !regexp.MustCompile(`^[a-zA-Z0-9.-]+$`).MatchString(b.SNI) {
		jsonErr(w, 400, "bad SNI")
		return
	}
	n := &Node{ID: randHex(4), Name: b.Name, IPv6: b.IPv6, SSHPort: b.SSHPort, SSHUser: orDefault(b.SSHUser, "root"),
		Method: b.Method, Transport: b.Transport, SNI: b.SNI, IPv4Block: b.IPv4Block, State: "new", Created: time.Now().Unix()}
	if n.SSHPort == 0 {
		n.SSHPort = 22
	}
	newNodeLink(n)
	if b.Method == "join" {
		n.JoinToken, n.JoinExp, n.State = randHex(16), time.Now().Add(joinValidHr*time.Hour).Unix(), "waiting"
	}
	err := a.store.Update(func(st *State) error {
		n.TestPort = freePort(10000, 20000, st.UsedPorts(a.cfg.Port))
		st.Nodes = append(st.Nodes, n)
		return nil
	})
	if err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	if b.Method == "ssh" {
		go a.deployNode(n.ID, b.Password)
	}
	writeJSON(w, map[string]string{"id": n.ID})
}

func (a *App) handleNodeDeploy(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Password string `json:"password"`
		Join     bool   `json:"join"`
	}
	_ = decode(r, &b)
	id := r.PathValue("id")
	st, _ := a.store.Get()
	n := st.Node(id)
	if n == nil {
		jsonErr(w, 404, "no such node")
		return
	}
	if b.Join || (n.Method == "join" && n.IPv6 == "") {
		a.setNode(id, func(n *Node) {
			n.JoinToken, n.JoinExp, n.State = randHex(16), time.Now().Add(joinValidHr*time.Hour).Unix(), "waiting"
		})
		writeJSON(w, map[string]bool{"ok": true})
		return
	}
	go a.deployNode(id, b.Password)
	writeJSON(w, map[string]bool{"ok": true})
}

func (a *App) handleNodeTest(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, a.testNode(r.PathValue("id")))
}

func (a *App) handleNodeRefresh(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	st, _ := a.store.Get()
	n := st.Node(id)
	if n == nil {
		jsonErr(w, 404, "no such node")
		return
	}
	var s AgentStatus
	if err := agentCall(n, "GET", "/v1/status?probe=1", nil, nil, &s, 40*time.Second); err != nil {
		a.setNode(id, func(n *Node) { n.LastError = err.Error() })
		jsonErr(w, 502, err.Error())
		return
	}
	a.setNode(id, func(n *Node) { n.Agent, n.LastSeen = &s, time.Now().Unix() })
	writeJSON(w, s)
}

func (a *App) handleNodeV4(w http.ResponseWriter, r *http.Request) {
	var b struct {
		On bool `json:"on"`
	}
	_ = decode(r, &b)
	if err := a.setNodeIPv4Block(r.PathValue("id"), b.On); err != nil {
		jsonErr(w, 502, err.Error())
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func (a *App) handleNodeUpdate(w http.ResponseWriter, r *http.Request) {
	if err := a.updateAndRepush(r.PathValue("id")); err != nil {
		jsonErr(w, 502, err.Error())
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

// handleNodeCountries sets the Psiphon countries of a node. The node work
// (agent update if old, one Psiphon per country on the node)
// takes a while, so it runs in the background; the node's log and the
// country status in the panel show how it goes.
func (a *App) handleNodeCountries(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Countries []string `json:"countries"`
	}
	if err := decode(r, &b); err != nil {
		jsonErr(w, 400, err.Error())
		return
	}
	id := r.PathValue("id")
	want := normCountries(b.Countries)
	var before []string
	err := a.store.Update(func(st *State) error {
		n := st.Node(id)
		if n == nil {
			return errors.New("no such node")
		}
		if n.APIFP == "" {
			return errors.New("the node is not installed yet")
		}
		before = n.Countries
		n.Countries = want
		for cc := range n.CountryTests {
			if !slices.Contains(want, cc) {
				delete(n.CountryTests, cc)
			}
		}
		return nil
	})
	if err != nil {
		jsonErr(w, 400, err.Error())
		return
	}
	added, removed := diffList(before, want), diffList(want, before)
	go func() {
		if len(added) > 0 {
			a.nodeLog(id, "Countries on: %s", strings.Join(added, " "))
		}
		if len(removed) > 0 {
			a.nodeLog(id, "Countries off: %s (links removed)", strings.Join(removed, " "))
			// Iran first, so no client is routed to a path the node drops
			if err := a.applyIran(); err != nil {
				a.nodeLog(id, "ERROR updating Xray here: %v", err)
			}
		}
		if err := a.pushNode(id); err != nil {
			a.nodeLog(id, "ERROR sending the countries to the node: %v", err)
			a.setNode(id, func(n *Node) { n.LastError = "countries: " + err.Error() })
			return
		}
		if err := a.applyIran(); err != nil {
			a.nodeLog(id, "ERROR updating Xray here: %v", err)
		}
	}()
	writeJSON(w, map[string]any{"ok": true, "countries": want})
}

// diffList: items of b that are not in a.
func diffList(a, b []string) []string {
	out := []string{}
	for _, x := range b {
		if !slices.Contains(a, x) {
			out = append(out, x)
		}
	}
	return out
}

func (a *App) handleCountryTest(w http.ResponseWriter, r *http.Request) {
	id, cc := r.PathValue("id"), strings.ToUpper(r.PathValue("cc"))
	st, _ := a.store.Get()
	n := st.Node(id)
	if n == nil || !validCountry(cc) || !slices.Contains(n.Countries, cc) {
		jsonErr(w, 404, "country not enabled on this node")
		return
	}
	var res TestResult
	if err := agentCall(n, "POST", "/v1/cfon/test?cc="+cc, nil, nil, &res, 2*time.Minute); err != nil {
		res = TestResult{At: time.Now().Unix(), Country: cc, Error: err.Error()}
	}
	a.setNode(id, func(n *Node) {
		if n.CountryTests == nil {
			n.CountryTests = map[string]*TestResult{}
		}
		rr := res
		n.CountryTests[cc] = &rr
	})
	writeJSON(w, res)
}

func (a *App) handleNodeDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	st, _ := a.store.Get()
	n := st.Node(id)
	if n == nil {
		jsonErr(w, 404, "no such node")
		return
	}
	remote := ""
	if r.URL.Query().Get("remote") == "1" && n.APIFP != "" {
		if err := agentCall(n, "POST", "/v1/uninstall", nil, nil, nil, 20*time.Second); err != nil {
			remote = "could not remove it from the node: " + err.Error()
		}
	}
	_ = a.store.Update(func(st *State) error {
		out := st.Nodes[:0]
		for _, x := range st.Nodes {
			if x.ID != id {
				out = append(out, x)
			}
		}
		st.Nodes = out
		for _, ib := range st.Inbounds {
			if ib.Exit == id {
				ib.Exit = "" // back to direct
			}
		}
		return nil
	})
	_ = a.applyIran()
	writeJSON(w, map[string]string{"ok": "removed", "warning": remote})
}

// ---------- inbounds ----------

type inboundView struct {
	*Inbound
	ExitName string `json:"exitName"`
	Clients  int    `json:"clients"`
}

func (a *App) handleInbounds(w http.ResponseWriter, r *http.Request) {
	st, _ := a.store.Get()
	out := []inboundView{}
	for _, ib := range st.Inbounds {
		v := inboundView{Inbound: ib}
		if n := st.Node(ib.Exit); n != nil {
			v.ExitName = n.Name
		}
		for _, c := range st.Clients {
			for _, id := range c.Inbounds {
				if id == ib.ID {
					v.Clients++
				}
			}
		}
		cp := *ib
		cp.RealityPriv, cp.NodeKey = "", ""
		v.Inbound = &cp
		out = append(out, v)
	}
	writeJSON(w, out)
}

var presetNames = map[string]string{
	"reality": "VLESS Reality", "ws-tls": "VLESS WS TLS", "xhttp-tls": "VLESS XHTTP TLS",
	"trojan": "Trojan TLS", "vmess": "VMess WS", "ss": "Shadowsocks", "cdn": "CDN (Cloudflare)",
	"direct": "XHTTP Reality direct download",
}

func (a *App) handleInboundAdd(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Preset string `json:"preset"`
		Remark string `json:"remark"`
		Port   int    `json:"port"`
		SNI    string `json:"sni"`
		Path   string `json:"path"`
		Exit   string `json:"exit"`
		Egress string `json:"egress"`
		AddAll bool   `json:"addAll"`
		// since 0.5.6
		GoogleWarp bool `json:"googleWarp"`
		// preset "cdn" (since 0.5.0)
		CDNAddrs string `json:"cdnAddrs"`
		Cert     string `json:"cert"`
		Key      string `json:"key"`
		// since 0.5.12: "ws" = WebSocket instead of XHTTP
		Transport string `json:"transport"`
		// since 0.5.13: addresses per operator, country links for all
		OpAddrs    map[string]*string `json:"opAddrs"`
		CountryAll bool               `json:"countryAll"`
	}
	if err := decode(r, &b); err != nil {
		jsonErr(w, 400, err.Error())
		return
	}
	if _, ok := presetNames[b.Preset]; !ok {
		jsonErr(w, 400, "unknown preset")
		return
	}
	b.SNI = strings.TrimSpace(b.SNI)
	if b.SNI != "" && !regexp.MustCompile(`^[a-zA-Z0-9.-]+(:[0-9]+)?$`).MatchString(b.SNI) {
		jsonErr(w, 400, "bad SNI")
		return
	}
	if b.Remark != "" && !nameRe.MatchString(b.Remark) {
		jsonErr(w, 400, "bad name")
		return
	}
	b.Egress = normEgress(b.Egress)
	ib := &Inbound{ID: randHex(4), Preset: b.Preset, Remark: b.Remark, Exit: b.Exit, Egress: b.Egress, Enabled: true, Created: time.Now().Unix(),
		GoogleWarp: b.GoogleWarp && b.Egress != egressWarpAll}
	ib.Tag = "in-" + ib.ID
	if ib.Remark == "" {
		ib.Remark = presetNames[b.Preset]
	}
	path := b.Path
	if path == "" {
		path = "/" + randHex(5)
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	needTLS := func() error {
		if a.cfg.CertFile == "" || a.cfg.Domain == "" {
			return errors.New("this preset needs SSL: set a domain certificate in the SSH menu first (sixray → SSL)")
		}
		cf, kf, err := shareCert(a.dir, a.cfg.Domain, a.cfg.CertFile, a.cfg.KeyFile)
		if err != nil {
			return err
		}
		ib.Security, ib.SNI, ib.CertFile, ib.KeyFile = "tls", a.cfg.Domain, cf, kf
		return nil
	}
	var err error
	switch b.Preset {
	case "reality":
		ib.Protocol, ib.Network, ib.Security = "vless", "tcp", "reality"
		sni := orDefault(b.SNI, defaultSNI)
		host, port, perr := net.SplitHostPort(sni)
		if perr != nil {
			host, port = sni, "443"
		}
		ib.SNI, ib.Dest = host, host+":"+port
		ib.RealityPriv, ib.RealityPub = genX25519()
		ib.ShortID = randHex(4)
	case "ws-tls":
		ib.Protocol, ib.Network, ib.Path = "vless", "ws", path
		err = needTLS()
	case "xhttp-tls":
		ib.Protocol, ib.Network, ib.Path = "vless", "xhttp", path
		err = needTLS()
	case "trojan":
		ib.Protocol, ib.Network = "trojan", "tcp"
		err = needTLS()
	case "vmess":
		ib.Protocol, ib.Network, ib.Path, ib.Security = "vmess", "ws", path, "none"
		if a.cfg.CertFile != "" {
			err = needTLS()
		}
	case "ss":
		ib.Protocol, ib.Network, ib.Security, ib.SSMethod = "shadowsocks", "tcp", "none", "chacha20-ietf-poly1305"
	case "direct":
		// runs on the exit node; upload through this server, download
		// straight from the node's IPv6 (direct.go)
		ib.Protocol, ib.Network, ib.Security, ib.Path, ib.OnNode, ib.Direct = "vless", "xhttp", "reality", path, true, true
		sni := orDefault(b.SNI, defaultSNI)
		host, port, perr := net.SplitHostPort(sni)
		if perr != nil {
			host, port = sni, "443"
		}
		ib.SNI, ib.Dest = host, host+":"+port
		ib.RealityPriv, ib.RealityPub = genX25519()
		ib.ShortID = randHex(4)
		if b.Exit == "" {
			err = errors.New("a direct download inbound runs on a node: choose the exit node")
		}
	case "cdn":
		// runs on the exit node, reached through Cloudflare (cdn.go)
		ib.Protocol, ib.Network, ib.Security, ib.Path, ib.OnNode = "vless", "xhttp", "tls", path, true
		if b.Transport == "ws" {
			ib.Network = "ws"
		}
		ib.SNI = strings.ToLower(b.SNI)
		switch {
		case b.Exit == "":
			err = errors.New("a CDN inbound runs on a node: choose the exit node")
		case !hostRe.MatchString(ib.SNI):
			err = errors.New("enter the domain (the Cloudflare record that points to the node)")
		default:
			if b.Port != 0 && !cfPortOK(b.Port) {
				err = fmt.Errorf("Cloudflare only proxies HTTPS on ports %v", cfHTTPSPorts)
			} else if err = checkNodeCert(b.Cert, b.Key, ib.SNI); err == nil {
				ib.NodeCert, ib.NodeKey = normPEM(b.Cert), normPEM(b.Key)
				ib.CDNAddrs, err = parseCDNAddrs(b.CDNAddrs)
				if err == nil {
					err = setOpAddrs(ib, b.OpAddrs)
				}
				ib.CountryAll = b.CountryAll
			}
		}
	}
	if err != nil {
		jsonErr(w, 400, err.Error())
		return
	}
	// CDN inbound with no port: the node says which Cloudflare ports are
	// free (since 0.5.1); the first that answers from outside is kept
	autoPort, cands := ib.OnNode && !ib.Direct && b.Port == 0, []int(nil)
	if autoPort {
		if cands, err = a.cdnFreePorts(b.Exit); err != nil {
			jsonErr(w, 400, err.Error())
			return
		}
		b.Port = cands[0]
	}
	err = a.store.Update(func(st *State) error {
		if ib.Exit != "" && st.Node(ib.Exit) == nil {
			return errors.New("no such node")
		}
		if ib.Direct {
			// the same port on this server (relay) and on the node
			n := st.Node(ib.Exit)
			used := st.UsedPorts(a.cfg.Port)
			used[n.APIPort], used[n.LinkPort] = true, true
			for _, x := range st.Inbounds {
				if x.OnNode && x.Exit == ib.Exit {
					used[x.Port] = true
				}
			}
			if b.Port != 0 {
				if used[b.Port] || !portFree(b.Port) {
					return fmt.Errorf("port %d is already in use (here or on the node)", b.Port)
				}
				ib.Port = b.Port
			} else if ib.Port = freePort(20000, 60000, used); ib.Port == 0 {
				return errors.New("no free port found")
			}
		} else if ib.OnNode {
			n := st.Node(ib.Exit)
			if b.Port == n.APIPort || b.Port == n.LinkPort {
				return fmt.Errorf("port %d is used by SixRay on the node", b.Port)
			}
			for _, x := range st.Inbounds {
				if x.OnNode && x.Exit == ib.Exit && x.Port == b.Port {
					return fmt.Errorf("port %d is already a CDN inbound on this node", b.Port)
				}
			}
			ib.Port = b.Port
		} else if used := st.UsedPorts(a.cfg.Port); b.Port != 0 {
			if used[b.Port] || !portFree(b.Port) {
				return fmt.Errorf("port %d is already in use (TCP or UDP)", b.Port)
			}
			ib.Port = b.Port
		} else if ib.Port = freePort(20000, 60000, st.UsedPorts(a.cfg.Port)); ib.Port == 0 {
			return errors.New("no free port found")
		}
		st.Inbounds = append(st.Inbounds, ib)
		if b.AddAll {
			for _, c := range st.Clients {
				c.Inbounds = append(c.Inbounds, ib.ID)
			}
		}
		return nil
	})
	if err != nil {
		jsonErr(w, 400, err.Error())
		return
	}
	if err := a.syncExit(ib.Exit); err != nil {
		writeJSON(w, map[string]string{"id": ib.ID, "warning": err.Error()})
		return
	}
	if ib.Direct {
		if err := a.applyIran(); err != nil {
			writeJSON(w, map[string]string{"id": ib.ID, "warning": err.Error()})
			return
		}
		if warn := a.directSettle(ib.ID); warn != "" {
			writeJSON(w, map[string]string{"id": ib.ID, "warning": warn})
			return
		}
	} else if ib.OnNode {
		if warn := a.cdnSettle(ib.ID, autoPort, cands); warn != "" {
			writeJSON(w, map[string]string{"id": ib.ID, "warning": warn})
			return
		}
	}
	writeJSON(w, map[string]string{"id": ib.ID})
}

func (a *App) handleInboundEdit(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Exit    *string `json:"exit"`
		Egress  *string `json:"egress"`
		Enabled *bool   `json:"enabled"`
		// since 0.5.6: YouTube and Google through WARP
		GoogleWarp *bool   `json:"googleWarp"`
		Remark     *string `json:"remark"`
		// CDN inbounds: the link addresses, and a new certificate
		CDNAddrs *string `json:"cdnAddrs"`
		Cert     string  `json:"cert"`
		Key      string  `json:"key"`
		// since 0.5.2: port and path (every inbound), domain (CDN)
		Port *int    `json:"port"`
		Path *string `json:"path"`
		SNI  *string `json:"sni"`
		// since 0.5.3: client settings for the links
		Client *ClientOpts `json:"client"`
		// since 0.5.5: CDN inbounds, upload through this server
		UpIran *bool   `json:"upIran"`
		UpPort *int    `json:"upPort"`
		UpSNI  *string `json:"upSNI"`
		// since 0.5.12: CDN transport (xhttp | ws), only ⬆IR links, and
		// the link addresses per operator (text per operator key)
		Transport *string            `json:"transport"`
		UpOnly    *bool              `json:"upOnly"`
		OpAddrs   map[string]*string `json:"opAddrs"`
		// since 0.5.13
		CountryAll *bool `json:"countryAll"`
	}
	if err := decode(r, &b); err != nil {
		jsonErr(w, 400, err.Error())
		return
	}
	id := r.PathValue("id")
	exit := ""
	var before Inbound // to put the inbound back when the new port fails
	moved := false
	err := a.store.Update(func(st *State) error {
		ib := st.Inbound(id)
		if ib == nil {
			return errors.New("no such inbound")
		}
		defer func() { exit = ib.Exit }()
		if b.Egress != nil {
			ib.Egress = normEgress(*b.Egress)
		}
		if b.GoogleWarp != nil {
			ib.GoogleWarp = *b.GoogleWarp
		}
		if ib.Egress == egressWarpAll {
			ib.GoogleWarp = false
		}
		if b.Exit != nil {
			if *b.Exit != "" && st.Node(*b.Exit) == nil {
				return errors.New("no such node")
			}
			if ib.OnNode && *b.Exit != ib.Exit {
				if *b.Exit == "" {
					return errors.New("a CDN inbound runs on a node: choose the exit node")
				}
				n := st.Node(*b.Exit)
				if ib.Port == n.APIPort || ib.Port == n.LinkPort {
					return fmt.Errorf("port %d is used by SixRay on that node", ib.Port)
				}
				for _, x := range st.Inbounds {
					if x != ib && x.OnNode && x.Exit == *b.Exit && x.Port == ib.Port {
						return fmt.Errorf("port %d is already a CDN inbound on that node", ib.Port)
					}
				}
			}
			ib.Exit = *b.Exit
		}
		if ib.OnNode && !ib.Direct && b.Transport != nil {
			switch *b.Transport {
			case "ws":
				if ib.UpPort > 0 && (b.UpIran == nil || *b.UpIran) {
					return errors.New("upload through this server works only with XHTTP: turn it off first")
				}
				ib.Network = "ws"
			case "xhttp":
				ib.Network = "xhttp"
			default:
				return errors.New("transport: xhttp or ws")
			}
			if ib.Client != nil {
				o, err := normClientOpts(ib, ib.Client)
				if err != nil {
					return err
				}
				ib.Client = o
			}
		}
		if ib.OnNode && !ib.Direct && b.OpAddrs != nil {
			if err := setOpAddrs(ib, b.OpAddrs); err != nil {
				return err
			}
		}
		if ib.OnNode && !ib.Direct && b.CDNAddrs != nil {
			addrs, err := parseCDNAddrs(*b.CDNAddrs)
			if err != nil {
				return err
			}
			ib.CDNAddrs = addrs
		}
		if b.Enabled != nil {
			ib.Enabled = *b.Enabled
		}
		if b.Remark != nil && nameRe.MatchString(*b.Remark) {
			ib.Remark = *b.Remark
		}
		before = *ib
		if b.Port != nil && *b.Port != ib.Port {
			p := *b.Port
			if ib.Direct {
				n := st.Node(ib.Exit)
				if n != nil && (p == n.APIPort || p == n.LinkPort) {
					return fmt.Errorf("port %d is used by SixRay on the node", p)
				}
				for _, x := range st.Inbounds {
					if x != ib && x.OnNode && x.Exit == ib.Exit && x.Port == p {
						return fmt.Errorf("port %d is already used on this node", p)
					}
				}
				if st.UsedPorts(a.cfg.Port)[p] || !portFree(p) {
					return fmt.Errorf("port %d is already in use (TCP or UDP)", p)
				}
			} else if ib.OnNode {
				if !cfPortOK(p) {
					return fmt.Errorf("Cloudflare only proxies HTTPS on ports %v", cfHTTPSPorts)
				}
				n := st.Node(ib.Exit)
				if n != nil && (p == n.APIPort || p == n.LinkPort) {
					return fmt.Errorf("port %d is used by SixRay on the node", p)
				}
				for _, x := range st.Inbounds {
					if x != ib && x.OnNode && x.Exit == ib.Exit && x.Port == p {
						return fmt.Errorf("port %d is already a CDN inbound on this node", p)
					}
				}
			} else if st.UsedPorts(a.cfg.Port)[p] || !portFree(p) {
				return fmt.Errorf("port %d is already in use (TCP or UDP)", p)
			}
			ib.Port, moved = p, true
		}
		if b.Path != nil && ib.Network != "tcp" {
			pth := strings.TrimSpace(*b.Path)
			if !strings.HasPrefix(pth, "/") {
				pth = "/" + pth
			}
			if !regexp.MustCompile(`^/[A-Za-z0-9._~/-]{0,100}$`).MatchString(pth) {
				return errors.New("bad path")
			}
			ib.Path = pth
		}
		if b.SNI != nil && ib.Direct {
			sni := strings.ToLower(strings.TrimSpace(*b.SNI))
			host, port, perr := net.SplitHostPort(sni)
			if perr != nil {
				host, port = sni, "443"
			}
			if !hostRe.MatchString(host) {
				return errors.New("bad SNI")
			}
			ib.SNI, ib.Dest = host, host+":"+port
		} else if b.SNI != nil && ib.OnNode {
			d := strings.ToLower(strings.TrimSpace(*b.SNI))
			if !hostRe.MatchString(d) {
				return errors.New("bad domain")
			}
			if d != ib.SNI {
				if err := checkNodeCert(ib.NodeCert, ib.NodeKey, d); err != nil && b.Cert == "" {
					return fmt.Errorf("the certificate does not cover %s: give a new one", d)
				}
				ib.SNI = d
			}
		}
		if b.Client != nil {
			o, err := normClientOpts(ib, b.Client)
			if err != nil {
				return err
			}
			ib.Client = o
		}
		if ib.OnNode && !ib.Direct && b.UpIran != nil {
			if err := setUpIran(st, ib, a.cfg.Port, *b.UpIran, b.UpPort, b.UpSNI); err != nil {
				return err
			}
		}
		if b.UpOnly != nil {
			ib.UpOnly = *b.UpOnly && ib.UpPort > 0
		}
		if b.CountryAll != nil {
			ib.CountryAll = *b.CountryAll && ib.OnNode && !ib.Direct
		}
		if ib.OnNode && !ib.Direct && (b.Cert != "" || b.Key != "") {
			if err := checkNodeCert(b.Cert, b.Key, ib.SNI); err != nil {
				return err
			}
			ib.NodeCert, ib.NodeKey = normPEM(b.Cert), normPEM(b.Key)
		}
		return nil
	})
	if err != nil {
		jsonErr(w, 400, err.Error())
		return
	}
	if err := a.syncExit(exit); err != nil {
		if moved { // the new port did not work: back to the old one
			_ = a.store.Update(func(st *State) error {
				if ib := st.Inbound(id); ib != nil {
					ib.Port = before.Port
				}
				return nil
			})
			_ = a.syncExit(exit)
		}
		jsonErr(w, 500, err.Error())
		return
	}
	st, _ := a.store.Get()
	if ib := st.Inbound(id); ib != nil && ib.Direct {
		if err := a.applyIran(); err != nil {
			jsonErr(w, 500, err.Error())
			return
		}
		if warn := a.directSettle(id); warn != "" {
			writeJSON(w, map[string]string{"warning": warn})
			return
		}
	} else if ib != nil && ib.OnNode && ib.Enabled {
		if b.UpIran != nil || before.UpPort > 0 {
			if err := a.applyIran(); err != nil {
				jsonErr(w, 500, err.Error())
				return
			}
		}
		if n := st.Node(ib.Exit); n != nil {
			if ib.UpPort > 0 {
				if err := hybridReach(n, ib); err != nil {
					writeJSON(w, map[string]string{"warning": fmt.Sprintf("saved, but upload port %d of the node does not answer from this server: %v (open it in the provider's firewall)", ib.UpPort, err)})
					return
				}
			}
			if err := cdnReach(n, ib); err != nil {
				writeJSON(w, map[string]string{"warning": fmt.Sprintf("saved, but port %d of the node does not answer from outside: %v", ib.Port, err)})
				return
			}
		}
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func (a *App) handleInboundDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	_ = a.store.Update(func(st *State) error {
		out := st.Inbounds[:0]
		for _, x := range st.Inbounds {
			if x.ID != id {
				out = append(out, x)
			}
		}
		st.Inbounds = out
		for _, c := range st.Clients {
			c.Inbounds = without(c.Inbounds, id)
		}
		return nil
	})
	if err := a.applyIran(); err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func without(s []string, v string) []string {
	out := []string{}
	for _, x := range s {
		if x != v {
			out = append(out, x)
		}
	}
	return out
}

// ---------- clients ----------

type clientView struct {
	*Client
	Links  []linkItem `json:"links"`
	SubURL string     `json:"subUrl"`
}

func (a *App) handleClients(w http.ResponseWriter, r *http.Request) {
	st, _ := a.store.Get()
	out := []clientView{}
	for _, c := range st.Clients {
		out = append(out, clientView{Client: c, Links: a.clientLinks(st, c), SubURL: a.subURL(c.SubToken)})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Created < out[j].Created })
	writeJSON(w, out)
}

var clientNameRe = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,32}$`)

type clientBody struct {
	Name     *string   `json:"name"`
	Days     *int      `json:"days"`    // from now; 0 = never
	LimitGB  *float64  `json:"limitGb"` // 0 = unlimited
	Enabled  *bool     `json:"enabled"`
	Inbounds *[]string `json:"inbounds"`
	Note     *string   `json:"note"`
	Reset    bool      `json:"resetTraffic"`
	Op       *string   `json:"op"` // since 0.5.12, "" = none
}

func (b clientBody) apply(st *State, c *Client) error {
	if b.Name != nil {
		if !clientNameRe.MatchString(*b.Name) {
			return errors.New("name: letters, digits and . _ @ - only (max 32)")
		}
		if *b.Name != c.Name {
			// sm- names belong to SubMaster (since 0.3.1): a SubMaster
			// client keeps its name (SubMaster finds it by it), and a
			// client made here cannot take an sm- name
			if c.BySubMaster() {
				return errors.New("this client is managed by SubMaster; its name cannot be changed")
			}
			if strings.HasPrefix(strings.ToLower(*b.Name), nodeNamePfx) {
				return errors.New("names starting with sm- are kept for SubMaster")
			}
		}
		for _, x := range st.Clients {
			if x.ID != c.ID && strings.EqualFold(x.Name, *b.Name) {
				return errors.New("a client with this name already exists")
			}
		}
		c.Name = *b.Name
	}
	if b.Days != nil {
		if *b.Days <= 0 {
			c.Expiry = 0
		} else {
			c.Expiry = time.Now().Add(time.Duration(*b.Days) * 24 * time.Hour).Unix()
		}
	}
	if b.LimitGB != nil {
		c.Limit = int64(*b.LimitGB * 1024 * 1024 * 1024)
	}
	if b.Enabled != nil {
		c.Enabled = *b.Enabled
	}
	if b.Inbounds != nil {
		ids := []string{}
		for _, id := range *b.Inbounds {
			if st.Inbound(id) != nil {
				ids = append(ids, id)
			}
		}
		c.Inbounds = ids
	}
	if b.Note != nil {
		c.Note = *b.Note
	}
	if b.Op != nil {
		if *b.Op != "" && *b.Op != opMain && !validOp(*b.Op) {
			return errors.New("unknown operator")
		}
		c.Op = *b.Op
	}
	if b.Reset {
		c.Up, c.Down = 0, 0
	}
	now := time.Now().Unix()
	c.Reason = ""
	if c.Expiry > 0 && now > c.Expiry {
		c.Reason = "expired"
	} else if c.Limit > 0 && c.Up+c.Down >= c.Limit {
		c.Reason = "limit"
	}
	return nil
}

func (a *App) handleClientAdd(w http.ResponseWriter, r *http.Request) {
	var b clientBody
	if err := decode(r, &b); err != nil {
		jsonErr(w, 400, err.Error())
		return
	}
	if b.Name == nil || *b.Name == "" {
		jsonErr(w, 400, "name is required")
		return
	}
	c := &Client{ID: randHex(4), UUID: newUUID(), Password: randHex(12), SubToken: randHex(16), Enabled: true, Created: time.Now().Unix()}
	err := a.store.Update(func(st *State) error {
		if err := b.apply(st, c); err != nil {
			return err
		}
		st.Clients = append(st.Clients, c)
		return nil
	})
	if err != nil {
		jsonErr(w, 400, err.Error())
		return
	}
	if err := a.applyIran(); err != nil {
		writeJSON(w, map[string]string{"id": c.ID, "warning": err.Error()})
		return
	}
	writeJSON(w, map[string]string{"id": c.ID})
}

func (a *App) handleClientEdit(w http.ResponseWriter, r *http.Request) {
	var b clientBody
	if err := decode(r, &b); err != nil {
		jsonErr(w, 400, err.Error())
		return
	}
	id := r.PathValue("id")
	err := a.store.Update(func(st *State) error {
		c := st.Client(id)
		if c == nil {
			return errors.New("no such client")
		}
		return b.apply(st, c)
	})
	if err != nil {
		jsonErr(w, 400, err.Error())
		return
	}
	if err := a.applyIran(); err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func (a *App) handleClientDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	_ = a.store.Update(func(st *State) error {
		out := st.Clients[:0]
		for _, x := range st.Clients {
			if x.ID != id {
				out = append(out, x)
			}
		}
		st.Clients = out
		return nil
	})
	if err := a.applyIran(); err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func (a *App) handleAllSubReset(w http.ResponseWriter, r *http.Request) {
	tok := randHex(16)
	_ = a.store.Update(func(st *State) error { st.AllToken = tok; return nil })
	writeJSON(w, map[string]string{"allSub": a.subURL(tok)})
}

// handleSub serves one client's links, or every active client's links for the all-configs token.
func (a *App) handleSub(w http.ResponseWriter, r *http.Request) {
	tok := r.PathValue("token")
	st, _ := a.store.Get()
	links := []string{}
	var one *Client
	if tok != "" && subtle.ConstantTimeCompare([]byte(tok), []byte(st.AllToken)) == 1 {
		for _, c := range st.Clients {
			if c.Active() {
				for _, l := range a.clientLinks(st, c, true) {
					links = append(links, l.Link)
				}
			}
		}
	} else {
		for _, c := range st.Clients {
			if len(tok) == 32 && subtle.ConstantTimeCompare([]byte(c.SubToken), []byte(tok)) == 1 {
				one = c
			}
		}
		if one == nil {
			http.NotFound(w, r)
			return
		}
		if one.Active() {
			for _, l := range a.clientLinks(st, one) {
				links = append(links, l.Link)
			}
		}
		total := one.Limit
		w.Header().Set("Subscription-Userinfo", fmt.Sprintf("upload=%d; download=%d; total=%d; expire=%d", one.Up, one.Down, total, one.Expiry))
		w.Header().Set("Profile-Title", "SixRay "+one.Name)
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Profile-Update-Interval", "12")
	_, _ = io.WriteString(w, subBody(links))
}

// syncExit makes the exit node ready for what its inbounds need (an
// IPv6-only path needs a 0.2.0 agent: it is updated first) and then
// updates Xray here. With no exit node only Xray here is updated.
func (a *App) syncExit(nodeID string) error {
	st, _ := a.store.Get()
	if n := st.Node(nodeID); n != nil && nodeLinkReady(n) && n.APIFP != "" && nodeHasCDN(st, n) {
		// a CDN inbound changed: the node gets it now (and a newer agent
		// first when needed), so a wrong port or certificate shows here
		if err := a.pushNode(nodeID); err != nil {
			_ = a.applyIran()
			return fmt.Errorf("node %s: %v", n.Name, err)
		}
	} else if n != nil && nodeLinkReady(n) && n.APIFP != "" && nodeUsesPaths(st, n) {
		need := false
		if n.Agent == nil || versionLess(n.Agent.Version, minPathAgent) || !slices.Contains(n.Agent.Paths, pathV6) {
			need = true
		}
		if nodeHasRoute(st, n) && (n.Agent == nil || versionLess(n.Agent.Version, minRouteAgent) || !slices.Contains(n.Agent.Paths, pathW4)) {
			need = true
		}
		if need {
			if err := a.pushNode(nodeID); err != nil {
				_ = a.applyIran()
				return fmt.Errorf("node %s: %v", n.Name, err)
			}
		}
	}
	return a.applyIran()
}

// splitStats sums Xray's traffic counters per client and per node:
// "alice" and its country copies "alice~DE" all count to alice; every
// egress path outbound of a node ("node-<id>", "node-<id>-v6",
// "node-<id>-cf-DE") counts to that node.
func splitStats(m map[string]int64) (userUp, userDown, nodeUp, nodeDown map[string]int64) {
	userUp, userDown = map[string]int64{}, map[string]int64{}
	nodeUp, nodeDown = map[string]int64{}, map[string]int64{}
	for k, v := range m {
		f := strings.Split(k, ">>>")
		if len(f) != 4 || f[2] != "traffic" {
			continue
		}
		up := f[3] == "uplink"
		switch f[0] {
		case "user":
			name, _, _ := strings.Cut(f[1], "~")
			if up {
				userUp[name] += v
			} else {
				userDown[name] += v
			}
		case "outbound":
			if id, ok := strings.CutPrefix(f[1], "node-"); ok {
				id, _, _ = strings.Cut(id, "-")
				if up {
					nodeUp[id] += v
				} else {
					nodeDown[id] += v
				}
			}
		}
	}
	return
}
