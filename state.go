package main

// Panel data on the Iran server: /etc/sixray/panel.json (login, port, SSL)
// and /etc/sixray/state.json (nodes, inbounds, clients). Every change goes
// through Store.Update, which takes a file lock and re-reads the file first,
// so the web panel and the SSH menu can both change things safely.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

type PanelConfig struct {
	Port       int    `json:"port"`
	BasePath   string `json:"basePath"`
	User       string `json:"user"`
	PassHash   string `json:"passHash"`
	InitPass   string `json:"initPass,omitempty"` // shown in the SSH menu until the password is changed
	PublicHost string `json:"publicHost"`         // address used in client links (IPv4 or domain)
	Domain     string `json:"domain"`
	CertFile   string `json:"certFile"`
	KeyFile    string `json:"keyFile"`
	Managed    bool   `json:"managed"`              // issued by SixRay itself (renewed automatically)
	AcmeMethod string `json:"acmeMethod,omitempty"` // how the last Let's Encrypt check passed (info only)
	AcmeEmail  string `json:"acmeEmail"`
}

// AgentStatus is what a node agent reports.
type AgentStatus struct {
	Version     string `json:"version"`
	Arch        string `json:"arch"`
	IPv6        string `json:"ipv6"`
	XrayActive  bool   `json:"xrayActive"`
	XrayVersion string `json:"xrayVersion"`
	XrayError   string `json:"xrayError,omitempty"`
	WarpReg     bool   `json:"warpRegistered"`
	WarpOK      bool   `json:"warpOk"`
	WarpIP      string `json:"warpIp,omitempty"`
	WarpChecked int64  `json:"warpChecked,omitempty"`
	WarpError   string `json:"warpError,omitempty"`
	IPv4Block   bool   `json:"ipv4Block"`
	HasIPv4     bool   `json:"hasIPv4"`
	Uptime      string `json:"uptime"`
	Load        string `json:"load"`
	Configured  bool   `json:"configured"`
	// since 0.2.0
	Cfon  map[string]CfonStatus `json:"cfon,omitempty"`  // per country (Psiphon exits)
	Paths []string              `json:"paths,omitempty"` // egress paths the node's Xray knows
}

type TestResult struct {
	At        int64   `json:"at"`
	PingMs    float64 `json:"pingMs"`  // TCP connect time Iran -> node link port over IPv6
	ProxyMs   float64 `json:"proxyMs"` // first byte through the whole path
	SpeedMbps float64 `json:"speedMbps"`
	IPv6Out   string  `json:"ipv6Out"` // egress seen for an IPv6 destination (direct)
	IPv4Out   string  `json:"ipv4Out"` // egress seen for an IPv4 destination (WARP)
	Warp      string  `json:"warp"`    // warp=on/plus/off for the IPv4 destination
	Error     string  `json:"error,omitempty"`
	Log       string  `json:"log,omitempty"`
	Country   string  `json:"country,omitempty"` // country test: the country tested
	Loc       string  `json:"loc,omitempty"`     // country test: country Cloudflare sees
}

type Node struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	IPv6      string `json:"ipv6"` // IPv6 literal or a domain with AAAA
	SSHPort   int    `json:"sshPort"`
	SSHUser   string `json:"sshUser"`
	HostKey   string `json:"hostKey,omitempty"`
	KeyOK     bool   `json:"keyOk"`
	Arch      string `json:"arch,omitempty"`
	Method    string `json:"method"` // ssh | join
	JoinToken string `json:"joinToken,omitempty"`
	JoinExp   int64  `json:"joinExp,omitempty"`

	APIPort  int    `json:"apiPort"`
	APIToken string `json:"apiToken"`
	APIFP    string `json:"apiFp,omitempty"` // sha256 of the agent's TLS certificate (pinned)

	Transport   string `json:"transport"` // reality | xhttp
	LinkPort    int    `json:"linkPort"`
	LinkUUID    string `json:"linkUuid"`
	RealityPriv string `json:"realityPriv"`
	RealityPub  string `json:"realityPub"`
	ShortID     string `json:"shortId"`
	SNI         string `json:"sni"`
	XHTTPPath   string `json:"xhttpPath"`
	IPv4Block   bool   `json:"ipv4Block"`

	TestPort int `json:"testPort"` // local socks on the Iran xray, routed to this node (for Test)

	// Psiphon exits on this node, by country code (since 0.2.0)
	Countries    []string               `json:"countries,omitempty"`
	CountryTests map[string]*TestResult `json:"countryTests,omitempty"`

	State     string       `json:"state"` // new | deploying | waiting | ready | error
	Log       string       `json:"log,omitempty"`
	LastError string       `json:"lastError,omitempty"`
	LastSeen  int64        `json:"lastSeen"`
	Agent     *AgentStatus `json:"agent,omitempty"`
	Test      *TestResult  `json:"test,omitempty"`
	Up        int64        `json:"up"`
	Down      int64        `json:"down"`
	Created   int64        `json:"created"`
}

func (n *Node) Online() bool { return n.LastSeen > 0 && time.Now().Unix()-n.LastSeen < 120 }

type Inbound struct {
	ID          string `json:"id"`
	Tag         string `json:"tag"`
	Remark      string `json:"remark"`
	Preset      string `json:"preset"`   // reality | ws-tls | xhttp-tls | trojan | vmess | ss
	Protocol    string `json:"protocol"` // vless | vmess | trojan | shadowsocks
	Network     string `json:"network"`  // tcp | ws | xhttp
	Security    string `json:"security"` // reality | tls | none
	Port        int    `json:"port"`
	Path        string `json:"path,omitempty"`
	SNI         string `json:"sni,omitempty"`  // reality server name / TLS domain
	Dest        string `json:"dest,omitempty"` // reality target host:port
	RealityPriv string `json:"realityPriv,omitempty"`
	RealityPub  string `json:"realityPub,omitempty"`
	ShortID     string `json:"shortId,omitempty"`
	CertFile    string `json:"certFile,omitempty"`
	KeyFile     string `json:"keyFile,omitempty"`
	SSMethod    string `json:"ssMethod,omitempty"`
	Exit        string `json:"exit"` // node id, "" = direct from Iran
	// Egress on the exit node (since 0.2.0): "warp" = IPv6 direct + IPv4 via
	// WARP (the default, and what every older inbound used), "v6" = IPv6
	// only, IPv4 destinations are blocked.
	Egress string `json:"egress,omitempty"`
	// since 0.5.6: YouTube and Google leave the node through WARP (with
	// egress "warp" or "v6"); "warpall" sends everything through WARP
	GoogleWarp bool  `json:"googleWarp,omitempty"`
	Enabled    bool  `json:"enabled"`
	Created    int64 `json:"created"`
	// CDN inbound (since 0.5.0, preset "cdn"): it runs on the exit node
	// itself, not on the Iran server. Clients reach it through Cloudflare
	// (a proxied AAAA record of SNI pointing at the node), so their traffic
	// never crosses the Iran server. CDNAddrs are the addresses put in the
	// links (clean Cloudflare IPs or names); empty = SNI itself. NodeCert /
	// NodeKey: the certificate the node serves for SNI (PEM, e.g. a
	// Cloudflare Origin Certificate).
	OnNode   bool     `json:"onNode,omitempty"`
	CDNAddrs []string `json:"cdnAddrs,omitempty"`
	NodeCert string   `json:"nodeCert,omitempty"`
	NodeKey  string   `json:"nodeKey,omitempty"`
	// Direct download inbound (since 0.5.3, preset "direct"): OnNode too,
	// but VLESS + XHTTP + REALITY on the node's IPv6 instead of Cloudflare.
	// The client sends its upload to the Iran server (same port), which
	// passes it on untouched (TCP) over IPv6 to the node; the download comes
	// straight from the node's IPv6 (XHTTP downloadSettings). See direct.go.
	Direct bool `json:"direct,omitempty"`
	// Upload through the Iran server for a CDN inbound (since 0.5.5): the
	// node also listens with REALITY on UpPort (UpSNI / UpDest, keys in
	// RealityPriv / RealityPub / ShortID), this server relays UpPort to
	// it, and extra links send the upload that way while the download
	// comes through Cloudflare. 0 = off. See hybrid.go.
	UpPort int    `json:"upPort,omitempty"`
	UpSNI  string `json:"upSNI,omitempty"`
	UpDest string `json:"upDest,omitempty"`
	// hybridDL: the downloadSettings of an "upload through Iran" link
	// (only on the copy hybridLinkInbound makes)
	hybridDL M
	// Client settings put into the links and the subscription (since
	// 0.5.3); empty = SixRay's default. See clientopts.go.
	Client *ClientOpts `json:"client,omitempty"`
	// since 0.5.12, CDN inbounds: UpOnly = with "upload through this
	// server" on, the subscription has only the ⬆IR links; OpAddrs = the
	// link addresses for clients of one operator (Client.Op), picked from
	// the clean IP bank; a client with no operator, or an operator with no
	// list, gets CDNAddrs.
	UpOnly  bool                `json:"upOnly,omitempty"`
	OpAddrs map[string][]string `json:"opAddrs,omitempty"`
	// since 0.5.13: Psiphon country links through every address, not
	// only the first
	CountryAll bool `json:"countryAll,omitempty"`
}

type Client struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"` // also the xray "email"
	UUID     string   `json:"uuid"`
	Password string   `json:"password"` // trojan / shadowsocks
	SubToken string   `json:"subToken"`
	Inbounds []string `json:"inbounds"`
	Expiry   int64    `json:"expiry"`     // unix, 0 = never
	Limit    int64    `json:"limitBytes"` // 0 = unlimited
	Up       int64    `json:"up"`
	Down     int64    `json:"down"`
	Enabled  bool     `json:"enabled"`
	Reason   string   `json:"reason,omitempty"` // why it is off: expired | limit
	Note     string   `json:"note,omitempty"`
	// Owner is "submaster" for a client SubMaster made (since 0.3.1).
	// SubMaster may only see, change or delete those; a client made in
	// SixRay is never handed to it, whatever its name.
	Owner   string `json:"owner,omitempty"`
	Created int64  `json:"created"`
	// Op: the client's Iranian operator (since 0.5.12), chosen by hand.
	// Its CDN links use the inbound's main list plus that operator's list;
	// "" = all operators' lists (default), "main" = the main list only.
	Op string `json:"op,omitempty"`
}

const ownerSubMaster = "submaster"

func (c *Client) BySubMaster() bool { return c.Owner == ownerSubMaster }

func (c *Client) Active() bool {
	return c.Enabled && c.Reason == ""
}

type State struct {
	Nodes     []*Node    `json:"nodes"`
	Inbounds  []*Inbound `json:"inbounds"`
	Clients   []*Client  `json:"clients"`
	AllToken  string     `json:"allToken"`
	StatsPort int        `json:"statsPort"`
	// link to SubMaster (since 0.3.0, smnode.go)
	SMNode SMNodeSettings `json:"smNode,omitempty"`
}

func (s *State) Node(id string) *Node {
	for _, n := range s.Nodes {
		if n.ID == id {
			return n
		}
	}
	return nil
}

func (s *State) NodeByJoin(tok string) *Node {
	for _, n := range s.Nodes {
		if tok != "" && n.JoinToken == tok {
			return n
		}
	}
	return nil
}

func (s *State) Inbound(id string) *Inbound {
	for _, i := range s.Inbounds {
		if i.ID == id {
			return i
		}
	}
	return nil
}

func (s *State) Client(id string) *Client {
	for _, c := range s.Clients {
		if c.ID == id {
			return c
		}
	}
	return nil
}

// UsedPorts returns every port SixRay already uses on the Iran server.
func (s *State) UsedPorts(panelPort int) map[int]bool {
	m := map[int]bool{panelPort: true, s.StatsPort: true}
	for _, i := range s.Inbounds {
		if !i.OnNode || i.Direct { // a CDN inbound's port is on its node
			m[i.Port] = true
		}
		if i.UpPort > 0 {
			m[i.UpPort] = true
		}
	}
	for _, n := range s.Nodes {
		m[n.TestPort] = true
	}
	return m
}

type Store struct {
	dir   string
	mu    sync.Mutex
	st    *State
	mtime time.Time
}

func OpenStore(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &Store{dir: dir}
	_, err := s.Get()
	return s, err
}

func (s *Store) path() string { return filepath.Join(s.dir, "state.json") }

func (s *Store) loadLocked() (*State, error) {
	st := &State{}
	b, err := os.ReadFile(s.path())
	if err == nil {
		if err := json.Unmarshal(b, st); err != nil {
			return nil, err
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	if st.AllToken == "" {
		st.AllToken = randHex(16)
	}
	migrate(st)
	return st, nil
}

// Get returns a deep copy of the current state (re-read when the file changed).
func (s *Store) Get() (*State, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fi, err := os.Stat(s.path())
	if s.st == nil || err != nil || !fi.ModTime().Equal(s.mtime) {
		st, lerr := s.loadLocked()
		if lerr != nil {
			return nil, lerr
		}
		s.st = st
		if err == nil {
			s.mtime = fi.ModTime()
		}
	}
	return clone(s.st), nil
}

func clone(st *State) *State {
	b, _ := json.Marshal(st)
	out := &State{}
	_ = json.Unmarshal(b, out)
	return out
}

// Update re-reads state.json under an exclusive file lock, applies fn and saves.
func (s *Store) Update(fn func(st *State) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	lf, err := os.OpenFile(filepath.Join(s.dir, ".lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lf.Close()
	if err := syscall.Flock(int(lf.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	defer syscall.Flock(int(lf.Fd()), syscall.LOCK_UN)
	st, err := s.loadLocked()
	if err != nil {
		return err
	}
	if err := fn(st); err != nil {
		return err
	}
	sort.SliceStable(st.Nodes, func(i, j int) bool { return st.Nodes[i].Created < st.Nodes[j].Created })
	b, _ := json.MarshalIndent(st, "", "  ")
	if err := writeAtomic(s.path(), b, 0o600); err != nil {
		return err
	}
	s.st = st
	if fi, err := os.Stat(s.path()); err == nil {
		s.mtime = fi.ModTime()
	}
	return nil
}

// migrate brings state written by older versions up to date (in memory; it
// is saved with the next change). Nothing is dropped.
func migrate(st *State) {
	for _, c := range st.Clients {
		// 0.3.0 marked the clients SubMaster made only with this note
		if c.Owner == "" && c.Note == "SubMaster" && validNodeEmail(c.Name) {
			c.Owner = ownerSubMaster
		}
	}
	for _, ib := range st.Inbounds {
		ib.Egress = normEgress(ib.Egress) // 0.1.x inbounds: WARP (unchanged behaviour)
		if ib.Egress == egressWarpAll {
			ib.GoogleWarp = false
		}
	}
	for _, n := range st.Nodes {
		n.Countries = normCountries(n.Countries)
		for cc := range n.CountryTests {
			if !validCountry(cc) {
				delete(n.CountryTests, cc)
			}
		}
	}
}

const (
	egressWarp = "warp"
	egressV6   = "v6"
)

func LoadPanelConfig(dir string) PanelConfig {
	c := PanelConfig{}
	if b, err := os.ReadFile(filepath.Join(dir, "panel.json")); err == nil {
		_ = json.Unmarshal(b, &c)
	}
	c.BasePath = normBase(c.BasePath)
	return c
}

func SavePanelConfig(dir string, c PanelConfig) error {
	c.BasePath = normBase(c.BasePath)
	b, _ := json.MarshalIndent(c, "", "  ")
	return writeAtomic(filepath.Join(dir, "panel.json"), b, 0o600)
}

func normBase(p string) string {
	p = "/" + strings.Trim(strings.TrimSpace(p), "/") + "/"
	if p == "//" {
		return "/"
	}
	return p
}
