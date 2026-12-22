package main

// `sixray psiphon run …` — one Psiphon client (psiphon-tunnel-core, built
// into this binary) exiting in one country. Since 0.2.2 this replaces
// warp-plus for the country exits on a node.
//
// Psiphon never dials the internet itself here: every connection it makes
// (remote server list, tactics, the tunnel to a Psiphon server) goes through
// UpstreamProxyURL, a local SOCKS inbound of the node's own Xray that sends
// everything into the node's working WARP outbound (WireGuard to the IPv6
// WARP endpoint). So Psiphon's IPv4-only servers are reached from an
// IPv6-only node, and warp-plus's own (broken) WARP tunnel is not needed.
//
// The process writes <dir>/status.json on every notice that matters, so the
// agent can show "connecting…", the last message, or the exit region.

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon"
)

// Public Psiphon client settings, the same ones warp-plus v1.2.6 embeds
// (warp-plus/psiphon/p.go): public propagation channel / sponsor IDs and the
// signed remote server list.
const (
	psiPropagationChannel = "FFFFFFFFFFFFFFFF"
	psiSponsor            = "FFFFFFFFFFFFFFFF"
	psiRSLURL             = "https://s3.amazonaws.com//psiphon/web/mjr4-p23r-puwl/server_list_compressed"
	psiRSLKey             = "MIICIDANBgkqhkiG9w0BAQEFAAOCAg0AMIICCAKCAgEAt7Ls+/39r+T6zNW7GiVpJfzq/xvL9SBH5rIFnk0RXYEYavax3WS6HOD35eTAqn8AniOwiH+DOkvgSKF2caqk/y1dfq47Pdymtwzp9ikpB1C5OfAysXzBiwVJlCdajBKvBZDerV1cMvRzCKvKwRmvDmHgphQQ7WfXIGbRbmmk6opMBh3roE42KcotLFtqp0RRwLtcBRNtCdsrVsjiI1Lqz/lH+T61sGjSjQ3CHMuZYSQJZo/KrvzgQXpkaCTdbObxHqb6/+i1qaVOfEsvjoiyzTxJADvSytVtcTjijhPEV6XskJVHE1Zgl+7rATr/pDQkw6DPCNBS1+Y6fy7GstZALQXwEDN/qhQI9kWkHijT8ns+i1vGg00Mk/6J75arLhqcodWsdeG/M/moWgqQAnlZAGVtJI1OgeF5fsPpXu4kctOfuZlGjVZXQNW34aOzm8r8S0eVZitPlbhcPiR4gT/aSMz/wd8lZlzZYsje/Jr8u/YtlwjjreZrGRmG8KMOzukV3lLmMppXFMvl4bxv6YFEmIuTsOhbLTwFgh7KYNjodLj/LsqRVfwz31PgWQFTEPICV7GCvgVlPRxnofqKSjgTWI4mxDhBpVcATvaoBl1L/6WLbFvBsoAUBItWwctO2xalKxF5szhGm8lccoc5MZr8kfE0uxMgsxz4er68iCID+rsCAQM="
	psiClientPlatform     = "Android_4.0.4_com.example.exampleClientLibraryApp"
)

// PsiStatus is <dir>/status.json, written by the psiphon process.
type PsiStatus struct {
	State     string   `json:"state"`             // starting | connecting | connected | error
	Message   string   `json:"message,omitempty"` // last meaningful notice, human readable
	At        int64    `json:"at"`
	Since     int64    `json:"since"` // process start
	Tunnels   int      `json:"tunnels"`
	Regions   []string `json:"regions,omitempty"` // regions Psiphon currently has servers for
	Candidate int      `json:"candidates,omitempty"`
	Pid       int      `json:"pid"`
}

func psiStatusPath(dir string) string { return filepath.Join(dir, "status.json") }

func readPsiStatus(dir string) (*PsiStatus, error) {
	b, err := os.ReadFile(psiStatusPath(dir))
	if err != nil {
		return nil, err
	}
	s := &PsiStatus{}
	return s, json.Unmarshal(b, s)
}

// psiphonConfig builds the tunnel-core config for one country.
func psiphonConfig(country, dir string, socksPort, httpPort int, upstream string) *psiphon.Config {
	noTimeout := 0 // keep trying; the agent's watchdog decides about restarts
	c := &psiphon.Config{
		EgressRegion:                       strings.ToUpper(country),
		LocalSocksProxyPort:                socksPort,
		LocalHttpProxyPort:                 httpPort,
		UpstreamProxyURL:                   upstream,
		PropagationChannelId:               psiPropagationChannel,
		SponsorId:                          psiSponsor,
		RemoteServerListUrl:                psiRSLURL,
		RemoteServerListSignaturePublicKey: psiRSLKey,
		RemoteServerListDownloadFilename:   "remote_server_list",
		NetworkID:                          "sixray",
		ClientPlatform:                     psiClientPlatform,
		EstablishTunnelTimeoutSeconds:      &noTimeout,
		DataRootDirectory:                  dir,
		// warnings and errors are what explain a stuck connect in the panel
		EmitDiagnosticNotices: true,
	}
	if httpPort <= 0 {
		c.DisableLocalHTTPProxy = true
		c.LocalHttpProxyPort = 0
	}
	return c
}

type psiStatusWriter struct {
	mu  sync.Mutex
	dir string
	st  PsiStatus
}

func (w *psiStatusWriter) set(fn func(s *PsiStatus)) {
	w.mu.Lock()
	defer w.mu.Unlock()
	fn(&w.st)
	w.st.At = time.Now().Unix()
	b, _ := json.Marshal(w.st)
	_ = writeAtomic(psiStatusPath(w.dir), b, 0o600)
}

// psiNoticeText turns a tunnel-core notice into one log line, or "" for the
// many notices that only matter to Psiphon itself.
func psiNoticeText(typ string, d map[string]any) string {
	str := func(k string) string {
		if v, ok := d[k]; ok && v != nil {
			return fmt.Sprint(v)
		}
		return ""
	}
	switch typ {
	case "Tunnels":
		return "tunnels: " + str("count")
	case "ActiveTunnel":
		return "tunnel up (" + str("protocol") + ")"
	case "ConnectedServerRegion":
		return "connected to a Psiphon server in " + str("serverRegion")
	case "AvailableEgressRegions":
		return "available regions: " + str("regions")
	case "ListeningSocksProxyPort":
		return "SOCKS proxy on 127.0.0.1:" + str("port")
	case "ListeningHttpProxyPort":
		return "HTTP proxy on 127.0.0.1:" + str("port")
	case "CandidateServers":
		return "candidate servers for this region: " + str("count")
	case "RemoteServerListResourceDownloaded":
		return "server list downloaded"
	case "EstablishTunnelTimeout":
		return "could not connect within the time limit"
	case "UpstreamProxyError":
		return "upstream (WARP SOCKS) error: " + str("message")
	case "SocksProxyPortInUse", "HttpProxyPortInUse":
		return "port " + str("port") + " is already in use"
	case "ServerAlert":
		return "server alert: " + str("reason")
	case "Exiting":
		return "exiting"
	case "Alert", "Error", "Warning", "LocalProxyError":
		return strings.ToLower(typ) + ": " + cleanPsiMsg(str("message"))
	}
	return ""
}

var (
	lastWarnMu sync.Mutex
	lastWarn   time.Time
)

// psiTraceRe matches tunnel-core's stack prefixes ("psiphon.Fetch#80: ").
var psiTraceRe = regexp.MustCompile(`[\w./()*\[\]-]+#\d+: `)

// cleanPsiMsg drops stack prefixes and repeated parts from a Psiphon
// message so the panel shows the actual reason.
func cleanPsiMsg(m string) string {
	m = psiTraceRe.ReplaceAllString(m, "")
	parts := strings.Split(m, ": ")
	out := []string{}
	for _, p := range parts {
		if len(out) == 0 || out[len(out)-1] != p {
			out = append(out, p)
		}
	}
	m = strings.Join(out, ": ")
	if r := []rune(m); len(r) > 240 {
		m = string(r[:240]) + "…"
	}
	return m
}

func psiphonMain(args []string) {
	sub := ""
	if len(args) > 0 {
		sub = args[0]
		args = args[1:]
	}
	if sub != "run" {
		fmt.Println("usage: sixray psiphon run --country XX --dir DIR --socks PORT [--http PORT] --upstream socks5://127.0.0.1:PORT")
		os.Exit(2)
	}
	fs := flag.NewFlagSet("psiphon run", flag.ExitOnError)
	country := fs.String("country", "", "exit country (EgressRegion), e.g. DE")
	dir := fs.String("dir", "", "data directory of this instance")
	socks := fs.Int("socks", 0, "local SOCKS port (127.0.0.1)")
	httpP := fs.Int("http", 0, "local HTTP proxy port (127.0.0.1, 0 = off)")
	upstream := fs.String("upstream", "", "upstream proxy every Psiphon connection goes through, e.g. socks5://127.0.0.1:1080")
	_ = fs.Parse(args)
	if err := psiphonRun(*country, *dir, *socks, *httpP, *upstream); err != nil {
		log.Fatalf("psiphon %s: %v", *country, err)
	}
}

func psiphonRun(country, dir string, socks, httpPort int, upstream string) error {
	country = strings.ToUpper(strings.TrimSpace(country))
	if !validCountry(country) {
		return fmt.Errorf("unsupported country %q", country)
	}
	if dir == "" || socks <= 0 || upstream == "" {
		return errors.New("--dir, --socks and --upstream are required")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	sw := &psiStatusWriter{dir: dir}
	now := time.Now().Unix()
	sw.set(func(s *PsiStatus) {
		*s = PsiStatus{State: "starting", Since: now, Pid: os.Getpid(), Message: "starting Psiphon (" + country + ") through WARP"}
	})
	log.SetFlags(0)
	log.Printf("Psiphon %s: socks 127.0.0.1:%d, http %d, upstream %s, data %s", country, socks, httpPort, upstream, dir)

	psiphon.SetNoticeWriter(psiphon.NewNoticeReceiver(func(notice []byte) {
		var ev struct {
			Type string         `json:"noticeType"`
			Data map[string]any `json:"data"`
		}
		if json.Unmarshal(notice, &ev) != nil {
			return
		}
		txt := psiNoticeText(ev.Type, ev.Data)
		if ev.Type == "Warning" || ev.Type == "LocalProxyError" {
			// can come hundreds of times a minute while connecting
			lastWarnMu.Lock()
			skip := time.Since(lastWarn) < 3*time.Second
			if !skip {
				lastWarn = time.Now()
			}
			lastWarnMu.Unlock()
			if skip {
				return
			}
		}
		switch ev.Type {
		case "Tunnels":
			n := 0
			if f, ok := ev.Data["count"].(float64); ok {
				n = int(f)
			}
			sw.set(func(s *PsiStatus) {
				s.Tunnels = n
				if n > 0 {
					s.State, s.Message = "connected", "connected, exit "+country
				} else {
					s.State, s.Message = "connecting", "lost the tunnel, reconnecting"
				}
			})
		case "AvailableEgressRegions":
			regs := []string{}
			if l, ok := ev.Data["regions"].([]any); ok {
				for _, r := range l {
					regs = append(regs, fmt.Sprint(r))
				}
			}
			sw.set(func(s *PsiStatus) { s.Regions = regs })
		case "CandidateServers":
			if f, ok := ev.Data["count"].(float64); ok {
				sw.set(func(s *PsiStatus) { s.Candidate = int(f) })
			}
		case "SocksProxyPortInUse", "HttpProxyPortInUse":
			sw.set(func(s *PsiStatus) { s.State, s.Message = "error", txt })
		default:
			if txt != "" && ev.Type != "ListeningSocksProxyPort" && ev.Type != "ListeningHttpProxyPort" {
				sw.set(func(s *PsiStatus) {
					if s.State == "connected" {
						if ev.Type == "Warning" || ev.Type == "LocalProxyError" {
							return // keep "connected …" visible
						}
					} else {
						s.State = "connecting"
					}
					s.Message = txt
				})
			}
		}
		if txt != "" {
			log.Print(txt)
		}
	}))
	defer psiphon.SetNoticeWriter(io.Discard)

	cfg := psiphonConfig(country, dir, socks, httpPort, upstream)
	if err := cfg.Commit(false); err != nil {
		sw.set(func(s *PsiStatus) { s.State, s.Message = "error", "config: "+err.Error() })
		return fmt.Errorf("config: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sigc := make(chan os.Signal, 1)
	signal.Notify(sigc, syscall.SIGTERM, syscall.SIGINT)
	go func() { <-sigc; log.Printf("stopping"); cancel() }()

	if err := psiphon.OpenDataStore(cfg); err != nil {
		sw.set(func(s *PsiStatus) { s.State, s.Message = "error", "data store: "+err.Error() })
		return fmt.Errorf("data store: %v", err)
	}
	defer psiphon.CloseDataStore()
	// no embedded server entries: the signed remote server list is fetched
	// (through WARP) on the first run and kept in the data store
	_ = psiphon.ImportEmbeddedServerEntries(ctx, cfg, "", "")
	ctl, err := psiphon.NewController(cfg)
	if err != nil {
		sw.set(func(s *PsiStatus) { s.State, s.Message = "error", "controller: "+err.Error() })
		return fmt.Errorf("controller: %v", err)
	}
	sw.set(func(s *PsiStatus) { s.State, s.Message = "connecting", "connecting to Psiphon through WARP…" })
	ctl.Run(ctx) // returns only when ctx ends (or on a fatal error)
	if ctx.Err() != nil {
		sw.set(func(s *PsiStatus) { s.State, s.Tunnels, s.Message = "stopped", 0, "stopped" })
		return nil
	}
	sw.set(func(s *PsiStatus) {
		s.State, s.Tunnels = "error", 0
		s.Message = "Psiphon stopped unexpectedly: " + s.Message
	})
	return errors.New("controller stopped unexpectedly")
}
