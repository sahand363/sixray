package main

// One-line join for a node: the Iran panel serves its own binaries (sixray
// and xray for the node's architecture) on its IPv6 address, under a join
// token that expires after 24 h. The node downloads them over IPv6 only,
// installs the agent and reports back; then Iran pushes the link config.

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"text/template"
	"time"
)

// mirrorBase: the URL a node uses to reach this panel over IPv6.
func (a *App) mirrorBase(n *Node) (string, error) {
	c := a.cfg
	if n.JoinToken == "" {
		return "", fmt.Errorf("no join token")
	}
	host := ""
	scheme := "http"
	if a.tls {
		scheme = "https"
		host = c.Domain // the certificate is for the domain; it needs an AAAA record
		if host == "" {
			return "", fmt.Errorf("SSL is on but no domain is set")
		}
	} else {
		v6 := globalIPv6()
		if v6 == "" {
			return "", fmt.Errorf("this server has no global IPv6 address")
		}
		host = "[" + v6 + "]"
	}
	return fmt.Sprintf("%s://%s:%d%sdl/%s", scheme, host, c.Port, c.BasePath, n.JoinToken), nil
}

func (a *App) joinCommand(n *Node) (string, error) {
	m, err := a.mirrorBase(n)
	if err != nil {
		return "", err
	}
	return "bash <(curl -6 -gfsSL '" + m + "/join.sh')", nil
}

var joinTpl = template.Must(template.New("j").Parse(`#!/usr/bin/env bash
# SixRay node join script (served by your Iran panel; valid 24 h)
set -euo pipefail
M='{{.Mirror}}'
[ "$(id -u)" -eq 0 ] || { echo "Run as root"; exit 1; }
case "$(uname -m)" in
  x86_64|amd64) A=amd64 ;;
  aarch64|arm64) A=arm64 ;;
  *) echo "Unsupported architecture: $(uname -m)"; exit 1 ;;
esac
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
g(){ curl -6 -gfsSL --connect-timeout 15 --retry 3 "$M/$1" -o "$T/$2"; }
echo "[ 10%] Downloading SixRay ($A) from the main server over IPv6 ..."
g "sixray-linux-$A" sixray
echo "[ 40%] Downloading Xray ($A) ..."
g "xray-linux-$A" xray
g "SHA256SUMS?arch=$A" SUMS
echo "[ 60%] Checking SHA256 ..."
(cd "$T" && grep " sixray-linux-$A\$" SUMS | sed "s/sixray-linux-$A/sixray/" | sha256sum -c --quiet - \
 && grep " xray-linux-$A\$" SUMS | sed "s/xray-linux-$A/xray/" | sha256sum -c --quiet -) || { echo "Checksum mismatch"; exit 1; }
echo "[ 70%] Installing the node agent (WARP is registered over IPv6) ..."
install -m 755 "$T/sixray" /usr/local/bin/sixray
/usr/local/bin/sixray node install --token '{{.Token}}' --xray "$T/xray" --panel "$M"{{if .V4}} --ipv4-block{{end}}
echo "[100%] Done. The panel finishes the setup by itself."
`))

func (a *App) joinNode(tok string) *Node {
	st, err := a.store.Get()
	if err != nil {
		return nil
	}
	n := st.NodeByJoin(tok)
	if n == nil || n.JoinExp < time.Now().Unix() {
		return nil
	}
	return n
}

func (a *App) handleMirror(w http.ResponseWriter, r *http.Request) {
	n := a.joinNode(r.PathValue("token"))
	if n == nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	name := r.PathValue("file")
	switch {
	case name == "join.sh":
		m, err := a.mirrorBase(n)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		w.Header().Set("Content-Type", "text/x-shellscript")
		_ = joinTpl.Execute(w, map[string]any{"Mirror": m, "Token": n.APIToken, "V4": n.IPv4Block})
		a.nodeLog(n.ID, "Join script downloaded by %s", r.RemoteAddr)
		return
	case name == "SHA256SUMS":
		arch := r.URL.Query().Get("arch")
		var b strings.Builder
		for _, k := range []string{"sixray", "xray"} {
			p, err := a.artifact(k, arch)
			if err != nil {
				http.Error(w, err.Error(), 502)
				return
			}
			s, _ := fileSHA(p)
			fmt.Fprintf(&b, "%s  %s-linux-%s\n", s, k, arch)
		}
		_, _ = io.WriteString(w, b.String())
		return
	}
	for _, k := range []string{"sixray", "xray"} {
		if arch, ok := strings.CutPrefix(name, k+"-linux-"); ok {
			a.nodeLog(n.ID, "Node downloads %s", name)
			p, err := a.artifact(k, arch)
			if err != nil {
				http.Error(w, err.Error(), 502)
				return
			}
			f, err := os.Open(p)
			if err != nil {
				http.Error(w, "not available", 404)
				return
			}
			defer f.Close()
			st, _ := f.Stat()
			w.Header().Set("Content-Type", "application/octet-stream")
			http.ServeContent(w, r, name, st.ModTime(), f)
			return
		}
	}
	http.NotFound(w, r)
}

// handleJoinRegister: the node reports its ports and certificate fingerprint.
func (a *App) handleJoinRegister(w http.ResponseWriter, r *http.Request) {
	n := a.joinNode(r.PathValue("token"))
	if n == nil {
		http.NotFound(w, r)
		return
	}
	var res nodeInstallResult
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&res); err != nil || !res.OK || res.CertFP == "" {
		http.Error(w, "bad report", 400)
		return
	}
	ip := res.IPv6
	if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil && isIPv6Literal(h) {
		ip = strings.Trim(h, "[]") // the address the node really used to reach us
	}
	if !isIPv6Literal(ip) {
		http.Error(w, "the node must connect over IPv6", 400)
		return
	}
	a.setNode(n.ID, func(x *Node) {
		if x.IPv6 == "" {
			x.IPv6 = ip
		}
		x.State = "deploying"
	})
	a.nodeLog(n.ID, "[80%%] Node registered from %s", ip)
	go a.finishNodeInstall(n.ID, res)
	writeJSON(w, map[string]string{"ok": "registered"})
}
