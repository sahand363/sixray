package main

// Direct download inbounds (since 0.5.3, preset "direct").
//
//	upload:   client → Iran server (IPv4 or IPv6) → node IPv6 (TCP, untouched)
//	download: client ← node IPv6, straight
//
// The node serves VLESS + XHTTP + REALITY on its IPv6. The client's link
// points at the Iran server; its XHTTP "downloadSettings" points at the
// node's IPv6 on the same port with the same REALITY keys, so both halves
// reach the same inbound on the node, where clients, traffic counters and
// the exit (IPv6 direct, IPv4 via WARP, Psiphon countries) already live
// for CDN inbounds. The Iran server only relays the upload (a
// dokodemo-door inbound of its Xray to the node), so almost no traffic of
// these clients crosses it, and no domain or Cloudflare is needed.
//
// The download half needs the client's own internet to have IPv6 (most
// mobile networks in Iran do, many home lines do not), and the node's IPv6
// to be open from Iran.

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// minDirectAgent is the first node agent that runs REALITY on its CDN
// style inbounds.
const minDirectAgent = "0.5.4"

// nodeHasDirect: some direct download inbound (even a disabled one) runs
// on this node.
func nodeHasDirect(st *State, n *Node) bool {
	for _, ib := range st.Inbounds {
		if ib.Direct && ib.Exit == n.ID {
			return true
		}
	}
	return false
}

func nodeAddr(n *Node) string { return strings.Trim(n.IPv6, "[]") }

// directRelay: the Iran Xray inbound that passes the upload half on to
// the node, and its routing rule (straight out, never to a node link).
func directRelay(ib *Inbound, n *Node) (M, M) {
	tag := "ddl-" + ib.Tag
	in := M{"tag": tag, "listen": "::", "port": ib.Port, "protocol": "dokodemo-door",
		"settings": M{"address": nodeAddr(n), "port": ib.Port, "network": "tcp"}}
	return in, M{"type": "field", "inboundTag": []string{tag}, "outboundTag": "direct"}
}

// directDownload: the XHTTP downloadSettings of a direct inbound's links.
func directDownload(st *State, ib *Inbound) M {
	n := st.Node(ib.Exit)
	if n == nil {
		return nil
	}
	return M{"address": nodeAddr(n), "port": ib.Port, "network": "xhttp", "security": "reality",
		"realitySettings": M{"serverName": ib.SNI, "fingerprint": ib.linkFP(), "publicKey": ib.RealityPub, "shortId": ib.ShortID, "spiderX": "/"},
		"xhttpSettings":   M{"path": ib.Path}}
}

// linkExtraFor: the XHTTP "extra" JSON of an inbound's links ("" = none):
// xmux from the client settings, downloadSettings for a direct inbound.
func linkExtraFor(st *State, ib *Inbound) string {
	if ib.Network != "xhttp" {
		return ""
	}
	extra := M{}
	if o := ib.opts(); o.Xmux != "" {
		extra["xmux"] = M{"maxConnections": o.Xmux}
	}
	if ib.Direct {
		if d := directDownload(st, ib); d != nil {
			extra["downloadSettings"] = d
		}
	}
	if ib.hybridDL != nil {
		extra["downloadSettings"] = ib.hybridDL
	}
	if len(extra) == 0 {
		return ""
	}
	b, _ := json.Marshal(extra)
	return string(b)
}

// directReach: the node port answers a TLS handshake from here (the Iran
// server) over IPv6. REALITY hands a stranger to its target site, so this
// also shows the node reaches the target.
func directReach(n *Node, ib *Inbound) error {
	d := &net.Dialer{Timeout: 8 * time.Second}
	conn, err := tls.DialWithDialer(d, "tcp6", net.JoinHostPort(nodeAddr(n), strconv.Itoa(ib.Port)),
		&tls.Config{ServerName: ib.SNI, InsecureSkipVerify: true, NextProtos: []string{"h2", "http/1.1"}})
	if err != nil {
		return err
	}
	return conn.Close()
}

// directSettle runs after a direct inbound was added or changed: the
// warning for the panel, "" = all good.
func (a *App) directSettle(ibID string) string {
	st, _ := a.store.Get()
	ib := st.Inbound(ibID)
	if ib == nil || !ib.Enabled {
		return ""
	}
	n := st.Node(ib.Exit)
	if n == nil {
		return ""
	}
	if err := directReach(n, ib); err != nil {
		return fmt.Sprintf("port %d of the node does not answer from the Iran server: %v (open it in the provider's firewall; the download part needs it open from Iran)", ib.Port, err)
	}
	return ""
}

// handleDirectTest: "Test" on a direct inbound card.
func (a *App) handleDirectTest(w http.ResponseWriter, ib *Inbound, st *State) {
	n := st.Node(ib.Exit)
	if n == nil {
		jsonErr(w, 400, "the exit node is gone")
		return
	}
	type check struct {
		Name string `json:"name"`
		OK   bool   `json:"ok"`
		Info string `json:"info"`
	}
	out := []check{}
	var s AgentStatus
	if err := agentCall(n, "GET", "/v1/status", nil, nil, &s, 20*time.Second); err != nil {
		out = append(out, check{"agent", false, err.Error()})
	} else {
		ok := !versionLess(s.Version, minDirectAgent)
		info := "v" + s.Version
		if !ok {
			info += " (needs " + minDirectAgent + ": press Update agent on the node)"
		}
		out = append(out, check{"agent", ok, info})
		xi := "running"
		if !s.XrayActive || s.XrayError != "" {
			xi = orDefault(s.XrayError, "not running")
		}
		out = append(out, check{"node xray", s.XrayActive && s.XrayError == "", xi})
		if ib.Egress != egressV6 {
			wi := "IPv4 sites go out through WARP: " + orDefault(s.WarpIP, "ok")
			if !s.WarpOK {
				wi = "WARP is not working on the node, so IPv4 sites do not open: " + orDefault(s.WarpError, "no WARP account")
			}
			out = append(out, check{"warp", s.WarpOK, wi})
		}
	}
	if err := directReach(n, ib); err != nil {
		out = append(out, check{"from outside", false, fmt.Sprintf("[%s]:%d does not answer: %v (cloud firewall of the provider, or REALITY target %s not reachable from the node)", nodeAddr(n), ib.Port, err, ib.Dest)})
	} else {
		out = append(out, check{"from outside", true, fmt.Sprintf("[%s]:%d answers (REALITY → %s)", nodeAddr(n), ib.Port, ib.Dest)})
	}
	// the relay on this server: our own port reaches the node
	d := &net.Dialer{Timeout: 8 * time.Second}
	if conn, err := tls.DialWithDialer(d, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(ib.Port)),
		&tls.Config{ServerName: ib.SNI, InsecureSkipVerify: true}); err != nil {
		out = append(out, check{"relay", false, fmt.Sprintf("port %d on this server does not pass on to the node: %v", ib.Port, err)})
	} else {
		conn.Close()
		out = append(out, check{"relay", true, fmt.Sprintf("port %d on this server passes the upload on to the node", ib.Port)})
	}
	writeJSON(w, out)
}
