package main

// Upload through the Iran server for CDN inbounds (since 0.5.5, "UpIran"
// on a CDN inbound).
//
//	upload:   client → Iran server → node IPv6 (REALITY, TCP untouched)
//	download: client ← Cloudflare ← node
//
// Works for clients with IPv4 only: they reach the Iran server and
// Cloudflare over IPv4, and both reach the IPv6-only node over IPv6. The
// Iran server only carries the small upload half.
//
// XHTTP keeps its sessions per listener, so both halves have to end in the
// same XHTTP inbound. The node then runs the CDN inbound's XHTTP part
// (tag "cdn-<tag>", with the clients, counters and exit rules as before)
// on a local socket, and two front doors on its IPv6 that pass every HTTP
// request on to it (VLESS fallbacks): TLS with the Cloudflare Origin
// certificate on the CDN port ("cdnf-<tag>"), and REALITY on UpPort
// ("cdnr-<tag>"). The usual CDN links keep working through the TLS door.

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// minHybridAgent is the first node agent that splits a CDN inbound into
// the two doors.
const minHybridAgent = "0.5.5"

func nodeHasHybrid(st *State, n *Node) bool {
	for _, ib := range st.Inbounds {
		if ib.OnNode && !ib.Direct && ib.UpPort > 0 && ib.Exit == n.ID {
			return true
		}
	}
	return false
}

// hybridSock: the local socket of the shared XHTTP inbound on the node.
func hybridSock(tag string) string { return "@sixray-xh-" + tag }

// hybridNodeInbounds: the two doors and the inner XHTTP inbound. inner is
// the CDN inbound as cdnNodeParts built it.
func hybridNodeInbounds(ib CDNInbound, inner M) []M {
	sock := hybridSock(ib.Tag)
	inner["listen"] = sock
	delete(inner, "port")
	inner["streamSettings"] = M{"network": "xhttp", "security": "none",
		"xhttpSettings": M{"path": ib.Path, "mode": "auto"}}
	fb := []M{{"dest": sock}}
	tlsDoor := M{"tag": "cdnf-" + ib.Tag, "listen": "::", "port": ib.Port, "protocol": "vless",
		"settings": M{"clients": []M{}, "decryption": "none", "fallbacks": fb},
		"streamSettings": M{"network": "raw", "security": "tls",
			"tlsSettings": M{"serverName": ib.SNI, "minVersion": "1.2", "alpn": []string{"h2", "http/1.1"},
				"certificates": []M{{"certificate": pemLines(ib.Cert), "key": pemLines(ib.Key)}}}}}
	realityDoor := M{"tag": "cdnr-" + ib.Tag, "listen": "::", "port": ib.UpPort, "protocol": "vless",
		"settings": M{"clients": []M{}, "decryption": "none", "fallbacks": fb},
		"streamSettings": M{"network": "raw", "security": "reality",
			"realitySettings": M{"show": false, "dest": ib.Dest, "xver": 0, "serverNames": []string{ib.UpSNI},
				"privateKey": ib.RealityPriv, "shortIds": []string{ib.ShortID}}}}
	return []M{inner, tlsDoor, realityDoor}
}

// hybridRelay: the Iran Xray inbound that passes the upload on to the
// node's REALITY door.
func hybridRelay(ib *Inbound, n *Node) (M, M) {
	tag := "dup-" + ib.Tag
	in := M{"tag": tag, "listen": "::", "port": ib.UpPort, "protocol": "dokodemo-door",
		"settings": M{"address": nodeAddr(n), "port": ib.UpPort, "network": "tcp"}}
	return in, M{"type": "field", "inboundTag": []string{tag}, "outboundTag": "direct"}
}

// hybridLinkInbound: the inbound as the "upload through Iran" link sees
// it: REALITY to this server on UpPort, with the download through
// Cloudflare at address at.
func hybridLinkInbound(ib *Inbound, at string) *Inbound {
	h := *ib
	h.Security, h.SNI, h.Port, h.UpPort = "reality", ib.UpSNI, ib.UpPort, 0
	o := ib.opts()
	o.LinkPort, o.ALPN = 0, ""
	h.Client = &o
	dl := M{"address": at, "port": ib.linkPort(), "network": "xhttp", "security": "tls",
		"tlsSettings":   M{"serverName": ib.SNI, "fingerprint": ib.linkFP()},
		"xhttpSettings": M{"path": ib.Path, "host": ib.SNI}}
	if al := ib.linkALPN(); al != "" {
		dl["tlsSettings"].(M)["alpn"] = splitComma(al)
	}
	h.hybridDL = dl
	return &h
}

func splitComma(s string) []string {
	out := []string{}
	start := 0
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == ',' {
			if i > start {
				out = append(out, s[start:i])
			}
			start = i + 1
		}
	}
	return out
}

// hybridReach: the node's REALITY door answers from here over IPv6.
func hybridReach(n *Node, ib *Inbound) error {
	d := &net.Dialer{Timeout: 8 * time.Second}
	conn, err := tls.DialWithDialer(d, "tcp6", net.JoinHostPort(nodeAddr(n), strconv.Itoa(ib.UpPort)),
		&tls.Config{ServerName: ib.UpSNI, InsecureSkipVerify: true, NextProtos: []string{"h2", "http/1.1"}})
	if err != nil {
		return err
	}
	return conn.Close()
}

// hybridRelayReach: our own UpPort passes on to the node.
func hybridRelayReach(ib *Inbound) error {
	d := &net.Dialer{Timeout: 8 * time.Second}
	conn, err := tls.DialWithDialer(d, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(ib.UpPort)),
		&tls.Config{ServerName: ib.UpSNI, InsecureSkipVerify: true})
	if err != nil {
		return err
	}
	return conn.Close()
}

// hybridChecks: the Test button lines for the upload door.
func hybridChecks(n *Node, ib *Inbound) [][3]string {
	out := [][3]string{}
	if err := hybridReach(n, ib); err != nil {
		out = append(out, [3]string{"upload door", "", fmt.Sprintf("[%s]:%d does not answer from the Iran server: %v (provider's firewall, or REALITY target %s not reachable from the node)", nodeAddr(n), ib.UpPort, err, ib.UpDest)})
	} else {
		out = append(out, [3]string{"upload door", "ok", fmt.Sprintf("[%s]:%d answers (REALITY → %s)", nodeAddr(n), ib.UpPort, ib.UpDest)})
	}
	if err := hybridRelayReach(ib); err != nil {
		out = append(out, [3]string{"relay", "", fmt.Sprintf("port %d on this server does not pass on to the node: %v", ib.UpPort, err)})
	} else {
		out = append(out, [3]string{"relay", "ok", fmt.Sprintf("port %d on this server passes the upload on to the node", ib.UpPort)})
	}
	return out
}

// setUpIran turns the upload through this server on or off for a CDN
// inbound (in a store update). port nil/0 = keep, or pick a free one; sni
// nil = keep, or addons.mozilla.org.
func setUpIran(st *State, ib *Inbound, panelPort int, on bool, port *int, sni *string) error {
	if !on {
		ib.UpPort, ib.UpOnly = 0, false
		return nil
	}
	if ib.Network == "ws" {
		return errors.New("upload through this server works only with XHTTP, not WebSocket")
	}
	n := st.Node(ib.Exit)
	if n == nil {
		return errors.New("the exit node is gone")
	}
	used := st.UsedPorts(panelPort)
	delete(used, ib.UpPort)
	used[n.APIPort], used[n.LinkPort], used[ib.Port] = true, true, true
	for _, x := range st.Inbounds {
		if x != ib && x.OnNode && x.Exit == ib.Exit {
			used[x.Port], used[x.UpPort] = true, true
		}
	}
	p := ib.UpPort
	if port != nil && *port != 0 {
		p = *port
		if p != ib.UpPort && (p < 1 || p > 65535 || used[p] || !portFree(p)) {
			return fmt.Errorf("port %d is already in use (here or on the node)", p)
		}
	}
	if p == 0 {
		if p = freePort(20000, 60000, used); p == 0 {
			return errors.New("no free port found")
		}
	}
	ib.UpPort = p
	if sni != nil && strings.TrimSpace(*sni) != "" || ib.UpSNI == "" {
		s := defaultSNI
		if sni != nil && strings.TrimSpace(*sni) != "" {
			s = strings.ToLower(strings.TrimSpace(*sni))
		}
		host, hp, err := net.SplitHostPort(s)
		if err != nil {
			host, hp = s, "443"
		}
		if !hostRe.MatchString(host) {
			return errors.New("bad SNI")
		}
		ib.UpSNI, ib.UpDest = host, host+":"+hp
	}
	if ib.RealityPriv == "" || ib.ShortID == "" {
		ib.RealityPriv, ib.RealityPub = genX25519()
		ib.ShortID = randHex(4)
	}
	return nil
}
