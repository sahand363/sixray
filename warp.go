package main

// Cloudflare WARP account for a foreign node, registered the same way wgcf
// does it, but strictly over IPv6 (the node may have no IPv4 at all). The
// keys are then used by Xray's built-in WireGuard outbound.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"golang.org/x/crypto/curve25519"
)

const (
	warpAPI         = "https://api.cloudflareclient.com/v0a2158"
	warpPeerPub     = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
	warpEndpointV6  = "[2606:4700:d0::a29f:c001]:2408"
	warpClientVer   = "a-6.30-3596"
	warpUserAgent   = "okhttp/3.12.1"
	ipv6DNSPrimary  = "2606:4700:4700::1111"
	ipv6DNSFallback = "2001:4860:4860::8888"
)

type WarpAccount struct {
	ID         string `json:"id"`
	Token      string `json:"token"`
	PrivateKey string `json:"privateKey"` // std base64 (WireGuard format)
	PeerPublic string `json:"peerPublic"`
	AddrV4     string `json:"addrV4"`
	AddrV6     string `json:"addrV6"`
	Reserved   []int  `json:"reserved"`
	Endpoint   string `json:"endpoint"` // always an IPv6 endpoint
	Created    int64  `json:"created"`
}

// resolver6 resolves names through IPv6 DNS servers only, so lookups work
// (and stay honest) on a node whose IPv4 is missing or blocked.
var resolver6 = &net.Resolver{
	PreferGo: true,
	Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		d := net.Dialer{Timeout: 4 * time.Second}
		c, err := d.DialContext(ctx, "udp6", "["+ipv6DNSPrimary+"]:53")
		if err != nil {
			return d.DialContext(ctx, "udp6", "["+ipv6DNSFallback+"]:53")
		}
		return c, nil
	},
}

// v6Client is an HTTP client that resolves and dials over IPv6 only.
func v6Client(timeout time.Duration) *http.Client {
	d := &net.Dialer{Timeout: 10 * time.Second, Resolver: resolver6}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return d.DialContext(ctx, "tcp6", addr)
		},
		TLSHandshakeTimeout: 12 * time.Second,
		ForceAttemptHTTP2:   true,
	}
	return &http.Client{Timeout: timeout, Transport: tr}
}

func wgKeyPair() (priv, pub string) {
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	k[0] &= 248
	k[31] &= 127
	k[31] |= 64
	p, _ := curve25519.X25519(k, curve25519.Basepoint)
	return base64.StdEncoding.EncodeToString(k), base64.StdEncoding.EncodeToString(p)
}

func warpRequest(c *http.Client, method, url, token string, body any) ([]byte, error) {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, url, rd)
	req.Header.Set("User-Agent", warpUserAgent)
	req.Header.Set("CF-Client-Version", warpClientVer)
	req.Header.Set("Content-Type", "application/json; charset=UTF-8")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("WARP API %s: %s", resp.Status, strings.TrimSpace(string(b)))
	}
	return b, nil
}

// RegisterWarp creates a free WARP account over IPv6.
func RegisterWarp() (*WarpAccount, error) {
	return registerWarpWith(v6Client(30 * time.Second))
}

func registerWarpWith(c *http.Client) (*WarpAccount, error) {
	priv, pub := wgKeyPair()
	body := map[string]any{
		"key": pub, "install_id": "", "fcm_token": "",
		"tos":   time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		"model": "PC", "serial_number": "", "locale": "en_US", "type": "Android",
	}
	b, err := warpRequest(c, "POST", warpAPI+"/reg", "", body)
	if err != nil {
		return nil, err
	}
	var r struct {
		ID     string `json:"id"`
		Token  string `json:"token"`
		Config struct {
			ClientID string `json:"client_id"`
			Peers    []struct {
				PublicKey string `json:"public_key"`
				Endpoint  struct {
					V6 string `json:"v6"`
				} `json:"endpoint"`
			} `json:"peers"`
			Interface struct {
				Addresses struct {
					V4 string `json:"v4"`
					V6 string `json:"v6"`
				} `json:"addresses"`
			} `json:"interface"`
		} `json:"config"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	if r.ID == "" || r.Token == "" {
		return nil, errors.New("WARP API returned no account")
	}
	a := &WarpAccount{ID: r.ID, Token: r.Token, PrivateKey: priv, PeerPublic: warpPeerPub,
		AddrV4: r.Config.Interface.Addresses.V4, AddrV6: r.Config.Interface.Addresses.V6,
		Endpoint: warpEndpointV6, Created: time.Now().Unix()}
	if len(r.Config.Peers) > 0 {
		if r.Config.Peers[0].PublicKey != "" {
			a.PeerPublic = r.Config.Peers[0].PublicKey
		}
		if h, _, err := net.SplitHostPort(r.Config.Peers[0].Endpoint.V6); err == nil && isIPv6Literal(h) {
			a.Endpoint = "[" + h + "]:2408"
		}
	}
	if rb, err := base64.StdEncoding.DecodeString(r.Config.ClientID); err == nil && len(rb) == 3 {
		a.Reserved = []int{int(rb[0]), int(rb[1]), int(rb[2])}
	} else {
		a.Reserved = []int{0, 0, 0}
	}
	if a.AddrV4 == "" {
		a.AddrV4 = "172.16.0.2"
	}
	// turn WARP on for the account (wgcf does the same)
	_, _ = warpRequest(c, "PATCH", warpAPI+"/reg/"+a.ID, a.Token, map[string]any{"warp_enabled": true})
	return a, nil
}

// warpOutbound is Xray's built-in WireGuard outbound to WARP over IPv6.
func warpOutbound(a *WarpAccount) M {
	addr := []string{a.AddrV4 + "/32"}
	if a.AddrV6 != "" {
		addr = append(addr, a.AddrV6+"/128")
	}
	return M{"tag": "warp", "protocol": "wireguard", "settings": M{
		"secretKey": a.PrivateKey,
		"address":   addr,
		"peers": []M{{"publicKey": a.PeerPublic, "endpoint": a.Endpoint, "keepAlive": 25,
			"allowedIPs": []string{"0.0.0.0/0", "::/0"}}},
		"reserved":       a.Reserved,
		"mtu":            1280,
		"domainStrategy": "ForceIPv4",
		"noKernelTun":    true,
	}}
}
