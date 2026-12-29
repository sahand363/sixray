package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// ClientOpts are settings of the client side of an inbound: they change
// only the links (and so the subscription), never the server. Every field
// empty or 0 means SixRay's default. The values SixSpeed finds can be put
// here so every client gets them.
type ClientOpts struct {
	FP       string `json:"fp,omitempty"`       // TLS fingerprint, "" = chrome
	ALPN     string `json:"alpn,omitempty"`     // "" = default for the transport
	Mode     string `json:"mode,omitempty"`     // XHTTP mode, "" = auto
	Xmux     string `json:"xmux,omitempty"`     // XHTTP xmux maxConnections, such as 4-6
	LinkPort int    `json:"linkPort,omitempty"` // port in the links, 0 = the inbound's port
}

var (
	clientFPs   = []string{"chrome", "firefox", "safari", "edge", "randomized", "ios", "android", "360", "qq"}
	clientALPNs = []string{"h2", "http/1.1", "h2,http/1.1", "h3", "h3,h2,http/1.1"}
	clientModes = []string{"auto", "packet-up", "stream-up", "stream-one"}
	xmuxRe      = regexp.MustCompile(`^[0-9]{1,3}(-[0-9]{1,3})?$`)
)

// normClientOpts checks the options for an inbound and drops what does
// not apply to it. nil = all defaults.
func normClientOpts(ib *Inbound, o *ClientOpts) (*ClientOpts, error) {
	if o == nil {
		return nil, nil
	}
	c := *o
	c.FP = strings.ToLower(strings.TrimSpace(c.FP))
	c.ALPN = strings.ReplaceAll(strings.ToLower(strings.TrimSpace(c.ALPN)), " ", "")
	c.Mode = strings.ToLower(strings.TrimSpace(c.Mode))
	c.Xmux = strings.ReplaceAll(strings.TrimSpace(c.Xmux), " ", "")
	if c.FP == "chrome" {
		c.FP = ""
	}
	if c.FP != "" && !slices.Contains(clientFPs, c.FP) {
		return nil, fmt.Errorf("unknown fingerprint %q", c.FP)
	}
	if c.ALPN != "" && !slices.Contains(clientALPNs, c.ALPN) {
		return nil, fmt.Errorf("unknown ALPN %q", c.ALPN)
	}
	if c.Mode == "auto" {
		c.Mode = ""
	}
	if c.Mode != "" && !slices.Contains(clientModes, c.Mode) {
		return nil, fmt.Errorf("unknown XHTTP mode %q", c.Mode)
	}
	if c.Xmux != "" && !xmuxRe.MatchString(c.Xmux) {
		return nil, errors.New("xmux: a number or a range such as 4-6")
	}
	if c.LinkPort < 0 || c.LinkPort > 65535 {
		return nil, errors.New("bad link port")
	}
	if c.LinkPort == ib.Port {
		c.LinkPort = 0
	}
	if ib.OnNode && c.LinkPort != 0 && !cfPortOK(c.LinkPort) {
		return nil, fmt.Errorf("Cloudflare only proxies HTTPS on ports %v", cfHTTPSPorts)
	}
	// what does not apply to this inbound
	if ib.Security == "none" {
		c.FP, c.ALPN = "", ""
	}
	if ib.Security == "reality" {
		c.ALPN = ""
	}
	if ib.Network != "xhttp" {
		c.Mode, c.Xmux = "", ""
	}
	if c == (ClientOpts{}) {
		return nil, nil
	}
	return &c, nil
}

func (ib *Inbound) opts() ClientOpts {
	if ib.Client == nil {
		return ClientOpts{}
	}
	return *ib.Client
}

// linkPort: the port written in the links.
func (ib *Inbound) linkPort() int {
	if o := ib.opts(); o.LinkPort > 0 {
		return o.LinkPort
	}
	return ib.Port
}

// linkFP: the fingerprint in the links.
func (ib *Inbound) linkFP() string {
	if o := ib.opts(); o.FP != "" {
		return o.FP
	}
	return "chrome"
}

// linkALPN: the ALPN in the links, "" = none. WebSocket only works over
// HTTP/1.1, so a WS link always says http/1.1 whatever was chosen.
func (ib *Inbound) linkALPN() string {
	if ib.Security != "tls" {
		return ""
	}
	if ib.Network == "ws" || ib.Network == "httpupgrade" {
		return "http/1.1"
	}
	if ib.Network == "grpc" {
		return "h2"
	}
	if o := ib.opts(); o.ALPN != "" {
		return o.ALPN
	}
	if ib.Network == "tcp" {
		return "h2,http/1.1"
	}
	return ""
}

func (ib *Inbound) linkMode() string {
	if o := ib.opts(); o.Mode != "" {
		return o.Mode
	}
	return "auto"
}

// linkExtra: the XHTTP "extra" JSON of the links, "" = none.
func (ib *Inbound) linkExtra() string {
	o := ib.opts()
	if o.Xmux == "" || ib.Network != "xhttp" {
		return ""
	}
	b, _ := json.Marshal(map[string]any{"xmux": map[string]any{"maxConnections": o.Xmux}})
	return string(b)
}
