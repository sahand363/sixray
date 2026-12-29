package main

import (
	"strings"
	"testing"
)

func TestClientOptsLinks(t *testing.T) {
	ib := &Inbound{Protocol: "vless", Network: "xhttp", Security: "tls", Port: 2053, SNI: "cdn.example.com", Path: "/p", OnNode: true}
	o, err := normClientOpts(ib, &ClientOpts{FP: "randomized", ALPN: "h2", Mode: "packet-up", Xmux: "4-6", LinkPort: 443})
	if err != nil {
		t.Fatal(err)
	}
	ib.Client = o
	a := &App{}
	l := a.clientLinkAt(&State{}, ib, &Client{UUID: "u"}, "", "r", "104.16.53.140")
	for _, want := range []string{"@104.16.53.140:443?", "fp=randomized", "alpn=h2", "mode=packet-up", "extra=%7B%22xmux%22%3A%7B%22maxConnections%22%3A%224-6%22%7D%7D"} {
		if !strings.Contains(l, want) {
			t.Errorf("%s missing %s", l, want)
		}
	}
	if _, err := normClientOpts(ib, &ClientOpts{LinkPort: 8080}); err == nil {
		t.Error("non-CF port on CDN accepted")
	}
	if _, err := normClientOpts(ib, &ClientOpts{Xmux: "a"}); err == nil {
		t.Error("bad xmux accepted")
	}
	// WebSocket: always http/1.1; xhttp options dropped
	ws := &Inbound{Protocol: "vless", Network: "ws", Security: "tls", Port: 443, SNI: "x.com"}
	ws.Client, _ = normClientOpts(ws, &ClientOpts{ALPN: "h2", Mode: "packet-up"})
	l = a.clientLinkAt(&State{}, ws, &Client{UUID: "u"}, "", "r", "x.com")
	if !strings.Contains(l, "alpn=http%2F1.1") || strings.Contains(l, "mode=") {
		t.Error(l)
	}
	// defaults unchanged
	d := &Inbound{Protocol: "vless", Network: "xhttp", Security: "tls", Port: 2053, SNI: "x.com", Path: "/p"}
	l = a.clientLinkAt(&State{}, d, &Client{UUID: "u"}, "", "r", "x.com")
	if !strings.Contains(l, ":2053?") || !strings.Contains(l, "fp=chrome") || !strings.Contains(l, "mode=auto") || strings.Contains(l, "alpn") || strings.Contains(l, "extra") {
		t.Error(l)
	}
	if o, _ := normClientOpts(d, &ClientOpts{FP: "chrome", Mode: "auto"}); o != nil {
		t.Error("defaults should be nil")
	}
}
