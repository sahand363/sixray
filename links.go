package main

// Share links (vless, vmess, trojan, shadowsocks) and subscriptions.

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

func (a *App) linkHost(ib *Inbound) string {
	if ib.Security == "tls" && ib.SNI != "" {
		return ib.SNI
	}
	return orDefault(a.cfg.PublicHost, orDefault(a.cfg.Domain, "SERVER_IP"))
}

func (a *App) remark(ib *Inbound, c *Client, st *State) string {
	r := orDefault(ib.Remark, ib.Tag) + "-" + c.Name
	if ib.Exit != "" {
		if n := st.Node(ib.Exit); n != nil {
			r += " (" + n.Name + ")"
		}
	}
	return r
}

func (a *App) clientLink(st *State, ib *Inbound, c *Client) string {
	host := bracketHost(a.linkHost(ib))
	addr := host + ":" + strconv.Itoa(ib.Port)
	name := url.PathEscape(a.remark(ib, c, st))
	q := url.Values{}
	switch ib.Protocol {
	case "vless", "trojan":
		if ib.Protocol == "vless" {
			q.Set("encryption", "none")
		}
		q.Set("type", ib.Network)
		q.Set("security", ib.Security)
		switch ib.Security {
		case "reality":
			q.Set("sni", ib.SNI)
			q.Set("fp", "chrome")
			q.Set("pbk", ib.RealityPub)
			q.Set("sid", ib.ShortID)
		case "tls":
			q.Set("sni", ib.SNI)
			q.Set("fp", "chrome")
			if ib.Network == "tcp" {
				q.Set("alpn", "h2,http/1.1")
			}
		}
		if ib.Protocol == "vless" && ib.Network == "tcp" && ib.Security != "none" {
			q.Set("flow", "xtls-rprx-vision")
		}
		switch ib.Network {
		case "ws":
			q.Set("path", ib.Path)
			q.Set("host", ib.SNI)
		case "xhttp":
			q.Set("path", ib.Path)
			q.Set("host", ib.SNI)
			q.Set("mode", "auto")
		}
		secret := c.UUID
		if ib.Protocol == "trojan" {
			secret = url.PathEscape(c.Password)
		}
		return ib.Protocol + "://" + secret + "@" + addr + "?" + q.Encode() + "#" + name
	case "vmess":
		v := map[string]string{"v": "2", "ps": a.remark(ib, c, st), "add": a.linkHost(ib), "port": strconv.Itoa(ib.Port),
			"id": c.UUID, "aid": "0", "scy": "auto", "net": ib.Network, "type": "none", "host": "", "path": ib.Path, "tls": ""}
		if ib.Security == "tls" {
			v["tls"], v["sni"], v["host"] = "tls", ib.SNI, ib.SNI
		}
		b, _ := json.Marshal(v)
		return "vmess://" + base64.StdEncoding.EncodeToString(b)
	case "shadowsocks":
		ui := base64.RawURLEncoding.EncodeToString([]byte(orDefault(ib.SSMethod, "chacha20-ietf-poly1305") + ":" + c.Password))
		return "ss://" + ui + "@" + addr + "#" + name
	}
	return ""
}

type linkItem struct {
	Inbound string `json:"inbound"`
	Remark  string `json:"remark"`
	Link    string `json:"link"`
}

func (a *App) clientLinks(st *State, c *Client) []linkItem {
	out := []linkItem{}
	for _, id := range c.Inbounds {
		ib := st.Inbound(id)
		if ib == nil || !ib.Enabled {
			continue
		}
		out = append(out, linkItem{Inbound: ib.ID, Remark: a.remark(ib, c, st), Link: a.clientLink(st, ib, c)})
	}
	return out
}

// panelURL is where the panel (and subscriptions) are reached.
func (a *App) panelURL() string {
	c := a.cfg
	scheme := "http"
	host := orDefault(c.PublicHost, "SERVER_IP")
	if a.tls || (c.CertFile != "" && c.KeyFile != "") {
		scheme = "https"
		host = orDefault(c.Domain, host)
	}
	return fmt.Sprintf("%s://%s:%d%s", scheme, bracketHost(host), c.Port, c.BasePath)
}

func (a *App) subURL(token string) string { return a.panelURL() + "sub/" + token }

func subBody(links []string) string {
	return base64.StdEncoding.EncodeToString([]byte(strings.Join(links, "\n")))
}
