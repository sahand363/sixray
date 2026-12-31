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

// countryRemark names a Psiphon country link: "🇩🇪 DE - <inbound name>".
func countryRemark(ib *Inbound, cc string) string {
	return flagEmoji(cc) + " " + cc + " - " + orDefault(ib.Remark, ib.Tag)
}

func (a *App) clientLink(st *State, ib *Inbound, c *Client) string {
	return a.clientLinkAs(st, ib, c, "", a.remark(ib, c, st))
}

// clientLinkAs builds the link of a client in an inbound; cc != "" is the
// client's copy for one Psiphon country (its own UUID / password).
func (a *App) clientLinkAs(st *State, ib *Inbound, c *Client, cc, remark string) string {
	return a.clientLinkAt(st, ib, c, cc, remark, a.linkHost(ib))
}

// clientLinkAt: the link with a given address (a CDN inbound has one link
// per clean Cloudflare IP).
func (a *App) clientLinkAt(st *State, ib *Inbound, c *Client, cc, remark, at string) string {
	if cc != "" {
		cp := *c
		cp.UUID = derivedUUID(c.UUID, cfonPrefix+cc)
		cp.Password = derivedPass(c.Password, cfonPrefix+cc)
		c = &cp
	}
	host := bracketHost(at)
	addr := host + ":" + strconv.Itoa(ib.linkPort())
	name := url.PathEscape(remark)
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
			q.Set("fp", ib.linkFP())
			q.Set("pbk", ib.RealityPub)
			q.Set("sid", ib.ShortID)
		case "tls":
			q.Set("sni", ib.SNI)
			q.Set("fp", ib.linkFP())
			if al := ib.linkALPN(); al != "" {
				q.Set("alpn", al)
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
			q.Set("mode", ib.linkMode())
			if e := linkExtraFor(st, ib); e != "" {
				q.Set("extra", e)
			}
		}
		secret := c.UUID
		if ib.Protocol == "trojan" {
			secret = url.PathEscape(c.Password)
		}
		return ib.Protocol + "://" + secret + "@" + addr + "?" + q.Encode() + "#" + name
	case "vmess":
		v := map[string]string{"v": "2", "ps": remark, "add": at, "port": strconv.Itoa(ib.linkPort()),
			"id": c.UUID, "aid": "0", "scy": "auto", "net": ib.Network, "type": "none", "host": "", "path": ib.Path, "tls": ""}
		if ib.Security == "tls" {
			v["tls"], v["sni"], v["host"], v["fp"] = "tls", ib.SNI, ib.SNI, ib.linkFP()
			if al := ib.linkALPN(); al != "" {
				v["alpn"] = al
			}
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
	Country string `json:"country,omitempty"`
}

// clientLinks: the client's link for each of its inbounds, then one per
// Psiphon country of the inbound's exit node ("🇩🇪 DE - <inbound name>").
// In the all-configs subscription (withName) the client's name is added to
// country links so the many clients' copies can be told apart.
func (a *App) clientLinks(st *State, c *Client, withName ...bool) []linkItem {
	out := []linkItem{}
	for _, id := range c.Inbounds {
		ib := st.Inbound(id)
		if ib == nil || !ib.Enabled {
			continue
		}
		if ib.OnNode {
			var addrs []cdnAddr
			if ib.Direct { // upload to this server, download from the node
				addrs = []cdnAddr{{a.linkHost(ib), ""}}
			} else {
				addrs = cdnLinkAddrsFor(ib, c)
			}
			// only the ⬆IR links (since 0.5.12)
			hy := !ib.Direct && ib.UpPort > 0
			upOnly := hy && ib.UpOnly
			// names: "<inbound>-<client> TCI #2"; numbers count within
			// each list (since 0.5.13)
			per := map[string]int{}
			for _, x := range addrs {
				per[x.Op]++
			}
			idx := map[string]int{}
			names := make([]string, len(addrs))
			for i, x := range addrs {
				idx[x.Op]++
				n := ""
				if x.Op != "" {
					n = " " + orDefault(opShort[x.Op], x.Op)
				}
				if per[x.Op] > 1 {
					n += fmt.Sprintf(" #%d", idx[x.Op])
				}
				names[i] = n
			}
			for i, x := range addrs {
				if upOnly {
					break
				}
				r := a.remark(ib, c, st) + names[i]
				out = append(out, linkItem{Inbound: ib.ID, Remark: r, Link: a.clientLinkAt(st, ib, c, "", r, x.At)})
			}
			// upload through this server, download through Cloudflare
			// (since 0.5.5, hybrid.go): one more link per address
			if hy {
				for i, x := range addrs {
					h := hybridLinkInbound(ib, x.At)
					r := a.remark(ib, c, st) + " ⬆IR" + names[i]
					out = append(out, linkItem{Inbound: ib.ID, Remark: r, Link: a.clientLinkAt(st, h, c, "", r, a.linkHost(h))})
				}
			}
			// country links (since 0.5.2): through the first address, or
			// through every address when the inbound asks (since 0.5.13)
			cAddrs := addrs[:1]
			if ib.CountryAll && !ib.Direct {
				cAddrs = addrs
			}
			for _, cc := range countriesFor(st, ib) {
				for i, x := range cAddrs {
					sfx := ""
					if len(cAddrs) > 1 {
						sfx = names[i]
					}
					if len(withName) > 0 && withName[0] {
						sfx += " (" + c.Name + ")"
					}
					if !upOnly {
						r := countryRemark(ib, cc) + sfx
						out = append(out, linkItem{Inbound: ib.ID, Remark: r, Link: a.clientLinkAt(st, ib, c, cc, r, x.At), Country: cc})
					}
					// and through this server for the upload (since 0.5.6)
					if hy {
						h := hybridLinkInbound(ib, x.At)
						r := countryRemark(ib, cc) + " ⬆IR" + sfx
						out = append(out, linkItem{Inbound: ib.ID, Remark: r, Link: a.clientLinkAt(st, h, c, cc, r, a.linkHost(h)), Country: cc})
					}
				}
			}
			continue
		}
		out = append(out, linkItem{Inbound: ib.ID, Remark: a.remark(ib, c, st), Link: a.clientLink(st, ib, c)})
		for _, cc := range countriesFor(st, ib) {
			r := countryRemark(ib, cc)
			if len(withName) > 0 && withName[0] {
				r += " (" + c.Name + ")"
			}
			out = append(out, linkItem{Inbound: ib.ID, Remark: r, Link: a.clientLinkAs(st, ib, c, cc, r), Country: cc})
		}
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
