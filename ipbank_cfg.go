package main

// Client settings in the clean IP bank (since 0.5.10). SixSpeed sends, with
// every working IP, the client settings it tested it with (fingerprint,
// XHTTP / gRPC mode, ALPN, xmux, fragment) and which link they are for
// (transport and domain). The bank keeps them with each test, shows the
// settings of each IP's best recent test, and for each operator the
// settings most of its best IPs worked with, which the admin can put on an
// inbound in one click (ClientOpts, so only the links change). The same
// guards hold: suspicious runs never count, weak runs only when there is
// nothing else, IPs waiting for confirmation are left out.

import (
	"regexp"
	"slices"
	"sort"
	"strings"
)

type IBFrag struct {
	Packets  string `json:"packets"`  // tlshello | 1-3 ...
	Length   string `json:"length"`   // 10-20
	Interval string `json:"interval"` // 10-20
}

type IBCfg struct {
	Mode string  `json:"mode,omitempty"`
	ALPN string  `json:"alpn,omitempty"`
	FP   string  `json:"fp,omitempty"`
	Xmux string  `json:"xmux,omitempty"`
	Frag *IBFrag `json:"frag,omitempty"`
}

var (
	ibNets       = []string{"xhttp", "ws", "httpupgrade", "grpc", "tcp"}
	ibGRPCModes  = []string{"gun", "multi"}
	ibFragPartRe = regexp.MustCompile(`^[0-9]{1,4}(-[0-9]{1,4})?$`)
)

func (f *IBFrag) String() string {
	if f == nil {
		return ""
	}
	return f.Packets + "," + f.Length + "," + f.Interval
}

// cleanNet / cleanHost: the link the settings are for; "" when unknown.
func cleanNet(n string) string {
	n = strings.ToLower(strings.TrimSpace(n))
	if slices.Contains(ibNets, n) {
		return n
	}
	return ""
}

func cleanHost(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	if len(h) > 253 || !hostRe.MatchString(h) {
		return ""
	}
	return h
}

// cleanCfg checks settings sent by SixSpeed; unknown values are dropped,
// and nil comes back when nothing is left.
func cleanCfg(c *IBCfg, net string) *IBCfg {
	if c == nil {
		return nil
	}
	o := IBCfg{
		Mode: strings.ToLower(strings.TrimSpace(c.Mode)),
		ALPN: strings.ReplaceAll(strings.ToLower(strings.TrimSpace(c.ALPN)), " ", ""),
		FP:   strings.ToLower(strings.TrimSpace(c.FP)),
		Xmux: strings.ReplaceAll(strings.TrimSpace(c.Xmux), " ", ""),
	}
	switch {
	case net == "grpc" && slices.Contains(ibGRPCModes, o.Mode):
	case (net == "xhttp" || net == "") && slices.Contains(clientModes, o.Mode):
	default:
		o.Mode = ""
	}
	if o.ALPN != "" && !slices.Contains(clientALPNs, o.ALPN) {
		o.ALPN = ""
	}
	if o.FP != "" && !slices.Contains(clientFPs, o.FP) {
		o.FP = ""
	}
	if o.Xmux != "" && (!xmuxRe.MatchString(o.Xmux) || (net != "xhttp" && net != "")) {
		o.Xmux = ""
	}
	if f := c.Frag; f != nil {
		p := strings.ToLower(strings.TrimSpace(f.Packets))
		l, i := strings.TrimSpace(f.Length), strings.TrimSpace(f.Interval)
		if (p == "tlshello" || ibFragPartRe.MatchString(p)) && ibFragPartRe.MatchString(l) && ibFragPartRe.MatchString(i) {
			o.Frag = &IBFrag{p, l, i}
		}
	}
	if o == (IBCfg{}) {
		return nil
	}
	return &o
}

// bestCfg: the settings of the IP's newest counted working test that has
// them (for a link with this transport and domain when given).
func (e *IBEntry) bestCfg(now int64, net, host string) (*IBCfg, string, string) {
	for _, t := range e.counted(now) {
		if !t.OK || t.Cfg == nil {
			continue
		}
		if (net != "" && t.Net != net) || (host != "" && t.Host != host) {
			continue
		}
		return t.Cfg, t.Net, t.Host
	}
	return nil, "", ""
}

// IBSuggest: for one operator and one link (transport + domain), the
// settings most of the best IPs worked with, and how many of them agree.
type IBSuggest struct {
	Op    string  `json:"op"`
	Net   string  `json:"net"`
	Host  string  `json:"host"`
	IPs   int     `json:"ips"` // best IPs that had settings
	Cfg   IBCfg   `json:"cfg"`
	Agree IBAgree `json:"agree"` // per field: how many of IPs had the chosen value
	Mbps  float64 `json:"mbps"`  // median speed of those IPs
}

type IBAgree struct {
	Mode int `json:"mode"`
	ALPN int `json:"alpn"`
	FP   int `json:"fp"`
	Xmux int `json:"xmux"`
	Frag int `json:"frag"`
}

const ibSuggestTop = 10

// vote picks the most common value; ties go to the faster IPs.
func vote(vals []string, speed []float64) (string, int) {
	cnt := map[string]int{}
	sum := map[string]float64{}
	for i, v := range vals {
		cnt[v]++
		sum[v] += speed[i]
	}
	keys := make([]string, 0, len(cnt))
	for k := range cnt {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if cnt[keys[i]] != cnt[keys[j]] {
			return cnt[keys[i]] > cnt[keys[j]]
		}
		if sum[keys[i]] != sum[keys[j]] {
			return sum[keys[i]] > sum[keys[j]]
		}
		return keys[i] < keys[j]
	})
	if len(keys) == 0 {
		return "", 0
	}
	return keys[0], cnt[keys[0]]
}

// Suggest: one suggestion per operator and link, from the usable IPs at
// the top of each operator (pending, switched-off and stopped IPs are left
// out). op "" = every operator.
func (b *IPBank) Suggest(op string, now int64) []IBSuggest {
	type pick struct {
		cfg  *IBCfg
		mbps float64
	}
	groups := map[string][]pick{}
	var order []string
	for _, o := range ibOps {
		if op != "" && o.Key != op {
			continue
		}
		n := 0
		for _, e := range b.Ranked(o.Key, 0, now) {
			if n >= ibSuggestTop {
				break
			}
			if !e.Usable() {
				continue
			}
			n++
			m, _, _, _ := e.Stats(now)
			seen := map[string]bool{} // one vote per IP and link
			for _, t := range e.counted(now) {
				if !t.OK || t.Cfg == nil {
					continue
				}
				k := o.Key + "|" + t.Net + "|" + t.Host
				if seen[k] {
					continue
				}
				seen[k] = true
				if _, ok := groups[k]; !ok {
					order = append(order, k)
				}
				groups[k] = append(groups[k], pick{t.Cfg, m})
			}
		}
	}
	out := []IBSuggest{}
	for _, k := range order {
		ps := groups[k]
		parts := strings.SplitN(k, "|", 3)
		s := IBSuggest{Op: parts[0], Net: parts[1], Host: parts[2], IPs: len(ps)}
		var sp []float64
		field := func(get func(c *IBCfg) string) (string, int) {
			vals := make([]string, len(ps))
			for i, p := range ps {
				vals[i] = get(p.cfg)
			}
			return vote(vals, sp)
		}
		for _, p := range ps {
			sp = append(sp, p.mbps)
		}
		s.Cfg.Mode, s.Agree.Mode = field(func(c *IBCfg) string { return c.Mode })
		s.Cfg.ALPN, s.Agree.ALPN = field(func(c *IBCfg) string { return c.ALPN })
		s.Cfg.FP, s.Agree.FP = field(func(c *IBCfg) string { return c.FP })
		s.Cfg.Xmux, s.Agree.Xmux = field(func(c *IBCfg) string { return c.Xmux })
		var fr string
		fr, s.Agree.Frag = field(func(c *IBCfg) string { return c.Frag.String() })
		if p := strings.Split(fr, ","); fr != "" && len(p) == 3 {
			s.Cfg.Frag = &IBFrag{p[0], p[1], p[2]}
		}
		s.Mbps = median(sp)
		out = append(out, s)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Op != out[j].Op {
			return opIndex(out[i].Op) < opIndex(out[j].Op)
		}
		return out[i].IPs > out[j].IPs
	})
	return out
}

func opIndex(k string) int {
	for i, o := range ibOps {
		if o.Key == k {
			return i
		}
	}
	return len(ibOps)
}

// cfgLabel: short text of the settings, for logs and tests.
func (c *IBCfg) label() string {
	if c == nil {
		return ""
	}
	var p []string
	for _, kv := range [][2]string{{"fp", c.FP}, {"mode", c.Mode}, {"alpn", c.ALPN}, {"xmux", c.Xmux}, {"frag", c.Frag.String()}} {
		if kv[1] != "" {
			p = append(p, kv[0]+"="+kv[1])
		}
	}
	return strings.Join(p, " ")
}
