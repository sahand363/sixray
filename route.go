package main

// Exit choices added in 0.5.7: "everything through WARP" (IPv4 for every
// site, also the ones with IPv6) and "YouTube and Google through WARP"
// (Google often places a node's IPv6 range in another country, so
// YouTube says "not available in your country").

const (
	egressWarpAll = "warpall"
	// extra link users on the node for these choices
	pathW4  = "w4"  // everything through WARP
	pathG   = "g"   // IPv6 direct + IPv4 via WARP, Google via WARP
	pathV6G = "v6g" // IPv6 only, Google via WARP
	// minRouteAgent is the first agent that knows these paths and rules
	minRouteAgent = "0.5.7"
)

// googleDomains go through WARP when an inbound has GoogleWarp.
var googleDomains = []string{
	"domain:youtube.com", "domain:youtu.be", "domain:googlevideo.com", "domain:ytimg.com",
	"domain:ggpht.com", "domain:youtube-nocookie.com", "domain:youtubei.googleapis.com",
	"domain:google.com", "domain:googleapis.com", "domain:gstatic.com", "domain:googleusercontent.com",
}

// normEgress keeps only known egress values (default "warp").
func normEgress(s string) string {
	switch s {
	case egressV6, egressWarpAll:
		return s
	}
	return egressWarp
}

// inboundPath is the node link user an inbound's traffic goes in with
// ("" = the WARP path, user "iran").
func inboundPath(ib *Inbound) string {
	switch {
	case ib.Egress == egressWarpAll:
		return pathW4
	case ib.Egress == egressV6 && ib.GoogleWarp:
		return pathV6G
	case ib.Egress == egressV6:
		return pathV6
	case ib.GoogleWarp:
		return pathG
	}
	return ""
}

// knownPath: link user names a 0.5.7 agent accepts.
func knownPath(name string) bool {
	switch name {
	case pathV6, pathW4, pathG, pathV6G:
		return true
	}
	return len(name) > len(cfonPrefix) && name[:len(cfonPrefix)] == cfonPrefix
}

// nodeHasRoute: an inbound on this node uses a 0.5.7 exit choice.
func nodeHasRoute(st *State, n *Node) bool {
	for _, ib := range st.Inbounds {
		if ib.Exit == n.ID && (ib.Egress == egressWarpAll || ib.GoogleWarp) {
			return true
		}
	}
	return false
}

// pathRules are the node rules for the 0.5.7 paths of the link inbound
// (users w4, g, v6g); rest is "warp" or "block" (no WARP account).
func pathRules(paths map[string]bool, rest string) []M {
	rules := []M{}
	gu := []string{}
	for _, p := range []string{pathG, pathV6G} {
		if paths[p] {
			gu = append(gu, p)
		}
	}
	if len(gu) > 0 && rest != "block" {
		rules = append(rules, M{"type": "field", "user": gu, "domain": googleDomains, "outboundTag": rest})
	}
	if paths[pathW4] {
		rules = append(rules, M{"type": "field", "user": []string{pathW4}, "outboundTag": rest})
	}
	if paths[pathV6G] {
		rules = append(rules,
			M{"type": "field", "user": []string{pathV6G}, "ip": []string{"::/0"}, "outboundTag": "direct"},
			M{"type": "field", "user": []string{pathV6G}, "outboundTag": "block"})
	}
	// pathG: the WARP path's own rules (the catch-all at the end)
	return rules
}
