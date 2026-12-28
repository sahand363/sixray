package main

// SubMaster node (v0.3.0). With a pairing code from SubMaster, this panel
// connects out to SubMaster (nodeproto.go, the same file as in SubMaster)
// and lets it make clients for its own users on the inbounds the admin
// ticks here.
//
// What SubMaster can do here, and nothing more:
//   - see the ticked inbounds (tag, protocol, port, transport, security)
//   - add, change, pause and delete clients whose names start with "sm-"
//     and that SubMaster made itself (Client.Owner, since 0.3.1), only on
//     the ticked inbounds; a client made in SixRay is never touched even
//     when its name starts with sm-; their expiry and GB limit are enforced by
//     SixRay like any other client's
//   - read those clients' share links (with their country links) and usage
//
// Nothing else is touched: no other client, inbound, node, the panel login,
// SSL, or any service. Changes go through SixRay's own Xray
// (sixray-xray.service) exactly like a change made in the panel, and the
// commands of one poll are applied together (one config write).
//
// SubMaster may run on this same server or on another one: the link is an
// outgoing HTTP(S) request to the address in the code, so there is no port
// to share and nothing to clash. Turning it off cuts the link at once; the
// "sm-" clients stay and can be edited or deleted in Clients as usual.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// SMNodeSettings is kept in state.json.
type SMNodeSettings struct {
	Code   string   `json:"code,omitempty"`   // pairing code (holds the key)
	On     bool     `json:"on,omitempty"`     // connect to SubMaster
	Shared []string `json:"shared,omitempty"` // inbound ids SubMaster may use
}

type smNodeStatus struct {
	Connected bool   `json:"connected"`
	LastOK    int64  `json:"lastOK"`
	LastErr   string `json:"lastErr,omitempty"`
	ErrAt     int64  `json:"errAt,omitempty"`
	LastCmd   string `json:"lastCmd,omitempty"`
	CmdAt     int64  `json:"cmdAt,omitempty"`
}

var smNode = struct {
	mu     sync.Mutex
	st     smNodeStatus
	wake   chan struct{}
	cancel context.CancelFunc // ends the poll in flight (settings changed)
	// what SubMaster already has (lists are sent only when they change)
	sentCode  string
	sentShape string
	sentAt    int64
	usedAt    int64
	sentUse   map[string][2]int64
	want      bool
}{wake: make(chan struct{}, 1)}

func smNodeKick() {
	select {
	case smNode.wake <- struct{}{}:
	default:
	}
}

func smNodeSet(f func(*smNodeStatus)) {
	smNode.mu.Lock()
	f(&smNode.st)
	smNode.mu.Unlock()
}

func (a *App) smNodeCfg() SMNodeSettings {
	st, err := a.store.Get()
	if err != nil {
		return SMNodeSettings{}
	}
	return st.SMNode
}

// smNodeLoop polls SubMaster while the link is on.
func (a *App) smNodeLoop() {
	results := []NodeResult{}
	backoff := 5 * time.Second
	var last *NodeCode // the code of the last good poll, to say goodbye with
	for {
		cfg := a.smNodeCfg()
		code, cerr := ParseNodeCode(cfg.Code)
		if !cfg.On || cerr != nil {
			if last != nil {
				_, _ = a.smNodePoll(*last, results, true)
				last = nil
			}
			smNodeSet(func(s *smNodeStatus) { s.Connected = false })
			results = results[:0]
			select {
			case <-smNode.wake:
			case <-time.After(time.Minute): // state.json may be changed by the SSH menu
			}
			continue
		}
		if last != nil && *last != code {
			_, _ = a.smNodePoll(*last, nil, true)
			last = nil
		}
		cmds, err := a.smNodePoll(code, results, false)
		results = results[:0]
		if err != nil {
			smNodeSet(func(s *smNodeStatus) { s.Connected, s.LastErr, s.ErrAt = false, err.Error(), time.Now().Unix() })
			select {
			case <-smNode.wake:
			case <-time.After(backoff):
			}
			if backoff < time.Minute {
				backoff *= 2
			}
			continue
		}
		backoff = 5 * time.Second
		c := code
		last = &c
		smNodeSet(func(s *smNodeStatus) { s.Connected, s.LastOK, s.LastErr = true, time.Now().Unix(), "" })
		if len(cmds) == 0 {
			continue
		}
		dirty := false
		for _, cmd := range cmds {
			res, changed := a.smNodeRun(cmd)
			dirty = dirty || changed
			results = append(results, res)
			smNodeSet(func(s *smNodeStatus) {
				s.LastCmd, s.CmdAt = cmd.Op+" "+cmd.Email+map[bool]string{true: " ✓", false: " ✕ " + res.Error}[res.OK], time.Now().Unix()
			})
		}
		if dirty { // one Xray config write for all of this poll's changes
			if err := a.applyIran(); err != nil {
				log.Printf("SubMaster: apply: %v", err)
				for i := range results {
					if results[i].OK && results[i].Links == nil {
						results[i].OK, results[i].Error = false, "Xray config: "+err.Error()
					}
				}
			}
		}
	}
}

func (a *App) smNodePoll(code NodeCode, results []NodeResult, bye bool) ([]NodeCmd, error) {
	p := NodePoll{Proto: nodeProto, Nonce: randHex(12), App: "sixray", Ver: version, Host: a.smNodeHost(),
		Results: results, Bye: bye}
	inb, cl := a.smNodeView()
	shapeOf := func() string {
		x := make([]NodeClient, len(cl))
		copy(x, cl)
		for i := range x {
			x[i].Up, x[i].Down = 0, 0
		}
		j, _ := json.Marshal(struct {
			I []NodeInbound
			C []NodeClient
		}{inb, x})
		h := sha256.Sum256(j)
		return hex.EncodeToString(h[:])
	}
	shape := shapeOf()
	now := time.Now().Unix()
	smNode.mu.Lock()
	full := smNode.want || smNode.sentCode != code.ID || shape != smNode.sentShape || now-smNode.sentAt >= nodeFullEvery
	use := map[string][2]int64{}
	for _, c := range cl {
		use[c.Email] = [2]int64{c.Up, c.Down}
	}
	sendUse := false
	if full {
		p.Inbounds, p.Clients = inb, cl
	} else if now-smNode.usedAt >= 60 {
		moved := []NodeClient{}
		for _, c := range cl {
			if smNode.sentUse[c.Email] != use[c.Email] {
				moved = append(moved, c)
			}
		}
		if len(moved) > 0 {
			p.Clients, p.Partial, sendUse = moved, true, true
		}
	}
	smNode.mu.Unlock()
	cmds, want, err := a.smNodeSend(code, p)
	smNode.mu.Lock()
	if err != nil {
		smNode.sentShape = ""
	} else {
		smNode.want = want
		if full {
			smNode.sentCode, smNode.sentShape, smNode.sentAt = code.ID, shape, now
		}
		if full || sendUse {
			smNode.sentUse, smNode.usedAt = use, now
		}
	}
	smNode.mu.Unlock()
	return cmds, err
}

func (a *App) smNodeSend(code NodeCode, p NodePoll) ([]NodeCmd, bool, error) {
	b, _ := json.Marshal(p)
	body := nodeSeal(code.Key, b)
	ctx, cancel := context.WithTimeout(context.Background(), (nodeHoldSecs+20)*time.Second)
	defer cancel()
	smNode.mu.Lock()
	smNode.cancel = cancel
	smNode.mu.Unlock()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, code.URL, bytes.NewReader(body))
	if err != nil {
		return nil, false, err
	}
	ts := nodeNow()
	req.Header.Set("Content-Type", nodeCType)
	req.Header.Set(nodeHdrID, code.ID)
	req.Header.Set(nodeHdrTs, ts)
	req.Header.Set(nodeHdrSig, nodeSign(code.Key, ts, body))
	// no proxy from the environment: SubMaster is reached directly (it may
	// be this very server)
	cl := &http.Client{Transport: &http.Transport{Proxy: nil, TLSHandshakeTimeout: 15 * time.Second}}
	resp, err := cl.Do(req)
	if err != nil {
		if ctx.Err() == context.Canceled {
			return nil, false, errors.New("settings changed")
		}
		return nil, false, fmt.Errorf("cannot reach SubMaster: %v", err)
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(io.LimitReader(resp.Body, nodeMaxBody))
	if err != nil {
		return nil, false, err
	}
	if resp.StatusCode != 200 {
		msg := strings.TrimSpace(string(out))
		if len(msg) > 200 || strings.Contains(msg, "<") {
			msg = ""
		}
		return nil, false, fmt.Errorf("SubMaster answered %d %s", resp.StatusCode, msg)
	}
	if err := nodeVerify(code.Key, resp.Header.Get(nodeHdrTs), resp.Header.Get(nodeHdrSig), out); err != nil {
		return nil, false, errors.New("SubMaster's answer failed the check: " + err.Error())
	}
	plain, err := nodeOpen(code.Key, out)
	var r NodeReply
	if err != nil || json.Unmarshal(plain, &r) != nil || r.Nonce != p.Nonce {
		return nil, false, errors.New("SubMaster's answer failed the check")
	}
	if r.Error != "" {
		return nil, false, errors.New(r.Error)
	}
	return r.Cmds, r.Want, nil
}

func (a *App) smNodeHost() string {
	return orDefault(a.cfg.PublicHost, a.cfg.Domain)
}

// smShareable: inbounds SubMaster may be offered (every enabled inbound
// with clients; SixRay has no system inbounds in the list).
func smShareable(ib *Inbound) bool { return ib != nil && ib.Enabled }

// smNodeView: the shared inbounds and the sm- clients, as SubMaster sees them.
func (a *App) smNodeView() ([]NodeInbound, []NodeClient) {
	ibs, cls := []NodeInbound{}, []NodeClient{}
	st, err := a.store.Get()
	if err != nil {
		return ibs, cls
	}
	for _, id := range st.SMNode.Shared {
		ib := st.Inbound(id)
		if !smShareable(ib) {
			continue
		}
		ibs = append(ibs, NodeInbound{ID: ib.ID, Tag: orDefault(ib.Remark, ib.Tag), Protocol: ib.Protocol,
			Port: strconv.Itoa(ib.Port), Network: ib.Network, Security: ib.Security, Tunneled: ib.Exit != ""})
	}
	for _, c := range st.Clients {
		if !validNodeEmail(c.Name) || !c.BySubMaster() {
			continue
		}
		ids := append([]string{}, c.Inbounds...)
		sort.Strings(ids)
		reason := c.Reason
		if !c.Enabled && reason == "" {
			reason = "off"
		}
		cls = append(cls, NodeClient{Email: c.Name, Inbounds: ids, Up: c.Up, Down: c.Down, Limit: c.Limit,
			Expiry: c.Expiry, Disabled: !c.Active(), Reason: reason})
	}
	sort.Slice(cls, func(i, j int) bool { return cls[i].Email < cls[j].Email })
	return ibs, cls
}

// smNodeRun carries out one command; changed = the Xray config needs a write.
func (a *App) smNodeRun(c NodeCmd) (NodeResult, bool) {
	res := NodeResult{ID: c.ID}
	changed, err := a.smNodeDo(c, &res)
	if err != nil {
		res.Error = err.Error()
		log.Printf("SubMaster %s %s: %v", c.Op, c.Email, err)
	} else {
		res.OK = true
	}
	return res, changed
}

func (a *App) smNodeDo(c NodeCmd, res *NodeResult) (bool, error) {
	if !validNodeEmail(c.Email) || !clientNameRe.MatchString(c.Email) {
		return false, errors.New("SubMaster may only use client names that start with sm- (letters, digits, . _ @ -, 32 at most)")
	}
	switch c.Op {
	case "ensure":
		changed := false
		err := a.store.Update(func(st *State) error {
			shared := map[string]bool{}
			for _, id := range st.SMNode.Shared {
				shared[id] = true
			}
			want := []string{}
			seen := map[string]bool{}
			for _, id := range c.Inbounds {
				if !shared[id] || !smShareable(st.Inbound(id)) {
					return errors.New("inbound not shared with SubMaster: " + id)
				}
				if !seen[id] {
					seen[id] = true
					want = append(want, id)
				}
			}
			var cl *Client
			for _, x := range st.Clients {
				if strings.EqualFold(x.Name, c.Email) {
					cl = x
				}
			}
			if cl != nil && !cl.BySubMaster() {
				return errors.New("the name " + c.Email + " belongs to a client made in SixRay; SubMaster may not use it")
			}
			if cl == nil {
				cl = &Client{ID: randHex(4), Name: c.Email, UUID: newUUID(), Password: randHex(12), SubToken: randHex(16),
					Enabled: true, Note: "SubMaster", Owner: ownerSubMaster, Created: time.Now().Unix()}
				st.Clients = append(st.Clients, cl)
				changed = true
			}
			before := cl.Active()
			sort.Strings(want)
			cur := append([]string{}, cl.Inbounds...)
			sort.Strings(cur)
			if strings.Join(cur, ",") != strings.Join(want, ",") {
				cl.Inbounds = want
				changed = true
			}
			if c.Limit < 0 {
				c.Limit = 0
			}
			cl.Limit, cl.Expiry, cl.Enabled = c.Limit, c.Expiry, !c.Disabled
			now := time.Now().Unix()
			cl.Reason = ""
			if cl.Expiry > 0 && now > cl.Expiry {
				cl.Reason = "expired"
			} else if cl.Limit > 0 && cl.Up+cl.Down >= cl.Limit {
				cl.Reason = "limit"
			}
			if cl.Active() != before {
				changed = true
			}
			return nil
		})
		return changed, err
	case "remove":
		changed := false
		err := a.store.Update(func(st *State) error {
			out := st.Clients[:0]
			for _, x := range st.Clients {
				if strings.EqualFold(x.Name, c.Email) && x.BySubMaster() {
					changed = true
					continue
				}
				out = append(out, x)
			}
			st.Clients = out
			return nil
		})
		return changed, err
	case "links":
		st, err := a.store.Get()
		if err != nil {
			return false, err
		}
		for _, x := range st.Clients {
			if strings.EqualFold(x.Name, c.Email) && x.BySubMaster() {
				res.Links = []string{}
				for _, l := range a.clientLinks(st, x) {
					res.Links = append(res.Links, l.Link)
				}
				return false, nil
			}
		}
		return false, errors.New("no such client")
	}
	return false, errors.New("unknown command " + c.Op)
}

// ---------- panel ----------

type smNodeInbound struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Protocol string `json:"protocol"`
	Port     int    `json:"port"`
	Network  string `json:"network"`
	Security string `json:"security"`
	Exit     string `json:"exit,omitempty"`
	Shared   bool   `json:"shared"`
}

func (a *App) handleSMNodeGet(w http.ResponseWriter, r *http.Request) {
	st, err := a.store.Get()
	if err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	cfg := st.SMNode
	shared := map[string]bool{}
	for _, id := range cfg.Shared {
		shared[id] = true
	}
	ibs := []smNodeInbound{}
	for _, ib := range st.Inbounds {
		if !smShareable(ib) {
			continue
		}
		exit := ""
		if n := st.Node(ib.Exit); n != nil {
			exit = n.Name
		}
		ibs = append(ibs, smNodeInbound{ID: ib.ID, Name: orDefault(ib.Remark, ib.Tag), Protocol: ib.Protocol, Port: ib.Port,
			Network: ib.Network, Security: ib.Security, Exit: exit, Shared: shared[ib.ID]})
	}
	smNode.mu.Lock()
	sst := smNode.st
	smNode.mu.Unlock()
	target := ""
	if c, err := ParseNodeCode(cfg.Code); err == nil {
		target = c.URL
		if i := strings.Index(target, "://"); i >= 0 {
			if j := strings.Index(target[i+3:], "/"); j >= 0 {
				target = target[:i+3+j]
			}
		}
	}
	n := 0
	for _, c := range st.Clients {
		if validNodeEmail(c.Name) {
			n++
		}
	}
	writeJSON(w, map[string]any{"on": cfg.On, "paired": cfg.Code != "", "target": target, "status": sst, "inbounds": ibs, "clients": n})
}

func (a *App) handleSMNodeSet(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Code   *string  `json:"code"`   // nil = unchanged, "" = forget
		On     *bool    `json:"on"`     // nil = unchanged
		Shared []string `json:"shared"` // nil = unchanged
	}
	if err := decode(r, &b); err != nil {
		jsonErr(w, 400, err.Error())
		return
	}
	if b.Code != nil && strings.TrimSpace(*b.Code) != "" {
		if _, err := ParseNodeCode(*b.Code); err != nil {
			jsonErr(w, 400, err.Error())
			return
		}
	}
	err := a.store.Update(func(st *State) error {
		s := &st.SMNode
		if b.Code != nil {
			s.Code = strings.TrimSpace(*b.Code)
			if s.Code == "" {
				s.On = false
			} else if b.On == nil {
				s.On = true
			}
		}
		if b.On != nil {
			s.On = *b.On && s.Code != ""
		}
		if b.Shared != nil {
			ids := []string{}
			for _, id := range b.Shared {
				if st.Inbound(id) != nil {
					ids = append(ids, id)
				}
			}
			s.Shared = ids
		}
		return nil
	})
	if err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	smNode.mu.Lock()
	smNode.st.LastErr = ""
	smNode.sentShape = ""
	if smNode.cancel != nil {
		smNode.cancel()
	}
	smNode.mu.Unlock()
	smNodeKick()
	a.handleSMNodeGet(w, r)
}
