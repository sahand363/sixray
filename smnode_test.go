package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func smTestApp(t *testing.T) *App {
	a, err := NewApp(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	a.cfg.PublicHost = "1.2.3.4"
	_ = a.store.Update(func(st *State) error {
		st.Inbounds = []*Inbound{
			{ID: "ib1", Tag: "in-1", Remark: "Reality", Protocol: "vless", Network: "tcp", Security: "reality", Port: 443, SNI: "x.com", RealityPub: "pub", ShortID: "ab", Enabled: true, Egress: egressWarp},
			{ID: "ib2", Tag: "in-2", Protocol: "vless", Network: "ws", Security: "none", Port: 8080, Enabled: true, Egress: egressWarp},
		}
		st.Clients = []*Client{{ID: "c0", Name: "alice", UUID: newUUID(), Inbounds: []string{"ib1", "ib2"}, Enabled: true}}
		st.SMNode = SMNodeSettings{Code: "x", On: true, Shared: []string{"ib1"}}
		return nil
	})
	return a
}

func TestSMNodeScope(t *testing.T) {
	a := smTestApp(t)
	do := func(c NodeCmd) (NodeResult, bool) { return a.smNodeRun(c) }
	// only sm- names, only shared inbounds
	if r, _ := do(NodeCmd{ID: "1", Op: "ensure", Email: "alice", Inbounds: []string{"ib1"}}); r.OK {
		t.Fatal("non sm- name accepted")
	}
	if r, _ := do(NodeCmd{ID: "2", Op: "ensure", Email: "sm-abc123-bob", Inbounds: []string{"ib2"}}); r.OK {
		t.Fatal("unshared inbound accepted")
	}
	if r, _ := do(NodeCmd{ID: "3", Op: "remove", Email: "alice"}); r.OK {
		t.Fatal("removing a normal client allowed")
	}
	r, changed := do(NodeCmd{ID: "4", Op: "ensure", Email: "sm-abc123-bob", Inbounds: []string{"ib1"}, Limit: 5 << 30, Expiry: 4102444800})
	if !r.OK || !changed {
		t.Fatalf("ensure: %+v %v", r, changed)
	}
	// the same again: nothing for Xray to change
	if r, changed := do(NodeCmd{ID: "5", Op: "ensure", Email: "sm-abc123-bob", Inbounds: []string{"ib1"}, Limit: 6 << 30, Expiry: 4102444800}); !r.OK || changed {
		t.Fatalf("limit-only ensure should not rewrite the config: %+v %v", r, changed)
	}
	st, _ := a.store.Get()
	var bob *Client
	for _, c := range st.Clients {
		if c.Name == "sm-abc123-bob" {
			bob = c
		}
	}
	if bob == nil || bob.Limit != 6<<30 || !bob.Active() || len(st.Clients) != 2 {
		t.Fatalf("client: %+v", bob)
	}
	// pause
	if r, changed := do(NodeCmd{ID: "6", Op: "ensure", Email: "sm-abc123-bob", Inbounds: []string{"ib1"}, Disabled: true}); !r.OK || !changed {
		t.Fatal("pause")
	}
	r, _ = do(NodeCmd{ID: "7", Op: "links", Email: "sm-abc123-bob"})
	if !r.OK || len(r.Links) != 1 || !strings.HasPrefix(r.Links[0], "vless://") || !strings.Contains(r.Links[0], "1.2.3.4:443") {
		t.Fatalf("links: %+v", r)
	}
	ibs, cls := a.smNodeView()
	if len(ibs) != 1 || ibs[0].ID != "ib1" || len(cls) != 1 || !cls[0].Disabled || cls[0].Email != "sm-abc123-bob" {
		t.Fatalf("view: %+v %+v", ibs, cls)
	}
	if r, changed := do(NodeCmd{ID: "8", Op: "remove", Email: "sm-abc123-bob"}); !r.OK || !changed {
		t.Fatal("remove")
	}
	st, _ = a.store.Get()
	if len(st.Clients) != 1 || st.Clients[0].Name != "alice" || len(st.Clients[0].Inbounds) != 2 {
		t.Fatalf("other clients must stay as they were: %+v", st.Clients)
	}
}

// a poll to a fake SubMaster: sealed, signed, lists sent, commands back
func TestSMNodePoll(t *testing.T) {
	a := smTestApp(t)
	key := strings.Repeat("k", 48)
	var got NodePoll
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		box, _ := io.ReadAll(r.Body)
		if err := nodeVerify(key, r.Header.Get(nodeHdrTs), r.Header.Get(nodeHdrSig), box); err != nil || r.Header.Get(nodeHdrID) != "n1" {
			http.Error(w, "bad sig", 401)
			return
		}
		plain, err := nodeOpen(key, box)
		if err != nil || json.Unmarshal(plain, &got) != nil {
			http.Error(w, "bad", 400)
			return
		}
		rep, _ := json.Marshal(NodeReply{Proto: nodeProto, Nonce: got.Nonce, Cmds: []NodeCmd{{ID: "x", Op: "links", Email: "sm-q"}}})
		out := nodeSeal(key, rep)
		ts := nodeNow()
		w.Header().Set(nodeHdrTs, ts)
		w.Header().Set(nodeHdrSig, nodeSign(key, ts, out))
		w.Write(out)
	}))
	defer srv.Close()
	code := NodeCode{URL: srv.URL + "/s_node/poll", ID: "n1", Key: key}
	cmds, err := a.smNodePoll(code, nil, false)
	if err != nil || len(cmds) != 1 || cmds[0].Op != "links" {
		t.Fatalf("poll: %v %+v", err, cmds)
	}
	if got.App != "sixray" || len(got.Inbounds) != 1 || got.Inbounds[0].Port != "443" {
		t.Fatalf("poll body: %+v", got)
	}
	// second poll right away: nothing changed, no lists
	got = NodePoll{}
	if _, err := a.smNodePoll(code, nil, false); err != nil || got.Inbounds != nil || got.Clients != nil {
		t.Fatalf("unchanged poll should be small: %+v", got)
	}
}
