package main

// Node protocol v1 (SubMaster v0.6.0 ↔ XRay One v1.1.0; also the Telegram relay). The same file is
// in both programs; keep them identical.
//
// A node (an XRay One panel, later SixRay) connects OUT to SubMaster, so it
// does not matter how the node itself is reached (middle servers, NAT,
// tunnels): SubMaster never dials a node.
//
//   - The admin adds a node in SubMaster and gets a pairing code
//     "smn1.<base64url JSON {u: poll URL, i: node id, k: key}>".
//   - The node POSTs to u (long poll, held up to 25 s) with headers
//     X-SM-Node (id), X-SM-Ts (unix time) and X-SM-Sig =
//     hex(HMAC-SHA256(key, ts + "\n" + body)). The answer is signed the same
//     way and repeats the request's nonce, so neither side trusts an
//     unsigned, old or replayed message even over plain HTTP. The key never
//     travels after pairing.
//   - Both bodies are AES-256-GCM sealed with a key made from the pairing
//     key, so over plain HTTP the traffic is opaque bytes (nothing for DPI
//     to read: no JSON, no names, no links, no Telegram text).
//   - A poll carries the results of the last answer's commands, and the
//     node's shared inbounds and its "sm-" clients with their usage when
//     they changed, every 5 minutes, or when the answer asked (Want). The
//     answer carries new commands.
//
// What a node lets SubMaster do is small on purpose: list the inbounds the
// node's admin shared, and create / change / pause / delete clients whose
// names start with "sm-" on those inbounds only. Nothing else on the node
// can be read or changed, and the node's admin can cut the link any time.

import (
	"bytes"
	"compress/flate"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"
	"time"
)

const (
	nodeProto     = 1
	nodeCodePfx   = "smn1."
	nodeNamePfx   = "sm-"
	nodeMaxSkew   = 300 // seconds
	nodeHoldSecs  = 25
	nodeMaxBody   = 4 << 20
	nodeHdrID     = "X-SM-Node"
	nodeHdrTs     = "X-SM-Ts"
	nodeHdrSig    = "X-SM-Sig"
	nodeOnlineFor = 75  // seconds since the last poll
	nodeFullEvery = 300 // seconds between full lists from a node
	nodeCType     = "application/octet-stream"
)

// NodeCode is what the pairing code holds.
type NodeCode struct {
	URL string `json:"u"`
	ID  string `json:"i"`
	Key string `json:"k"`
}

func (c NodeCode) String() string {
	b, _ := json.Marshal(c)
	return nodeCodePfx + base64.RawURLEncoding.EncodeToString(b)
}

func ParseNodeCode(s string) (NodeCode, error) {
	var c NodeCode
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, nodeCodePfx) {
		return c, errors.New("not a SubMaster node code (it starts with " + nodeCodePfx + ")")
	}
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(strings.TrimPrefix(s, nodeCodePfx), "="))
	if err != nil {
		return c, errors.New("the node code is damaged: copy it again")
	}
	if err := json.Unmarshal(b, &c); err != nil || c.ID == "" || len(c.Key) < 32 ||
		!(strings.HasPrefix(c.URL, "http://") || strings.HasPrefix(c.URL, "https://")) {
		return c, errors.New("the node code is damaged: copy it again")
	}
	return c, nil
}

// NodeInbound: one inbound the node's admin shared.
type NodeInbound struct {
	ID       string `json:"id"`
	Tag      string `json:"tag"`
	Protocol string `json:"protocol"`
	Port     string `json:"port"`
	Network  string `json:"network,omitempty"`
	Security string `json:"security,omitempty"`
	Tunneled bool   `json:"tunneled,omitempty"` // reached through the node's middle servers
}

// NodeClient: a client SubMaster made on the node, as the node sees it now.
type NodeClient struct {
	Email    string   `json:"email"`
	Inbounds []string `json:"inbounds"`
	Up       int64    `json:"up"`
	Down     int64    `json:"down"`
	Limit    int64    `json:"limit"`  // bytes, 0 = unlimited
	Expiry   int64    `json:"expiry"` // unix, 0 = never
	Disabled bool     `json:"disabled,omitempty"`
	Reason   string   `json:"reason,omitempty"`
}

// NodeCmd: one thing SubMaster asks the node to do.
//
//	ensure  make the client exist with exactly these inbounds, limits and on/off
//	remove  delete the client
//	links   send the client's share links
type NodeCmd struct {
	ID       string   `json:"id"`
	Op       string   `json:"op"`
	Email    string   `json:"email"`
	Inbounds []string `json:"inbounds,omitempty"`
	Limit    int64    `json:"limit,omitempty"`
	Expiry   int64    `json:"expiry,omitempty"`
	Disabled bool     `json:"disabled,omitempty"`
	TG       *TgReq   `json:"tg,omitempty"`
}

type NodeResult struct {
	ID    string          `json:"id"`
	OK    bool            `json:"ok"`
	Error string          `json:"error,omitempty"`
	Links []string        `json:"links,omitempty"`
	Data  json.RawMessage `json:"data,omitempty"` // op "tg": Telegram's answer
}

// NodePoll is the body a node sends.
type NodePoll struct {
	Proto    int           `json:"proto"`
	Nonce    string        `json:"nonce"`
	App      string        `json:"app"` // "xray-one", later "sixray"
	Ver      string        `json:"ver"`
	Host     string        `json:"host,omitempty"`    // the node's panel address (shown only)
	Inbounds []NodeInbound `json:"inbounds"`          // nil = unchanged since the last list
	Clients  []NodeClient  `json:"clients"`           // nil = unchanged since the last list
	Partial  bool          `json:"partial,omitempty"` // Clients holds only clients whose usage moved
	Results  []NodeResult  `json:"results,omitempty"`
	Bye      bool          `json:"bye,omitempty"` // the node's admin turned the link off
}

// NodeReply is SubMaster's answer.
type NodeReply struct {
	Proto int       `json:"proto"`
	Nonce string    `json:"nonce"`
	Cmds  []NodeCmd `json:"cmds,omitempty"`
	Want  bool      `json:"want,omitempty"`  // send the full lists with the next poll
	Error string    `json:"error,omitempty"` // shown on the node, e.g. "node removed"
}

// TgReq: one Telegram Bot API call a relay makes for SubMaster (op "tg").
type TgReq struct {
	Token    string          `json:"token"` // the bot's token (the body is sealed)
	Method   string          `json:"method"`
	Params   json.RawMessage `json:"params,omitempty"`   // JSON object
	File     []byte          `json:"file,omitempty"`     // uploaded as multipart field FileKey
	FileKey  string          `json:"fileKey,omitempty"`  // e.g. "photo"
	FileName string          `json:"fileName,omitempty"` // e.g. "qr.png"
	Timeout  int             `json:"timeout,omitempty"`  // seconds (getUpdates)
}

func nodeSign(key, ts string, body []byte) string {
	m := hmac.New(sha256.New, []byte(key))
	m.Write([]byte(ts))
	m.Write([]byte{'\n'})
	m.Write(body)
	return hex.EncodeToString(m.Sum(nil))
}

// nodeVerify checks a signature and that the time is close to now.
func nodeVerify(key, ts, sig string, body []byte) error {
	n, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return errors.New("bad time")
	}
	if d := time.Now().Unix() - n; d > nodeMaxSkew || d < -nodeMaxSkew {
		return errors.New("clocks differ by more than 5 minutes: fix the time on this server or the node")
	}
	want := nodeSign(key, ts, body)
	if !hmac.Equal([]byte(want), []byte(strings.ToLower(sig))) {
		return errors.New("bad signature")
	}
	return nil
}

// nodeSeal / nodeOpen: AES-256-GCM with a key made from the pairing key;
// the 12-byte nonce goes first.
func nodeAEAD(key string) cipher.AEAD {
	k := sha256.Sum256([]byte("submaster-node-enc\x00" + key))
	b, _ := aes.NewCipher(k[:])
	g, _ := cipher.NewGCM(b)
	return g
}

// The JSON is deflated first (lists of clients shrink several times).
func nodeSeal(key string, plain []byte) []byte {
	var z bytes.Buffer
	w, _ := flate.NewWriter(&z, flate.BestSpeed)
	_, _ = w.Write(plain)
	_ = w.Close()
	plain = z.Bytes()
	g := nodeAEAD(key)
	nonce := make([]byte, g.NonceSize())
	_, _ = rand.Read(nonce)
	return g.Seal(nonce, nonce, plain, nil)
}

func nodeOpen(key string, box []byte) ([]byte, error) {
	g := nodeAEAD(key)
	if len(box) < g.NonceSize() {
		return nil, errors.New("bad body")
	}
	z, err := g.Open(nil, box[:g.NonceSize()], box[g.NonceSize():], nil)
	if err != nil {
		return nil, errors.New("bad body")
	}
	out, err := io.ReadAll(io.LimitReader(flate.NewReader(bytes.NewReader(z)), 64<<20))
	if err != nil {
		return nil, errors.New("bad body")
	}
	return out, nil
}

func nodeNow() string { return strconv.FormatInt(time.Now().Unix(), 10) }

// validNodeEmail: the only client names a node lets SubMaster touch.
func validNodeEmail(e string) bool {
	if !strings.HasPrefix(e, nodeNamePfx) || len(e) > 64 || len(e) <= len(nodeNamePfx) {
		return false
	}
	for _, r := range e {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("._@+-", r)) {
			return false
		}
	}
	return true
}
