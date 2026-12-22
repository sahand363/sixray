package main

// Small helpers shared by the panel (Iran) and the node agent (foreign).

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/crypto/curve25519"
)

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func randInt(lo, hi int) int {
	n, _ := rand.Int(rand.Reader, big.NewInt(int64(hi-lo)))
	return lo + int(n.Int64())
}

func randWord(n int) string {
	const chars = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	b := make([]byte, n)
	for i := range b {
		b[i] = chars[randInt(0, len(chars))]
	}
	return string(b)
}

func newUUID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// genX25519 returns a Reality / WireGuard key pair. It asks `xray x25519`
// for the private key when xray is installed and derives the public key in
// Go (the output labels of `xray x25519` changed between versions), and
// falls back to Go's own curve25519 otherwise. Both are the same math.
func genX25519() (priv, pub string) {
	if bin := xrayBin(); bin != "" {
		if out, err := run(10*time.Second, bin, "x25519"); err == nil {
			for _, l := range strings.Split(out, "\n") {
				k, v, ok := strings.Cut(l, ":")
				if !ok {
					continue
				}
				k = strings.ToLower(strings.ReplaceAll(k, " ", ""))
				if k == "privatekey" {
					priv = strings.TrimSpace(v)
					if p := pubFromPriv(priv); p != "" {
						return priv, p
					}
				}
			}
		}
	}
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	k[0] &= 248
	k[31] &= 127
	k[31] |= 64
	p, _ := curve25519.X25519(k, curve25519.Basepoint)
	return base64.RawURLEncoding.EncodeToString(k), base64.RawURLEncoding.EncodeToString(p)
}

func pubFromPriv(priv string) string {
	k, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(priv, "="))
	if err != nil || len(k) != 32 {
		return ""
	}
	p, err := curve25519.X25519(k, curve25519.Basepoint)
	if err != nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(p)
}

// run executes a command with a timeout and returns trimmed combined output.
func run(timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	var b bytes.Buffer
	cmd.Stdout, cmd.Stderr = &b, &b
	err := cmd.Run()
	return strings.TrimSpace(b.String()), err
}

func svc(args ...string) string {
	out, _ := run(40*time.Second, "systemctl", args...)
	return out
}

// portFree reports whether a port is free for both TCP and UDP, on IPv4
// and IPv6 (":p" binds the dual-stack wildcard).
func portFree(port int) bool {
	if port < 1 || port > 65535 {
		return false
	}
	for _, nw := range []string{"tcp", "tcp6"} {
		l, err := net.Listen(nw, fmt.Sprintf(":%d", port))
		if err != nil {
			if nw == "tcp6" && isNoIPv6(err) {
				continue
			}
			return false
		}
		l.Close()
	}
	for _, nw := range []string{"udp", "udp6"} {
		u, err := net.ListenPacket(nw, fmt.Sprintf(":%d", port))
		if err != nil {
			if nw == "udp6" && isNoIPv6(err) {
				continue
			}
			return false
		}
		u.Close()
	}
	return true
}

func isNoIPv6(err error) bool {
	return errors.Is(err, syscall.EAFNOSUPPORT) || errors.Is(err, syscall.EADDRNOTAVAIL)
}

// freePort picks a random port in [lo,hi) that is free (TCP+UDP) and not in avoid.
func freePort(lo, hi int, avoid map[int]bool) int {
	for i := 0; i < 400; i++ {
		p := randInt(lo, hi)
		if !avoid[p] && portFree(p) {
			return p
		}
	}
	return 0
}

func writeAtomic(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func orDefault(s, d string) string {
	if strings.TrimSpace(s) == "" {
		return d
	}
	return s
}

func atoi(s string) int { n, _ := strconv.Atoi(strings.TrimSpace(s)); return n }

// globalIPv6 returns the first global unicast IPv6 address on an interface.
// IPv4 is ignored on purpose: on a foreign node the only IPv4 that may show
// up is WARP's, which must never be used as the server's address.
func globalIPv6() string {
	if v := os.Getenv("SIXRAY_IPV6"); v != "" {
		return v // manual override (several addresses, or tests)
	}
	v6cache.mu.Lock()
	defer v6cache.mu.Unlock()
	if time.Since(v6cache.at) < 5*time.Minute {
		return v6cache.ip
	}
	v6cache.ip, v6cache.at = findIPv6(), time.Now()
	return v6cache.ip
}

var v6cache struct {
	mu sync.Mutex
	ip string
	at time.Time
}

func findIPv6() string {
	ifs, _ := net.Interfaces()
	var temp string
	for _, ifc := range ifs {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		n := strings.ToLower(ifc.Name)
		if strings.HasPrefix(n, "wg") || strings.HasPrefix(n, "warp") || strings.HasPrefix(n, "tun") || strings.HasPrefix(n, "docker") {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok || ipn.IP.To4() != nil || !ipn.IP.IsGlobalUnicast() || ipn.IP.IsPrivate() {
				continue
			}
			if ipn.IP[0] == 0x26 && ipn.IP[1] == 0x06 && ipn.IP[2] == 0x47 && ipn.IP[3] == 0x00 {
				continue // 2606:4700::/32 is Cloudflare (WARP), never ours
			}
			if temp == "" {
				temp = ipn.IP.String()
			}
		}
	}
	if temp != "" {
		return temp
	}
	return lookupOwnIP("tcp6")
}

// lookupOwnIP asks a public echo service over one address family only.
func lookupOwnIP(network string) string {
	c := &http.Client{Timeout: 6 * time.Second, Transport: familyTransport(network)}
	urls := []string{"https://api64.ipify.org", "https://ifconfig.co/ip", "https://icanhazip.com"}
	if network == "tcp4" {
		urls = []string{"https://api.ipify.org", "https://ipv4.icanhazip.com", "https://ifconfig.me/ip"}
	}
	for _, u := range urls {
		resp, err := c.Get(u)
		if err != nil {
			continue
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 64))
		resp.Body.Close()
		ip := net.ParseIP(strings.TrimSpace(string(b)))
		if resp.StatusCode == 200 && ip != nil {
			if (network == "tcp6") == (ip.To4() == nil) {
				return ip.String()
			}
		}
	}
	return ""
}

// familyTransport is an http.Transport that only dials one address family.
func familyTransport(network string) *http.Transport {
	d := &net.Dialer{Timeout: 10 * time.Second}
	return &http.Transport{
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return d.DialContext(ctx, network, addr)
		},
		TLSHandshakeTimeout: 10 * time.Second,
		ForceAttemptHTTP2:   true,
	}
}

// bracket returns host:port with an IPv6 literal in brackets.
func hostPort(host string, port int) string { return net.JoinHostPort(host, strconv.Itoa(port)) }

func bracketHost(h string) string {
	if ip := net.ParseIP(h); ip != nil && ip.To4() == nil {
		return "[" + h + "]"
	}
	return h
}

func isIPv6Literal(h string) bool {
	ip := net.ParseIP(strings.Trim(h, "[]"))
	return ip != nil && ip.To4() == nil
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func fmtBytes(n int64) string {
	f := float64(n)
	for _, u := range []string{"B", "KB", "MB", "GB", "TB"} {
		if f < 1024 || u == "TB" {
			if u == "B" {
				return fmt.Sprintf("%d B", n)
			}
			return fmt.Sprintf("%.2f %s", f, u)
		}
		f /= 1024
	}
	return ""
}
