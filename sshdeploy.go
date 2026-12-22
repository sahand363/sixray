package main

// Native SSH to a foreign node, strictly over IPv6. The host key is trusted
// on first use and pinned; when a password is given, the panel's own key is
// installed so the password is never kept. Files are pushed over the SSH
// connection itself (the node needs no GitHub access).

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

func panelSigner(dir string) (ssh.Signer, string, error) {
	p := filepath.Join(dir, "ssh", "id_ed25519")
	if b, err := os.ReadFile(p); err == nil {
		s, err := ssh.ParsePrivateKey(b)
		if err != nil {
			return nil, "", err
		}
		return s, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey()))) + " sixray", nil
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, "", err
	}
	blk, err := ssh.MarshalPrivateKey(priv, "sixray")
	if err != nil {
		return nil, "", err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return nil, "", err
	}
	if err := os.WriteFile(p, pem.EncodeToMemory(blk), 0o600); err != nil {
		return nil, "", err
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, "", err
	}
	return s, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey()))) + " sixray", nil
}

type sshConn struct {
	c        *ssh.Client
	hostKey  string
	user     string
	password string
}

// sshDial6 connects over IPv6 only (tcp6), even if the name also has an A record.
func sshDial6(dir string, n *Node, password string) (*sshConn, error) {
	signer, pub, err := panelSigner(dir)
	if err != nil {
		return nil, err
	}
	auth := []ssh.AuthMethod{ssh.PublicKeys(signer)}
	if password != "" {
		auth = append(auth, ssh.Password(password),
			ssh.KeyboardInteractive(func(_, _ string, qs []string, _ []bool) ([]string, error) {
				ans := make([]string, len(qs))
				for i := range qs {
					ans[i] = password
				}
				return ans, nil
			}))
	}
	sc := &sshConn{user: n.SSHUser, password: password}
	cfg := &ssh.ClientConfig{
		User: n.SSHUser, Auth: auth, Timeout: 20 * time.Second,
		HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error {
			got := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
			if n.HostKey != "" && n.HostKey != got {
				return errors.New("the node's SSH host key changed since last time; if you reinstalled it, remove and add the node again")
			}
			sc.hostKey = got
			return nil
		},
	}
	addr := hostPort(strings.Trim(n.IPv6, "[]"), n.SSHPort)
	d := net.Dialer{Timeout: 20 * time.Second}
	raw, err := d.Dial("tcp6", addr)
	if err != nil {
		return nil, fmt.Errorf("cannot reach %s over IPv6: %v", addr, err)
	}
	conn, chans, reqs, err := ssh.NewClientConn(raw, addr, cfg)
	if err != nil {
		raw.Close()
		if strings.Contains(err.Error(), "host key changed") {
			return nil, errors.New("the node's SSH host key changed since last time; if you reinstalled it, remove and add the node again")
		}
		if password == "" {
			return nil, errors.New("SSH login failed: enter the node's password")
		}
		return nil, fmt.Errorf("SSH login failed: %v", err)
	}
	sc.c = ssh.NewClient(conn, chans, reqs)
	// install the panel key so the password is not needed again
	q := shellQuote(pub)
	_, _ = sc.run("umask 077; mkdir -p ~/.ssh && touch ~/.ssh/authorized_keys && (grep -qxF "+q+" ~/.ssh/authorized_keys || echo "+q+" >> ~/.ssh/authorized_keys)", nil, 20*time.Second)
	return sc, nil
}

func (s *sshConn) Close() { s.c.Close() }

func (s *sshConn) run(line string, stdin io.Reader, timeout time.Duration) (string, error) {
	ss, err := s.c.NewSession()
	if err != nil {
		return "", err
	}
	defer ss.Close()
	buf := &lockedBuf{}
	ss.Stdout, ss.Stderr = buf, buf // copied by two goroutines: needs the lock
	if stdin != nil {
		ss.Stdin = stdin
	}
	done := make(chan error, 1)
	go func() { done <- ss.Run(line) }()
	select {
	case err := <-done:
		return buf.String(), err
	case <-time.After(timeout):
		_ = ss.Signal(ssh.SIGKILL)
		return buf.String(), errors.New("timed out")
	}
}

type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// root runs a command as root (sudo with the given password when needed).
func (s *sshConn) root(cmd string, timeout time.Duration) (string, error) {
	if s.user == "root" {
		return s.run("bash -c "+shellQuote(cmd), nil, timeout)
	}
	var in io.Reader
	line := "sudo -n bash -c " + shellQuote(cmd)
	if s.password != "" {
		line = "sudo -S -p '' bash -c " + shellQuote(cmd)
		in = strings.NewReader(s.password + "\n")
	}
	out, err := s.run(line, in, timeout)
	if err != nil && strings.Contains(out, "sudo:") {
		return out, errors.New("the SSH user needs sudo rights (or use root)")
	}
	return out, err
}

// push copies a local file to remote path (as the SSH user) and checks its SHA256.
func (s *sshConn) push(local, remote string) error {
	f, err := os.Open(local)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	sum := hex.EncodeToString(h.Sum(nil))
	if _, err := f.Seek(0, 0); err != nil {
		return err
	}
	out, err := s.run("umask 022; cat > "+shellQuote(remote)+" && sha256sum "+shellQuote(remote), f, 10*time.Minute)
	if err != nil {
		return fmt.Errorf("upload failed: %v %s", err, out)
	}
	if !strings.HasPrefix(strings.TrimSpace(out), sum) {
		// output can come back short on some SSH servers; ask once more
		out, _ = s.run("sha256sum "+shellQuote(remote), nil, time.Minute)
	}
	if !strings.HasPrefix(strings.TrimSpace(out), sum) {
		return fmt.Errorf("upload checksum mismatch (%s)", strings.TrimSpace(out))
	}
	return nil
}
