package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// A tiny SSH server on [::1] that runs commands with bash: checks IPv6
// dialing, password login, key installation, file push and host key pinning.
func TestSSHDeployOverIPv6(t *testing.T) {
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skip("no IPv6 loopback:", err)
	}
	defer ln.Close()
	_, hk, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(hk)
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
			if string(p) == "pw" {
				return nil, nil
			}
			return nil, os.ErrPermission
		},
		PublicKeyCallback: func(c ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) { return nil, nil },
	}
	cfg.AddHostKey(signer)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				_, chans, reqs, err := ssh.NewServerConn(c, cfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					ch, rq, _ := nc.Accept()
					go func() {
						for r := range rq {
							if r.Type != "exec" {
								r.Reply(false, nil)
								continue
							}
							l := binary.BigEndian.Uint32(r.Payload[:4])
							r.Reply(true, nil)
							x := exec.Command("bash", "-c", string(r.Payload[4:4+l]))
							x.Stdin, x.Stdout, x.Stderr = ch, ch, ch.Stderr()
							code := 0
							if x.Run() != nil {
								code = 1
							}
							b := make([]byte, 4)
							binary.BigEndian.PutUint32(b, uint32(code))
							ch.SendRequest("exit-status", false, b)
							ch.Close()
							return
						}
					}()
				}
			}()
		}
	}()
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	src := filepath.Join(dir, "payload")
	_ = os.WriteFile(src, []byte(strings.Repeat("sixray", 100000)), 0o644)
	n := &Node{IPv6: "::1", SSHPort: ln.Addr().(*net.TCPAddr).Port, SSHUser: "root"}
	sc, err := sshDial6(dir, n, "pw")
	if err != nil {
		t.Fatal(err)
	}
	if err := sc.push(src, filepath.Join(dir, "up.bin")); err != nil {
		t.Fatal(err)
	}
	out, _ := sc.root("cat ~/.ssh/authorized_keys", 5*time.Second)
	if !strings.Contains(out, "ssh-ed25519") {
		t.Fatal("panel key not installed: ", out)
	}
	sc.Close()
	n.HostKey = sc.hostKey
	sc2, err := sshDial6(dir, n, "") // key only
	if err != nil {
		t.Fatal("key login:", err)
	}
	sc2.Close()
	n.HostKey = "ssh-ed25519 AAAAwrong"
	if _, err := sshDial6(dir, n, ""); err == nil || !strings.Contains(err.Error(), "host key") {
		t.Fatal("host key pin not enforced:", err)
	}
}
