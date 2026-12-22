package main

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSSProcs(t *testing.T) {
	out := `LISTEN 0 4096 0.0.0.0:80 0.0.0.0:* users:(("xray-one-agent",pid=812,fd=7))
LISTEN 0 4096 [::]:80 [::]:* users:(("xray-one-agent",pid=812,fd=8),("xray-one-agent",pid=813,fd=3))
LISTEN 0 511 *:80 *:* users:(("nginx",pid=900,fd=6),("nginx",pid=901,fd=6))`
	names, pids, lines := ssProcs(out)
	if len(lines) != 3 || fmt.Sprint(pids) != "[812 813 900 901]" || names[0] != "xray-one-agent" || names[2] != "nginx" {
		t.Fatal(names, pids, lines)
	}
}

func TestClassifyHolder(t *testing.T) {
	cases := []struct {
		name, cg, hint string
		pid            int
		kind, unit     string
	}{
		{"xray-one-agent", "0::/system.slice/xray-one-agent.service\n", "", 812, kindUnit, "xray-one-agent.service"},
		{"xray", "0::/system.slice/xray.service", "", 10, kindUnit, "xray.service"},
		{"xray", "0::/system.slice/xray@config.service", "", 10, kindUnit, "xray@config.service"},
		{"nginx", "12:pids:/system.slice/nginx.service\n1:name=systemd:/system.slice/nginx.service\n0::/", "", 10, kindUnit, "nginx.service"},
		{"x-ui", "0::/system.slice/x-ui.service", "", 10, kindUnit, "x-ui.service"},
		{"sixray-xray", "0::/system.slice/sixray-xray.service", "", 10, kindUnit, "sixray-xray.service"},
		{"sshd", "0::/system.slice/ssh.service", "", 10, kindNever, "ssh.service"},
		{"sshd", "0::/system.slice/sshd.service", "", 10, kindNever, "sshd.service"},
		{"sixray", "0::/system.slice/sixray.service", "", 10, kindPanel, "sixray.service"},
		{"sixray", "0::/system.slice/sixray.service", "", 4242, kindSelf, ""},
		{"caddy", "0::/system.slice/docker-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef.scope", "", 10, kindContainer, ""},
		{"caddy", "0::/machine.slice/libpod-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef.scope/container", "", 10, kindContainer, ""},
		{"caddy", "11:memory:/docker/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n1:name=systemd:/docker/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "", 10, kindContainer, ""},
		{"docker-proxy", "0::/system.slice/docker.service", "", 10, kindDockerProxy, "docker.service"},
		{"dockerd", "0::/system.slice/docker.service", "", 10, kindUnknown, "docker.service"},
		{"python3", "0::/user.slice/user-0.slice/session-3.scope", "", 10, kindUnknown, ""},
		{"python3", "0::/user.slice/user-1000.slice/user@1000.service/app.slice/web.service", "", 10, kindUnknown, "web.service"},
		{"systemd", "0::/init.scope", "", 1, kindUnknown, ""},
		{"systemd-resolve", "0::/system.slice/systemd-resolved.service", "", 10, kindUnknown, "systemd-resolved.service"},
		{"haproxy", "", "haproxy.service", 10, kindUnit, "haproxy.service"}, // cgroup unreadable: systemctl status hint
		{"thing", "", "", 10, kindUnknown, ""},
	}
	for _, c := range cases {
		got := classifyHolder(c.name, c.pid, c.cg, c.hint, 4242)
		if got.kind != c.kind || got.unit != c.unit {
			t.Errorf("%s %q: got %s/%s want %s/%s (%s)", c.name, c.cg, got.kind, got.unit, c.kind, c.unit, got.why)
		}
		if got.kind == kindContainer && !strings.HasPrefix(got.container, "0123456789ab") {
			t.Errorf("container id %q", got.container)
		}
	}
}

func TestMergeAndExceptions(t *testing.T) {
	ts := mergeTargets([]portTarget{
		classifyHolder("xray-one-agent", 812, "0::/system.slice/xray-one-agent.service", "", 1),
		classifyHolder("xray-one-agent", 813, "0::/system.slice/xray-one-agent.service", "", 1),
	})
	if len(ts) != 1 || len(ts[0].pids) != 2 || unstoppableReason(ts, false) != "" {
		t.Fatal(ts)
	}
	if !strings.Contains(stoppedNames(ts), "xray-one-agent.service") {
		t.Fatal(stoppedNames(ts))
	}
	ssh := append(ts, classifyHolder("sshd", 5, "0::/system.slice/ssh.service", "", 1))
	if r := unstoppableReason(ssh, true); !strings.Contains(r, "SSH is never stopped") {
		t.Fatal(r)
	}
	self := []portTarget{classifyHolder("sixray", 1, "", "", 1)}
	if unstoppableReason(self, false) == "" || unstoppableReason(self, true) != "" {
		t.Fatal("self release")
	}
	if unstoppableReason(nil, true) == "" {
		t.Fatal("empty must be unstoppable")
	}
}

// The panel gives its own port away and takes it back while still serving.
func TestReleasableListener(t *testing.T) {
	p := freePort(20000, 30000, nil)
	r, err := newReleasableListener(p)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "panel") })}
	go r.serve(srv.Serve)
	defer srv.Close()
	get := func() string {
		c := &http.Client{Timeout: 2 * time.Second}
		resp, err := c.Get(fmt.Sprintf("http://127.0.0.1:%d/", p))
		if err != nil {
			return ""
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}
	if get() != "panel" {
		t.Fatal("panel not serving")
	}
	old, oldPort := selfRelease, selfPanelPort
	defer func() { selfRelease, selfPanelPort = old, oldPort }()
	installPanelRelease(r)
	s := portScan{port: p, targets: []portTarget{{kind: kindSelf, name: "sixray", pids: []int{1}}}}
	restore, err := freePortFor(s, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", fmt.Sprintf(":%d", p)) // someone else can use it now
	if err != nil {
		t.Fatal("port not released:", err)
	}
	l.Close()
	restore()
	restore() // twice is fine
	if get() != "panel" {
		t.Fatal("panel did not come back")
	}
}

// A holder that is a systemd service is stopped and always started again
// (systemctl is a fake here that runs a small listener for the "unit").
func TestFreePortForUnit(t *testing.T) {
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("no /bin/sh")
	}
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("no python3")
	}
	dir := t.TempDir()
	p := freePort(20000, 30000, nil)
	pidf, logf := filepath.Join(dir, "pid"), filepath.Join(dir, "calls")
	script := fmt.Sprintf(`#!/bin/sh
echo "$@" >> %[1]s
case "$1" in
stop) kill $(cat %[2]s) 2>/dev/null; sleep 0.3 ;;
start) %[3]s -c 'import socket,time;s=socket.socket(socket.AF_INET6);s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(("::",%[4]d));s.listen();time.sleep(600)' >/dev/null 2>&1 & echo $! > %[2]s; sleep 0.5 ;;
is-active) echo active ;;
esac
`, logf, pidf, py, p)
	if err := os.WriteFile(filepath.Join(dir, "systemctl"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	if _, err := run(10*time.Second, "systemctl", "start", "xray-one-agent.service"); err != nil || tcpFree(p) {
		t.Skip("fake unit did not start a listener")
	}
	defer run(5*time.Second, "systemctl", "stop", "xray-one-agent.service")
	s := portScan{port: p, targets: []portTarget{classifyHolder("xray-one-agent", 99, "0::/system.slice/xray-one-agent.service", "", 1)}}
	var lg strings.Builder
	restore, err := freePortFor(s, func(f string, a ...any) { fmt.Fprintf(&lg, f+"\n", a...) })
	if err != nil {
		t.Fatal(err, lg.String())
	}
	if !tcpFree(p) {
		t.Fatal("port not free while stopped")
	}
	func() {
		defer restore() // as in ObtainCertMethod: also after a failed check
	}()
	if tcpFree(p) {
		t.Fatal("unit's port not in use again")
	}
	calls, _ := os.ReadFile(logf)
	if !strings.Contains(string(calls), "stop xray-one-agent.service\nstart xray-one-agent.service\nis-active xray-one-agent.service") {
		t.Fatalf("calls: %s", calls)
	}
	if !strings.Contains(lg.String(), "xray-one-agent.service is running again (confirmed active)") {
		t.Fatal(lg.String())
	}
	t.Log(lg.String())
}
