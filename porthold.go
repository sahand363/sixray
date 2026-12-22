package main

// Who holds a TCP port (IPv4 + IPv6) and how to free it for the Let's
// Encrypt check (since 0.2.1). Every holder is mapped from its pid to what
// started it: a systemd service (stopped and ALWAYS started again), a
// docker/podman container (stopped and started again), SixRay's own panel
// (it releases its own listener) or something SixRay must not or cannot
// stop (sshd, a program started by hand in a login session, system
// services). Other Xray installs (XRay One's xray-one-agent, xray.service,
// x-ui, …) are only stopped and started; their files are never touched.

import (
	"fmt"
	"net"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Kinds of port holders.
const (
	kindUnit        = "unit"         // systemd service: systemctl stop/start
	kindContainer   = "container"    // docker/podman container: stop/start
	kindDockerProxy = "docker-proxy" // a published container port; container found by port
	kindSelf        = "self"         // this SixRay process (panel or renewal)
	kindPanel       = "panel"        // SixRay's panel in another process (sixray.service)
	kindNever       = "never"        // sshd: never stopped
	kindUnknown     = "unknown"      // no service or container SixRay can stop and start
)

type portTarget struct {
	kind      string
	unit      string // systemd unit (kindUnit, kindPanel; informative for others)
	container string // container id (kindContainer)
	engine    string // docker | podman
	name      string // program name from ss
	pids      []int
	why       string // for kindNever / kindUnknown
}

func (t portTarget) key() string {
	switch t.kind {
	case kindUnit, kindPanel:
		return t.kind + ":" + t.unit
	case kindContainer:
		return t.kind + ":" + t.container
	case kindDockerProxy, kindSelf:
		return t.kind
	}
	return t.kind + ":" + t.name + ":" + strconv.Itoa(firstPid(t.pids))
}

func firstPid(p []int) int {
	if len(p) == 0 {
		return 0
	}
	return p[0]
}

func (t portTarget) describe() string {
	pid := ""
	if len(t.pids) > 0 {
		ps := []string{}
		for _, p := range t.pids {
			ps = append(ps, strconv.Itoa(p))
		}
		pid = ", pid " + strings.Join(ps, ",")
	}
	switch t.kind {
	case kindUnit:
		return fmt.Sprintf("%s (service %s%s)", t.name, t.unit, pid)
	case kindContainer:
		return fmt.Sprintf("%s (%s container %s%s)", t.name, t.engine, shortID(t.container), pid)
	case kindDockerProxy:
		return fmt.Sprintf("docker-proxy (a published docker container port%s)", pid)
	case kindSelf:
		return fmt.Sprintf("SixRay itself (this process%s)", pid)
	case kindPanel:
		return fmt.Sprintf("SixRay panel (service %s%s)", t.unit, pid)
	}
	if t.unit != "" {
		return fmt.Sprintf("%s (%s%s)", t.name, t.unit, pid)
	}
	return t.name + pid
}

func (t portTarget) stoppable() bool {
	return t.kind == kindUnit || t.kind == kindContainer || t.kind == kindDockerProxy || t.kind == kindSelf || t.kind == kindPanel
}

func shortID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

var (
	ssProcRe    = regexp.MustCompile(`\("([^"]+)",pid=(\d+)`)
	containerRe = regexp.MustCompile(`^(docker|libpod)-([0-9a-f]{12,64})\.scope$`)
	hexIDRe     = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// ssProcs returns the (program, pid) pairs in `ss -ltnp` output, once each.
func ssProcs(out string) (names []string, pids []int, lines []string) {
	seen := map[int]bool{}
	for _, l := range strings.Split(out, "\n") {
		if l = strings.TrimSpace(l); l == "" {
			continue
		}
		lines = append(lines, strings.Join(strings.Fields(l), " "))
		for _, m := range ssProcRe.FindAllStringSubmatch(l, -1) {
			pid, _ := strconv.Atoi(m[2])
			if pid > 0 && !seen[pid] {
				seen[pid] = true
				names, pids = append(names, m[1]), append(pids, pid)
			}
		}
	}
	return
}

// classifyHolder maps one listening process to what SixRay may do with it,
// from its name, pid and /proc/<pid>/cgroup text. unitHint is the unit
// `systemctl status <pid>` named, used when the cgroup could not be read.
func classifyHolder(name string, pid int, cgroup, unitHint string, selfPid int) portTarget {
	t := portTarget{name: name, pids: []int{pid}}
	if pid == selfPid && selfPid != 0 {
		t.kind = kindSelf
		return t
	}
	unit, scope, session := "", "", false
	path := cgroupPath(cgroup)
	for _, seg := range strings.Split(path, "/") {
		switch {
		case strings.HasPrefix(seg, "user@") || strings.HasPrefix(seg, "session-"):
			session = true
		case containerRe.MatchString(seg):
			m := containerRe.FindStringSubmatch(seg)
			t.container, t.engine = m[2], map[string]string{"docker": "docker", "libpod": "podman"}[m[1]]
		case hexIDRe.MatchString(seg) && strings.Contains(path, "/docker/"):
			t.container, t.engine = seg, "docker" // cgroup v1: /docker/<id>
		case strings.HasSuffix(seg, ".service"):
			unit = seg
		case strings.HasSuffix(seg, ".scope"):
			scope = seg
		}
	}
	if unit == "" && path == "" && unitHint != "" {
		unit = unitHint
		if strings.HasSuffix(unit, ".scope") {
			scope, unit = unit, ""
		}
	}
	t.unit = unit
	low := strings.ToLower(name)
	switch {
	case low == "sshd" || low == "ssh" || strings.HasPrefix(unit, "ssh.") || strings.HasPrefix(unit, "sshd.") || strings.HasPrefix(unit, "sshd@") || strings.HasPrefix(unit, "ssh@"):
		t.kind, t.why = kindNever, "SSH is never stopped"
	case t.container != "":
		t.kind = kindContainer
	case session:
		t.kind, t.why = kindUnknown, "it was started by hand in a login session, not as a service or container"
	case low == "docker-proxy":
		t.kind = kindDockerProxy
	case unit == "sixray.service":
		t.kind = kindPanel
	case unit == "":
		t.kind = kindUnknown
		if scope != "" {
			t.why = "it runs in " + scope + ", not as a service or container"
		} else {
			t.why = "no systemd service or container found for it"
		}
	case strings.HasPrefix(unit, "systemd-") || strings.HasPrefix(unit, "dbus") || unit == "docker.service" || unit == "containerd.service" || unit == "podman.service":
		t.kind, t.why = kindUnknown, unit+" is a system service SixRay does not stop"
	default:
		t.kind = kindUnit
	}
	return t
}

// cgroupPath picks the systemd path from /proc/<pid>/cgroup (v2 "0::" line,
// else v1 "name=systemd" (hybrid hosts), else the first line).
func cgroupPath(cg string) string {
	first, v1, v2 := "", "", ""
	for _, l := range strings.Split(strings.TrimSpace(cg), "\n") {
		f := strings.SplitN(strings.TrimSpace(l), ":", 3)
		if len(f) != 3 {
			continue
		}
		if f[0] == "0" && f[1] == "" {
			v2 = f[2] // "/" on hybrid hosts: use name=systemd then
			continue
		}
		if strings.Contains(f[1], "name=systemd") {
			v1 = f[2]
		}
		if first == "" {
			first = f[2]
		}
	}
	if v2 != "" && v2 != "/" {
		return v2
	}
	if v1 != "" {
		return v1
	}
	return orDefault(first, v2)
}

// mergeTargets joins processes that belong to the same service/container.
func mergeTargets(ts []portTarget) []portTarget {
	out := []portTarget{}
	idx := map[string]int{}
	for _, t := range ts {
		k := t.key()
		if i, ok := idx[k]; ok {
			out[i].pids = append(out[i].pids, t.pids...)
			continue
		}
		idx[k] = len(out)
		out = append(out, t)
	}
	return out
}

// unstoppableReason: "" when every holder can be stopped/released.
func unstoppableReason(ts []portTarget, selfCanRelease bool) string {
	if len(ts) == 0 {
		return "the program could not be identified (ss shows no process)"
	}
	for _, t := range ts {
		if !t.stoppable() {
			return t.describe() + ": " + t.why
		}
		if t.kind == kindSelf && !selfCanRelease {
			return t.describe() + ": this process has no listener it can release"
		}
	}
	return ""
}

type portScan struct {
	port    int
	free    bool
	targets []portTarget
	lines   []string
}

func (s portScan) describe() string {
	if s.free {
		return "nobody"
	}
	if len(s.targets) == 0 {
		return "an unknown program"
	}
	d := []string{}
	for _, t := range s.targets {
		d = append(d, t.describe())
	}
	return strings.Join(d, " + ")
}

func (s portScan) hasNginx() bool {
	for _, t := range s.targets {
		if strings.HasPrefix(t.name, "nginx") || strings.HasPrefix(t.unit, "nginx") {
			return true
		}
	}
	return false
}

// scanPort finds every process listening on TCP port p (IPv4 and IPv6).
func scanPort(p int) portScan {
	s := portScan{port: p}
	if tcpFree(p) {
		s.free = true
		return s
	}
	out, _ := run(5*time.Second, "ss", "-Hltnp", "sport", "=", fmt.Sprintf(":%d", p))
	names, pids, lines := ssProcs(out)
	s.lines = lines
	ts := []portTarget{}
	for i, pid := range pids {
		cg, _ := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid))
		hint := ""
		if len(cg) == 0 {
			hint = unitOfPid(pid)
		}
		ts = append(ts, classifyHolder(names[i], pid, string(cg), hint, os.Getpid()))
	}
	s.targets = mergeTargets(ts)
	// docker-proxy: stop the container(s) that publish this port instead
	exp := []portTarget{}
	for _, t := range s.targets {
		if t.kind != kindDockerProxy {
			exp = append(exp, t)
			continue
		}
		ids, _ := run(10*time.Second, "docker", "ps", "-q", "--no-trunc", "--filter", fmt.Sprintf("publish=%d", p))
		found := false
		for _, id := range strings.Fields(ids) {
			nm, _ := run(5*time.Second, "docker", "inspect", "-f", "{{.Name}}", id)
			exp = append(exp, portTarget{kind: kindContainer, engine: "docker", container: id, name: orDefault(strings.TrimPrefix(nm, "/"), "container"), pids: t.pids})
			found = true
		}
		if !found {
			t.kind, t.why = kindUnknown, "no running docker container publishes this port"
			exp = append(exp, t)
		}
	}
	s.targets = mergeTargets(exp)
	// the panel in this process always knows its own port (even when ss
	// cannot show processes)
	if selfRelease != nil && selfPanelPort == p {
		has := false
		for _, t := range s.targets {
			has = has || t.kind == kindSelf
		}
		if !has {
			s.targets = append([]portTarget{{kind: kindSelf, name: "sixray", pids: []int{os.Getpid()}}}, s.targets...)
		}
	}
	return s
}

// unitOfPid asks systemd which unit a pid belongs to ("" if none).
func unitOfPid(pid int) string {
	out, _ := run(5*time.Second, "systemctl", "status", "--no-pager", "-n0", strconv.Itoa(pid))
	first := strings.SplitN(out, "\n", 2)[0]
	for _, f := range strings.Fields(first) {
		if strings.HasSuffix(f, ".service") || strings.HasSuffix(f, ".scope") {
			return f
		}
	}
	return ""
}

// ---------- SixRay's own panel listener ----------

// selfRelease is set by the panel (sixray serve): it closes the panel's
// listener when the panel holds port and returns how to open it again.
var selfRelease func(port int) (restore func() error, ok bool)

// selfPanelPort: the port of the panel running in this process (0: none).
var selfPanelPort int

// releasableListener lets the panel give its port away for the ACME check.
type releasableListener struct {
	mu       sync.Mutex
	network  string
	addr     string
	port     int
	ln       net.Listener
	released bool
	back     chan struct{}
	timer    *time.Timer
}

func newReleasableListener(port int) (*releasableListener, error) {
	r := &releasableListener{network: "tcp", addr: fmt.Sprintf(":%d", port), port: port}
	ln, err := net.Listen(r.network, r.addr)
	if err != nil {
		return nil, err
	}
	r.ln = ln
	return r, nil
}

// serve runs f on the listener and again on the new one after a release.
func (r *releasableListener) serve(f func(net.Listener) error) error {
	for {
		r.mu.Lock()
		ln := r.ln
		r.mu.Unlock()
		err := f(ln)
		r.mu.Lock()
		if r.released || r.ln != ln {
			ch := r.back
			r.mu.Unlock()
			if ch != nil {
				<-ch
			}
			continue
		}
		r.mu.Unlock()
		return err
	}
}

// release closes the listener; it is opened again by reacquire, at the
// latest after maxHold.
func (r *releasableListener) release(maxHold time.Duration) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.released {
		return true
	}
	r.released, r.back = true, make(chan struct{})
	_ = r.ln.Close()
	r.timer = time.AfterFunc(maxHold, func() { _ = r.reacquire() })
	return true
}

// reacquire opens the port again (retrying for up to a minute).
func (r *releasableListener) reacquire() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.released {
		return nil
	}
	if r.timer != nil {
		r.timer.Stop()
	}
	var err error
	for i := 0; i < 120; i++ {
		var ln net.Listener
		if ln, err = net.Listen(r.network, r.addr); err == nil {
			r.ln, r.released = ln, false
			close(r.back)
			return nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	// keep trying in the background: the panel must come back
	r.timer = time.AfterFunc(5*time.Second, func() { _ = r.reacquire() })
	return err
}

// installPanelRelease wires the panel listener to selfRelease and to
// SIGUSR1 (release, sent by `sixray menu`) / SIGUSR2 (open again).
func installPanelRelease(r *releasableListener) {
	selfPanelPort = r.port
	selfRelease = func(port int) (func() error, bool) {
		if port != r.port {
			return nil, false
		}
		r.release(5 * time.Minute)
		return r.reacquire, true
	}
	ch := make(chan os.Signal, 2)
	signal.Notify(ch, syscall.SIGUSR1, syscall.SIGUSR2)
	go func() {
		for s := range ch {
			if s == syscall.SIGUSR1 {
				r.release(5 * time.Minute)
			} else {
				_ = r.reacquire()
			}
		}
	}()
}

// ---------- stop, then always start again ----------

// freePortFor stops (or releases) every holder of s.port and returns the
// function that starts them all again; it is safe to call more than once
// and also runs on Ctrl-C / SIGTERM / SIGHUP while the port is held free.
func freePortFor(s portScan, logf func(string, ...any)) (restore func(), err error) {
	type undo struct {
		desc  string
		start func() error
		check func() error
	}
	done := []undo{}
	t0 := time.Now()
	var once sync.Once
	sigCh := make(chan os.Signal, 1)
	stopSig := make(chan struct{})
	restore = func() {
		once.Do(func() {
			signal.Stop(sigCh)
			close(stopSig)
			for i := len(done) - 1; i >= 0; i-- {
				u := done[i]
				logf("Starting %s again ...", u.desc)
				e := u.start()
				if e != nil {
					time.Sleep(3 * time.Second)
					e = u.start()
				}
				if e == nil {
					e = u.check()
				}
				if e != nil {
					logf("WARNING: %s is NOT running again: %v", u.desc, e)
				} else {
					logf("%s is running again (confirmed active)", u.desc)
				}
			}
			if len(done) > 0 {
				logf("Port %d was free for %s", s.port, time.Since(t0).Round(time.Second))
			}
		})
	}
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	go func() {
		select {
		case sg := <-sigCh:
			logf("Interrupted (%v): starting everything again first", sg)
			restore()
			os.Exit(130)
		case <-stopSig:
		}
	}()
	fail := func(e error) (func(), error) {
		restore()
		return func() {}, e
	}
	for _, t := range s.targets {
		t := t
		switch t.kind {
		case kindUnit:
			logf("Stopping %s ...", t.describe())
			if out, e := run(60*time.Second, "systemctl", "stop", t.unit); e != nil {
				_, _ = run(60*time.Second, "systemctl", "start", t.unit)
				return fail(fmt.Errorf("could not stop %s: %s", t.unit, lastLines(out, 2)))
			}
			logf("%s stopped", t.unit)
			done = append(done, undo{t.unit, func() error {
				out, e := run(60*time.Second, "systemctl", "start", t.unit)
				if e != nil {
					return fmt.Errorf("%v %s (run: systemctl start %s)", e, lastLines(out, 2), t.unit)
				}
				return nil
			}, func() error { return waitUnitActive(t.unit) }})
		case kindContainer:
			eng := orDefault(t.engine, "docker")
			logf("Stopping %s ...", t.describe())
			if out, e := run(60*time.Second, eng, "stop", "-t", "10", t.container); e != nil {
				return fail(fmt.Errorf("could not stop container %s: %s", shortID(t.container), lastLines(out, 2)))
			}
			logf("container %s stopped", shortID(t.container))
			done = append(done, undo{eng + " container " + t.name + " (" + shortID(t.container) + ")", func() error {
				out, e := run(60*time.Second, eng, "start", t.container)
				if e != nil {
					return fmt.Errorf("%v %s (run: %s start %s)", e, lastLines(out, 2), eng, t.container)
				}
				return nil
			}, func() error { return waitContainerRunning(eng, t.container) }})
		case kindSelf:
			logf("SixRay releases its own listener on port %d", s.port)
			if selfRelease == nil {
				return fail(fmt.Errorf("this SixRay process cannot release port %d", s.port))
			}
			reopen, ok := selfRelease(s.port)
			if !ok {
				return fail(fmt.Errorf("this SixRay process cannot release port %d", s.port))
			}
			done = append(done, undo{"SixRay panel listener", reopen, func() error { return waitPortBusy(s.port) }})
		case kindPanel:
			pid := firstPid(t.pids)
			logf("Asking the SixRay panel (pid %d) to release port %d ...", pid, s.port)
			if e := syscall.Kill(pid, syscall.SIGUSR1); e != nil {
				return fail(fmt.Errorf("could not signal the panel: %v", e))
			}
			done = append(done, undo{"SixRay panel listener", func() error { return syscall.Kill(pid, syscall.SIGUSR2) }, func() error { return waitPortBusy(s.port) }})
		default:
			return fail(fmt.Errorf("%s cannot be stopped: %s", t.describe(), t.why))
		}
	}
	for i := 0; i < 80 && !tcpFree(s.port); i++ {
		time.Sleep(250 * time.Millisecond)
	}
	if !tcpFree(s.port) {
		return fail(fmt.Errorf("port %d is still busy after stopping (now %s)", s.port, scanPort(s.port).describe()))
	}
	logf("Port %d is free now", s.port)
	return restore, nil
}

func waitUnitActive(unit string) error {
	st := ""
	for i := 0; i < 30; i++ {
		st, _ = run(5*time.Second, "systemctl", "is-active", unit)
		if st == "active" {
			return nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	return fmt.Errorf("systemctl is-active %s says %q (see: journalctl -u %s -n 30)", unit, st, unit)
}

func waitContainerRunning(eng, id string) error {
	st := ""
	for i := 0; i < 30; i++ {
		st, _ = run(5*time.Second, eng, "inspect", "-f", "{{.State.Running}}", id)
		if st == "true" {
			return nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	return fmt.Errorf("container %s is not running (%s)", shortID(id), st)
}

func waitPortBusy(p int) error {
	for i := 0; i < 40; i++ {
		if !tcpFree(p) {
			return nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	return fmt.Errorf("port %d is not in use again", p)
}
