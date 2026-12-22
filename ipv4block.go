package main

// IPv6-only test mode for a node that also has IPv4: new outgoing IPv4
// connections are refused, so the node behaves like a real IPv6-only server.
// Loopback, replies on already-established flows (your own IPv4 SSH session
// and anything else that came in over IPv4) and DHCP keep working. The rules
// live in their own chain (SIXRAY_V4BLOCK), are restored at boot by
// sixray-v4block.service, and `sixray node ipv4-block off` removes all of it.
// We use REJECT rather than a silent DROP so programs fail at once, like on a
// server that simply has no IPv4 route, instead of hanging until a timeout.

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

const (
	v4Chain    = "SIXRAY_V4BLOCK"
	v4Unit     = "sixray-v4block"
	v4UnitText = `[Unit]
Description=SixRay IPv6-only test mode (blocks new outgoing IPv4)
After=network-pre.target
Before=network-online.target sixray-node.service sixray-xray.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/bin/sixray node ipv4-block apply
ExecStop=/usr/local/bin/sixray node ipv4-block clear

[Install]
WantedBy=multi-user.target
`
)

func ipt(args ...string) (string, error) {
	return run(15*time.Second, "iptables", append([]string{"-w", "5"}, args...)...)
}

func v4RulesPresent() bool {
	_, err := ipt("-C", "OUTPUT", "-j", v4Chain)
	return err == nil
}

func applyV4Rules() error {
	if _, err := exec.LookPath("iptables"); err != nil {
		return errors.New("iptables is not installed (apt install iptables)")
	}
	clearV4Rules()
	steps := [][]string{
		{"-N", v4Chain},
		{"-A", v4Chain, "-o", "lo", "-j", "RETURN"},
		{"-A", v4Chain, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "RETURN"},
		{"-A", v4Chain, "-p", "udp", "--dport", "67", "-j", "RETURN"}, // DHCP lease renewals
		{"-A", v4Chain, "-p", "tcp", "-j", "REJECT", "--reject-with", "tcp-reset"},
		{"-A", v4Chain, "-j", "REJECT", "--reject-with", "icmp-net-unreachable"},
		{"-I", "OUTPUT", "1", "-j", v4Chain},
	}
	for _, s := range steps {
		if out, err := ipt(s...); err != nil {
			clearV4Rules()
			return fmt.Errorf("iptables %s: %s", strings.Join(s, " "), out)
		}
	}
	return nil
}

func clearV4Rules() {
	for i := 0; i < 5 && v4RulesPresent(); i++ {
		_, _ = ipt("-D", "OUTPUT", "-j", v4Chain)
	}
	_, _ = ipt("-F", v4Chain)
	_, _ = ipt("-X", v4Chain)
}

// setIPv4Block turns the test mode on or off, persistently.
func setIPv4Block(on bool) error {
	if os.Getenv("SIXRAY_NODE_DIR") != "" {
		return nil // tests
	}
	if on {
		if err := applyV4Rules(); err != nil {
			return err
		}
		if err := writeAtomic("/etc/systemd/system/"+v4Unit+".service", []byte(v4UnitText), 0o644); err != nil {
			return err
		}
		svc("daemon-reload")
		svc("enable", v4Unit)
		// mark the unit as started without re-running it
		_, _ = run(20*time.Second, "systemctl", "start", v4Unit)
		return nil
	}
	if _, err := os.Stat("/etc/systemd/system/" + v4Unit + ".service"); err == nil {
		svc("disable", v4Unit)
		_, _ = run(20*time.Second, "systemctl", "stop", v4Unit)
		os.Remove("/etc/systemd/system/" + v4Unit + ".service")
		svc("daemon-reload")
	}
	clearV4Rules()
	return nil
}

func ipv4BlockCLI(args []string) {
	a := ""
	if len(args) > 0 {
		a = args[0]
	}
	switch a {
	case "on", "off":
		on := a == "on"
		if err := setIPv4Block(on); err != nil {
			fmt.Println("Failed:", err)
			os.Exit(1)
		}
		if c, err := loadNodeConf(); err == nil {
			c.IPv4Block = on
			_ = saveNodeConf(c)
		}
		if on {
			fmt.Println("IPv6-only test mode ON: new outgoing IPv4 is blocked (kept after reboot).")
			fmt.Println("Your current IPv4 SSH session keeps working. Turn off with: sixray node ipv4-block off")
		} else {
			fmt.Println("IPv6-only test mode OFF: IPv4 works normally again.")
		}
	case "apply":
		if err := applyV4Rules(); err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
	case "clear":
		clearV4Rules()
	case "status", "":
		if v4RulesPresent() {
			fmt.Println("on")
		} else {
			fmt.Println("off")
		}
	default:
		fmt.Println("usage: sixray node ipv4-block on|off|status")
	}
}
