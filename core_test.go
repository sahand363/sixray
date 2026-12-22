package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestXrayZipName(t *testing.T) {
	if xrayZipName("amd64") != "Xray-linux-64.zip" || xrayZipName("arm64") != "Xray-linux-arm64-v8a.zip" || xrayZipName("x") != "" {
		t.Fatal("zip names")
	}
}

func TestCheckDgstAndLocalZip(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	f, _ := zw.Create("geoip.dat")
	f.Write([]byte("geo"))
	zw.Close()
	z := buf.Bytes()
	s := sha256.Sum256(z)
	if checkDgst(z, []byte("MD5= x\nSHA2-256= "+hex.EncodeToString(s[:])+"\n")) != nil {
		t.Fatal("good dgst rejected")
	}
	if checkDgst(z, []byte("SHA2-256= 00")) == nil {
		t.Fatal("bad dgst accepted")
	}
	d := t.TempDir()
	p := filepath.Join(d, "x.zip")
	os.WriteFile(p, z, 0o644)
	os.WriteFile(p+".dgst", []byte("SHA2-256= 00"), 0o644)
	if _, err := loadXrayZipFrom(p, nil); err == nil {
		t.Fatal("mismatching local .dgst must fail")
	}
	os.Remove(p + ".dgst")
	got, err := loadXrayZipFrom(p, nil)
	if err != nil || !bytes.Equal(got, z) {
		t.Fatal(err)
	}
	if err := extractXray(z, d, runtime.GOARCH, nil); err == nil || !strings.Contains(err.Error(), "xray not found") {
		t.Fatalf("zip without xray: %v", err)
	}
}

func TestUnitIsIndependent(t *testing.T) {
	u := iranXrayUnitText("/etc/sixray", true)
	for _, bad := range []string{"/usr/local/bin/xray", "/usr/local/etc/xray", "xray.service\n"} {
		if strings.Contains(u, bad) {
			t.Fatalf("unit must not reference %s", bad)
		}
	}
	if !strings.Contains(u, "/usr/local/share/sixray/xray run -config /etc/sixray/xray/config.json") || !strings.Contains(u, "User=sixray-xray") {
		t.Fatal(u)
	}
}

// SIXRAY_NET_TEST=1: real download of the latest release for both arches.
func TestDownloadXrayNet(t *testing.T) {
	if os.Getenv("SIXRAY_NET_TEST") == "" {
		t.Skip("network test")
	}
	tag, err := latestXrayTag(os.Stdout)
	if err != nil || !strings.HasPrefix(tag, "v") {
		t.Fatal(tag, err)
	}
	for _, arch := range []string{"amd64", "arm64"} {
		z, _, err := downloadXrayZip(arch, tag, os.Stdout)
		if err != nil {
			t.Fatal(err)
		}
		d := t.TempDir()
		if err := extractXray(z, d, arch, nil); err != nil {
			t.Fatal(err)
		}
		for _, f := range []string{"xray", "geoip.dat", "geosite.dat"} {
			if _, err := os.Stat(filepath.Join(d, f)); err != nil {
				t.Fatal(err)
			}
		}
		if arch == runtime.GOARCH {
			os.WriteFile(os.Getenv("SIXRAY_NET_OUT"), mustRead(filepath.Join(d, "xray")), 0o755)
		}
	}
}

func mustRead(p string) []byte { b, _ := os.ReadFile(p); return b }
