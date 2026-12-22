package main

// SixRay's own Xray on the Iran server. It is a separate instance with its
// own binary (/usr/local/share/sixray/xray), config
// (/etc/sixray/xray/config.json), systemd unit (sixray-xray.service) and
// service user, so it coexists with any other Xray on the same server
// (xray.service, XRay One, x-ui, ...). SixRay never reads, replaces, stops or
// restarts another Xray: no systemctl call on xray.service, no kill.
// The core is downloaded in Go from the XTLS GitHub releases (SHA256 checked),
// or from a mirror / local zip (SIXRAY_XRAY_URL or --url).

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	iranXrayDir  = "/usr/local/share/sixray"
	iranXrayUnit = "sixray-xray"
	iranXrayUser = "sixray-xray"
	xrayRepo     = "XTLS/Xray-core"
)

// xrayBin is SixRay's own Xray on this server ("" when not installed).
func xrayBin() string {
	if p := os.Getenv("SIXRAY_XRAY_BIN"); p != "" {
		return p
	}
	p := filepath.Join(iranXrayDir, "xray")
	if _, err := os.Stat(p); err == nil {
		return p
	}
	return ""
}

// xrayConfigPath is SixRay's own Xray config (inside the data dir).
func xrayConfigPath(dir string) string {
	if p := os.Getenv("SIXRAY_XRAY_CONFIG"); p != "" {
		return p
	}
	return filepath.Join(dir, "xray", "config.json")
}

func xrayZipName(arch string) string {
	return map[string]string{"amd64": "Xray-linux-64.zip", "arm64": "Xray-linux-arm64-v8a.zip"}[arch]
}

// ---------- HTTP with timeouts, retries and progress ----------

func dlClient(total time.Duration, follow bool) *http.Client {
	tr := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: 15 * time.Second}).DialContext,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
	}
	c := &http.Client{Transport: tr, Timeout: total}
	if !follow {
		c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	}
	return c
}

type progressWriter struct {
	w             io.Writer
	name          string
	total, n      int64
	last          time.Time
	lastPct       int64
	start         time.Time
	headerPrinted bool
}

func (p *progressWriter) Write(b []byte) (int, error) {
	p.n += int64(len(b))
	if p.w == nil {
		return len(b), nil
	}
	now := time.Now()
	pct := int64(-1)
	if p.total > 0 {
		pct = p.n * 100 / p.total
	}
	if (pct >= 0 && pct/10 > p.lastPct/10) || now.Sub(p.last) > 5*time.Second {
		p.last, p.lastPct = now, pct
		sp := float64(p.n) / 1e6 / now.Sub(p.start).Seconds()
		if pct >= 0 {
			fmt.Fprintf(p.w, "  %s: %3d%% (%.1f / %.1f MB, %.1f MB/s)\n", p.name, pct, float64(p.n)/1e6, float64(p.total)/1e6, sp)
		} else {
			fmt.Fprintf(p.w, "  %s: %.1f MB (%.1f MB/s)\n", p.name, float64(p.n)/1e6, sp)
		}
	}
	return len(b), nil
}

// fetchURL downloads u with 3 tries. Errors always name the URL.
func fetchURL(u string, max int64, w io.Writer) ([]byte, error) {
	var lastErr error
	for try := 1; try <= 3; try++ {
		b, err := fetchOnce(u, max, w)
		if err == nil {
			return b, nil
		}
		lastErr = err
		if w != nil {
			fmt.Fprintf(w, "  try %d/3 failed: %v\n", try, err)
		}
		var he httpStatusErr
		if errors.As(err, &he) && he.code == 404 {
			break // retrying does not help
		}
		if try < 3 {
			time.Sleep(time.Duration(try*2) * time.Second)
		}
	}
	return nil, fmt.Errorf("download failed: %s: %v", u, lastErr)
}

type httpStatusErr struct {
	code   int
	status string
}

func (e httpStatusErr) Error() string { return "HTTP " + e.status }

func fetchOnce(u string, max int64, w io.Writer) ([]byte, error) {
	req, err := http.NewRequest("GET", u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "sixray/"+version)
	resp, err := dlClient(10*time.Minute, true).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, httpStatusErr{resp.StatusCode, resp.Status}
	}
	pw := &progressWriter{w: w, name: filepath.Base(req.URL.Path), total: resp.ContentLength, start: time.Now(), last: time.Now()}
	if resp.ContentLength < 1<<20 {
		pw.w = nil // no progress lines for small files
	}
	var buf bytes.Buffer
	n, err := io.Copy(io.MultiWriter(&buf, pw), io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, fmt.Errorf("reading body after %d bytes: %v", n, err)
	}
	if n > max {
		return nil, fmt.Errorf("file larger than %d bytes", max)
	}
	if resp.ContentLength > 0 && n != resp.ContentLength {
		return nil, fmt.Errorf("incomplete download (%d of %d bytes)", n, resp.ContentLength)
	}
	return buf.Bytes(), nil
}

// latestXrayTag asks the GitHub API, then falls back to the redirect of the
// releases/latest page.
func latestXrayTag(w io.Writer) (string, error) {
	api := "https://api.github.com/repos/" + xrayRepo + "/releases/latest"
	var errs []string
	for try := 1; try <= 2; try++ {
		req, _ := http.NewRequest("GET", api, nil)
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("User-Agent", "sixray/"+version)
		resp, err := dlClient(30*time.Second, true).Do(req)
		if err == nil {
			var r struct {
				Tag string `json:"tag_name"`
			}
			if resp.StatusCode == 200 && json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&r) == nil && r.Tag != "" {
				resp.Body.Close()
				return r.Tag, nil
			}
			err = fmt.Errorf("HTTP %s", resp.Status)
			resp.Body.Close()
		}
		errs = append(errs, fmt.Sprintf("%s: %v", api, err))
	}
	page := "https://github.com/" + xrayRepo + "/releases/latest"
	for try := 1; try <= 2; try++ {
		resp, err := dlClient(30*time.Second, false).Get(page)
		if err == nil {
			loc := resp.Header.Get("Location")
			resp.Body.Close()
			if i := strings.Index(loc, "/releases/tag/"); i >= 0 {
				if tag := strings.Trim(loc[i+len("/releases/tag/"):], "/"); tag != "" {
					return tag, nil
				}
			}
			err = fmt.Errorf("HTTP %s, no release tag in redirect %q", resp.Status, loc)
		}
		errs = append(errs, fmt.Sprintf("%s: %v", page, err))
	}
	if w != nil {
		fmt.Fprintln(w, "  could not read the latest Xray tag:\n   "+strings.Join(errs, "\n   "))
	}
	return "", errors.New("could not read the latest Xray release tag (" + strings.Join(errs, "; ") + ")")
}

// checkDgst verifies zip against an XTLS .dgst file (or any text with the hex sum).
func checkDgst(z, dgst []byte) error {
	s := sha256.Sum256(z)
	if !strings.Contains(strings.ToLower(string(dgst)), hex.EncodeToString(s[:])) {
		return errors.New("SHA256 mismatch: the zip does not match its .dgst file")
	}
	return nil
}

// downloadXrayZip fetches and verifies the release zip for arch. tag "" = latest.
func downloadXrayZip(arch, tag string, w io.Writer) ([]byte, string, error) {
	name := xrayZipName(arch)
	if name == "" {
		return nil, "", fmt.Errorf("unsupported architecture %q", arch)
	}
	if tag == "" {
		t, err := latestXrayTag(w)
		if err != nil {
			fmt.Fprintln(wOr(w), "  using the releases/latest/download link instead")
		}
		tag = t
	}
	base := "https://github.com/" + xrayRepo + "/releases/latest/download/"
	if tag != "" {
		base = "https://github.com/" + xrayRepo + "/releases/download/" + tag + "/"
	}
	fmt.Fprintf(wOr(w), "  Xray %s for linux/%s: %s\n", orDefault(tag, "latest"), arch, base+name)
	z, err := fetchURL(base+name, 200<<20, w)
	if err != nil {
		return nil, tag, err
	}
	dg, err := fetchURL(base+name+".dgst", 1<<16, nil)
	if err != nil {
		return nil, tag, fmt.Errorf("checksum file: %v", err)
	}
	if err := checkDgst(z, dg); err != nil {
		return nil, tag, fmt.Errorf("%s: %v", base+name, err)
	}
	fmt.Fprintln(wOr(w), "  SHA256 verified")
	return z, tag, nil
}

// loadXrayZipFrom reads a mirror URL or a local zip; verifies a .dgst next
// to it when there is one.
func loadXrayZipFrom(src string, w io.Writer) ([]byte, error) {
	var z, dg []byte
	var err error
	if strings.HasPrefix(src, "http://") || strings.HasPrefix(src, "https://") {
		fmt.Fprintln(wOr(w), "  Xray from mirror:", src)
		if z, err = fetchURL(src, 200<<20, w); err != nil {
			return nil, err
		}
		dg, _ = fetchURL(src+".dgst", 1<<16, nil)
	} else {
		p := strings.TrimPrefix(src, "file://")
		fmt.Fprintln(wOr(w), "  Xray from local file:", p)
		if z, err = os.ReadFile(p); err != nil {
			return nil, fmt.Errorf("reading %s: %v", p, err)
		}
		dg, _ = os.ReadFile(p + ".dgst")
	}
	if len(dg) > 0 {
		if err := checkDgst(z, dg); err != nil {
			return nil, fmt.Errorf("%s: %v", src, err)
		}
		fmt.Fprintln(wOr(w), "  SHA256 verified")
	} else {
		fmt.Fprintln(wOr(w), "  no .dgst next to it: checksum not verified")
	}
	return z, nil
}

func wOr(w io.Writer) io.Writer {
	if w == nil {
		return io.Discard
	}
	return w
}

// extractXray writes xray (+ geoip.dat / geosite.dat when present) from the
// zip into dst. The new binary must be for this arch and answer `version`
// before it replaces the old one. Set only to {"xray"} to skip the data files.
func extractXray(z []byte, dst, arch string, only map[string]bool) error {
	zr, err := zip.NewReader(bytes.NewReader(z), int64(len(z)))
	if err != nil {
		return fmt.Errorf("not a valid zip: %v", err)
	}
	if err := os.MkdirAll(dst, 0o755); err != nil {
		return err
	}
	files := map[string][]byte{}
	for _, f := range zr.File {
		n := filepath.Base(f.Name)
		if n != "xray" && n != "geoip.dat" && n != "geosite.dat" {
			continue
		}
		if only != nil && !only[n] {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		b, err := io.ReadAll(io.LimitReader(rc, 300<<20))
		rc.Close()
		if err != nil {
			return err
		}
		files[n] = b
	}
	xb := files["xray"]
	if xb == nil {
		return errors.New("xray not found in the zip")
	}
	tmp := filepath.Join(dst, ".xray.new")
	if err := os.WriteFile(tmp, xb, 0o755); err != nil {
		return err
	}
	if a := elfArch(tmp); a != arch {
		os.Remove(tmp)
		return fmt.Errorf("the zip holds xray for %q, this needs %s", a, arch)
	}
	if arch == runtime.GOARCH {
		if out, err := run(15*time.Second, tmp, "version"); err != nil {
			os.Remove(tmp)
			return fmt.Errorf("new xray does not run: %v %s", err, lastLines(out, 2))
		}
	}
	for n, b := range files {
		if n == "xray" {
			continue
		}
		if err := writeAtomic(filepath.Join(dst, n), b, 0o644); err != nil {
			return err
		}
	}
	return os.Rename(tmp, filepath.Join(dst, "xray"))
}

// otherXrayBins lists Xray binaries of other tools; used only as a source
// to COPY from. They are never modified, stopped or restarted.
func otherXrayBins() []string {
	c := []string{"/usr/local/bin/xray", "/usr/bin/xray", "/usr/local/x-ui/bin/xray-linux-" + runtime.GOARCH,
		"/usr/local/x-ui/bin/xray-linux-amd64", "/usr/local/x-ui/bin/xray-linux-arm64"}
	if p, err := exec.LookPath("xray"); err == nil {
		c = append([]string{p}, c...)
	}
	out, seen := []string{}, map[string]bool{}
	for _, p := range c {
		r, err := filepath.EvalSymlinks(p)
		if err != nil || seen[r] || strings.HasPrefix(r, iranXrayDir) {
			continue
		}
		seen[r] = true
		out = append(out, r)
	}
	return out
}

func copyFile(src, dst string, mode os.FileMode) error {
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return writeAtomic(dst, b, mode)
}

// copyOtherXray copies an existing Xray of this arch into SixRay's own dir.
func copyOtherXray(w io.Writer) error {
	for _, p := range otherXrayBins() {
		if elfArch(p) != runtime.GOARCH {
			continue
		}
		if _, err := run(15*time.Second, p, "version"); err != nil {
			continue
		}
		if err := os.MkdirAll(iranXrayDir, 0o755); err != nil {
			return err
		}
		if err := copyFile(p, filepath.Join(iranXrayDir, "xray"), 0o755); err != nil {
			return err
		}
		for _, d := range []string{filepath.Dir(p), "/usr/local/share/xray", "/usr/share/xray"} {
			for _, f := range []string{"geoip.dat", "geosite.dat"} {
				if _, err := os.Stat(filepath.Join(iranXrayDir, f)); err == nil {
					continue
				}
				_ = copyFile(filepath.Join(d, f), filepath.Join(iranXrayDir, f), 0o644)
			}
		}
		fmt.Fprintf(wOr(w), "  copied the existing Xray %s (%s) into %s; the original was not changed\n", xrayVersion(p), p, iranXrayDir)
		return nil
	}
	return errors.New("no usable Xray binary found on this server to copy")
}

type xrayInstallOpts struct {
	Version string // "" = latest
	URL     string // mirror URL or local zip; "" = SIXRAY_XRAY_URL or GitHub
	Keep    bool   // keep an installed core; only set up the service
}

// installOwnXray installs or updates SixRay's own Xray and (re)starts
// sixray-xray.service. Other Xray installs are never touched.
func installOwnXray(dir string, o xrayInstallOpts, w io.Writer) error {
	w = wOr(w)
	have := xrayBin() != ""
	if !(o.Keep && have) {
		src := o.URL
		if src == "" {
			src = os.Getenv("SIXRAY_XRAY_URL")
		}
		var z []byte
		var err error
		if src != "" {
			z, err = loadXrayZipFrom(src, w)
		} else {
			v := strings.TrimSpace(o.Version)
			if v != "" && !strings.HasPrefix(v, "v") {
				v = "v" + v
			}
			z, _, err = downloadXrayZip(runtime.GOARCH, v, w)
		}
		if err == nil {
			err = extractXray(z, iranXrayDir, runtime.GOARCH, nil)
		}
		if err != nil {
			fmt.Fprintln(w, "  ERROR:", err)
			if have {
				return fmt.Errorf("%v (SixRay's current Xray was kept)", err)
			}
			fmt.Fprintln(w, "  trying to copy an Xray that is already on this server")
			if cerr := copyOtherXray(w); cerr != nil {
				return fmt.Errorf("%v; fallback: %v. Use a mirror: SIXRAY_XRAY_URL=<zip url or path> sixray install-xray, or sixray install-xray --url <zip>", err, cerr)
			}
		}
	}
	fmt.Fprintln(w, "  SixRay Xray:", xrayVersion(xrayBin()), "at", xrayBin())
	if err := ensureIranXray(dir); err != nil {
		return err
	}
	if err := restartAndCheck(iranXrayUnit); err != nil {
		return err
	}
	fmt.Fprintln(w, "  "+iranXrayUnit+".service is running")
	return nil
}

// ---------- service user, permissions, unit ----------

func ensureXrayUser() (uid, gid int, ok bool) {
	if _, err := user.Lookup(iranXrayUser); err != nil {
		_, _ = run(20*time.Second, "useradd", "--system", "--no-create-home", "--home-dir", "/nonexistent",
			"--shell", "/usr/sbin/nologin", "--user-group", iranXrayUser)
	}
	u, err := user.Lookup(iranXrayUser)
	if err != nil {
		return 0, 0, false
	}
	uid, _ = strconv.Atoi(u.Uid)
	gid, _ = strconv.Atoi(u.Gid)
	return uid, gid, true
}

// xrayServiceGroup is the gid SixRay's Xray runs with (for shared certs).
func xrayServiceGroup() (int, bool) {
	g, err := user.LookupGroup(iranXrayUser)
	if err != nil {
		return 0, false
	}
	id, _ := strconv.Atoi(g.Gid)
	return id, true
}

func iranXrayUnitText(dir string, haveUser bool) string {
	runAs := ""
	if haveUser {
		runAs = "User=" + iranXrayUser + "\nGroup=" + iranXrayUser + "\n"
	}
	return `[Unit]
Description=Xray for SixRay (own instance, independent of xray.service)
After=network-online.target
Wants=network-online.target

[Service]
` + runAs + `AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
NoNewPrivileges=true
Environment=XRAY_LOCATION_ASSET=` + iranXrayDir + `
ExecStart=` + iranXrayDir + `/xray run -config ` + xrayConfigPath(dir) + `
Restart=on-failure
RestartSec=3
LimitNOFILE=1000000

[Install]
WantedBy=multi-user.target
`
}

var placeholderXrayConfig = M{
	"log":       M{"loglevel": "warning"},
	"inbounds":  []M{},
	"outbounds": []M{{"tag": "direct", "protocol": "freedom", "settings": M{}}},
}

// ensureIranXray sets up user, config dir/file permissions and the unit of
// SixRay's own Xray. Cheap and idempotent.
func ensureIranXray(dir string) error {
	if xrayBin() == "" {
		return errors.New("SixRay's own Xray is not installed (SSH menu → Update Xray core, or `sixray install-xray`)")
	}
	if os.Getenv("SIXRAY_XRAY_CONFIG") != "" {
		return nil // tests
	}
	_, gid, haveUser := ensureXrayUser()
	cfgPath := xrayConfigPath(dir)
	cdir := filepath.Dir(cfgPath)
	if err := os.MkdirAll(cdir, 0o750); err != nil {
		return err
	}
	_ = os.Chmod(dir, 0o711)
	if _, err := os.Stat(cfgPath); os.IsNotExist(err) {
		if err := writeAtomic(cfgPath, mustJSON(placeholderXrayConfig), 0o640); err != nil {
			return err
		}
	}
	if haveUser {
		_ = os.Chown(cdir, 0, gid)
		_ = os.Chown(cfgPath, 0, gid)
	}
	_ = os.Chmod(cdir, 0o750)
	_ = os.Chmod(cfgPath, 0o640)
	unitPath := "/etc/systemd/system/" + iranXrayUnit + ".service"
	want := iranXrayUnitText(dir, haveUser)
	old, _ := os.ReadFile(unitPath)
	if string(old) != want {
		if strings.Contains(string(old), "/etc/sixray-node/") {
			return errors.New(unitPath + " belongs to a SixRay node on this server; the Iran panel and a node cannot share one server")
		}
		if err := writeAtomic(unitPath, []byte(want), 0o644); err != nil {
			return err
		}
		svc("daemon-reload")
	}
	if svc("is-enabled", iranXrayUnit) != "enabled" {
		svc("enable", iranXrayUnit)
	}
	return nil
}

// removeOwnXray removes only SixRay's own Xray (unit, binary dir, user).
func removeOwnXray() {
	svc("disable", "--now", iranXrayUnit)
	unit := "/etc/systemd/system/" + iranXrayUnit + ".service"
	if b, _ := os.ReadFile(unit); !strings.Contains(string(b), "/etc/sixray-node/") {
		os.Remove(unit)
	}
	svc("daemon-reload")
	os.RemoveAll(iranXrayDir)
	if _, err := user.Lookup(iranXrayUser); err == nil {
		_, _ = run(20*time.Second, "userdel", iranXrayUser)
	}
}
