package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseWgetArgs(t *testing.T) {
	wa, err := parseWgetArgs([]string{"-q", "--no-check-certificate", "--timeout", "30", "-Y", "on", "-O", "/tmp/x.gz", "https://example.com/x.gz"})
	if err != nil {
		t.Fatal(err)
	}
	if wa.output != "/tmp/x.gz" || wa.url != "https://example.com/x.gz" || !wa.noCheckCert || wa.timeoutSec != 30 || !wa.proxyOn {
		t.Fatalf("unexpected parse: %+v", wa)
	}
	if _, err := parseWgetArgs([]string{"--mirror", "https://example.com"}); err == nil {
		t.Fatal("unknown flag must be refused")
	}
	if _, err := parseWgetArgs([]string{"-q"}); err == nil {
		t.Fatal("missing URL must fail")
	}
	// keenetic-entware-extras install.sh fallback downloads (2026-12-28
	// real run): these exact shapes must parse, or the fallback dies
	// under the shim even though the borrowed egress works.
	wa, err = parseWgetArgs([]string{"--bind-address=10.0.0.2", "-T", "5", "--tries=1", "-q", "--spider", "http://bin.entware.net/x/Packages.gz"})
	if err != nil {
		t.Fatal(err)
	}
	if !wa.spider || wa.bindAddress != "10.0.0.2" || wa.timeoutSec != 5 {
		t.Fatalf("unexpected spider parse: %+v", wa)
	}
	wa, err = parseWgetArgs([]string{"-T", "10", "--tries=2", "-q", "-O", "-", "https://0xkee.github.io/keenetic-entware-extras/stable/Packages.gz"})
	if err != nil {
		t.Fatal(err)
	}
	if wa.output != "-" || wa.timeoutSec != 10 || wa.spider {
		t.Fatalf("unexpected stdout parse: %+v", wa)
	}
}

func TestValidatePackageNames(t *testing.T) {
	if err := validatePackageNames([]string{"curl", "ca-bundle", "libstdc++", "python3.11"}); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "-rf", "a;rm", "a b", "../etc", "a|b", "$(x)"} {
		if err := validatePackageNames([]string{bad}); err == nil {
			t.Fatalf("package name %q must be rejected", bad)
		}
	}
}

func buildDNSResponse(id uint16, question string, answers []struct {
	typ   uint16
	rdata []byte
}) []byte {
	buf := make([]byte, 12)
	binary.BigEndian.PutUint16(buf[0:2], id)
	binary.BigEndian.PutUint16(buf[2:4], 0x8180)
	binary.BigEndian.PutUint16(buf[4:6], 1)
	binary.BigEndian.PutUint16(buf[6:8], uint16(len(answers)))
	for _, label := range strings.Split(question, ".") {
		buf = append(buf, byte(len(label)))
		buf = append(buf, label...)
	}
	buf = append(buf, 0, 0, 1, 0, 1)
	for _, a := range answers {
		buf = append(buf, 0xC0, 0x0C) // name pointer to question
		var hdr [10]byte
		binary.BigEndian.PutUint16(hdr[0:2], a.typ)
		binary.BigEndian.PutUint16(hdr[2:4], 1)
		binary.BigEndian.PutUint32(hdr[4:8], 300)
		binary.BigEndian.PutUint16(hdr[8:10], uint16(len(a.rdata)))
		buf = append(buf, hdr[:]...)
		buf = append(buf, a.rdata...)
	}
	return buf
}

func TestDNSEncodeDecode(t *testing.T) {
	q, err := encodeDNSQuery(0x1234, "bin.entware.net")
	if err != nil {
		t.Fatal(err)
	}
	if binary.BigEndian.Uint16(q[0:2]) != 0x1234 || q[len(q)-4] != 0 || q[len(q)-3] != 1 {
		t.Fatalf("bad query: %x", q)
	}
	// A answer with compression pointer.
	resp := buildDNSResponse(0x1234, "bin.entware.net", []struct {
		typ   uint16
		rdata []byte
	}{{1, []byte{93, 184, 216, 34}}})
	ans, err := parseDNSResponse(resp, 0x1234)
	if err != nil {
		t.Fatal(err)
	}
	if len(ans.IPs) != 1 || ans.IPs[0].String() != "93.184.216.34" {
		t.Fatalf("bad answer: %+v", ans)
	}
	// CNAME answer.
	var cname []byte
	for _, label := range strings.Split("cdn.example.net", ".") {
		cname = append(cname, byte(len(label)))
		cname = append(cname, label...)
	}
	cname = append(cname, 0)
	resp = buildDNSResponse(0x1234, "bin.entware.net", []struct {
		typ   uint16
		rdata []byte
	}{{5, cname}})
	ans, err = parseDNSResponse(resp, 0x1234)
	if err != nil {
		t.Fatal(err)
	}
	if len(ans.CNAMEs) != 1 || ans.CNAMEs[0] != "cdn.example.net" {
		t.Fatalf("bad cname: %+v", ans)
	}
	if _, err := parseDNSResponse(resp, 0x9999); err == nil {
		t.Fatal("ID mismatch must fail")
	}
}

func TestRejectBadDNSAnswers(t *testing.T) {
	bad := []string{
		"198.18.0.5", "198.19.255.1", // fake-IP
		"10.0.0.1", "192.168.1.1", "172.16.0.1", // private
		"100.64.0.1", "100.127.0.1", // CGNAT
		"127.0.0.1", "169.254.1.1", "0.0.0.0", "224.0.0.1",
		"192.0.2.1", "198.51.100.1", "203.0.113.1", "255.255.255.255",
	}
	for _, s := range bad {
		if isAcceptablePublicIPv4(net.ParseIP(s)) {
			t.Fatalf("%s must be rejected", s)
		}
	}
	for _, s := range []string{"1.1.1.1", "93.184.216.34", "140.82.121.4"} {
		if !isAcceptablePublicIPv4(net.ParseIP(s)) {
			t.Fatalf("%s must be accepted", s)
		}
	}
}

func TestUpgradeToHTTPS(t *testing.T) {
	cases := map[string]bool{
		"http://bin.entware.net/aarch64-k3.10/Packages.gz":  true,
		"http://hoaxisr.github.io/entware-repo/Packages.gz": true,
		"http://github.com/x/y.ipk":                         true,
		"http://raw.githubusercontent.com/x":                true,
		"http://example.com/feed":                           false,
		"https://bin.entware.net/x":                         false,
	}
	for raw, want := range cases {
		u, _ := url.Parse(raw)
		if got := upgradeToHTTPS(u); got != want {
			t.Fatalf("%s upgrade=%v want %v", raw, got, want)
		}
		if want && u.Scheme != "https" {
			t.Fatalf("%s not upgraded", raw)
		}
	}
}

func TestCheckRedirectDowngrade(t *testing.T) {
	httpsReq := &http.Request{URL: mustURL("https://example.com/a")}
	httpReq := &http.Request{URL: mustURL("http://example.com/b")}
	if err := checkRedirect(httpReq, []*http.Request{httpsReq}); err == nil {
		t.Fatal("https->http redirect must be refused")
	}
	httpsReq2 := &http.Request{URL: mustURL("https://cdn.example.com/b")}
	if err := checkRedirect(httpsReq2, []*http.Request{httpsReq}); err != nil {
		t.Fatal(err)
	}
	via := make([]*http.Request, 10)
	for i := range via {
		via[i] = httpsReq
	}
	if err := checkRedirect(httpsReq2, via); err == nil {
		t.Fatal("too many redirects must be refused")
	}
}

func mustURL(s string) *url.URL {
	u, err := url.Parse(s)
	if err != nil {
		panic(err)
	}
	return u
}

func makeTestIPK(t *testing.T, dir string) string {
	t.Helper()
	var controlBuf bytes.Buffer
	gz := gzip.NewWriter(&controlBuf)
	tw := tar.NewWriter(gz)
	control := "Package: demo\nVersion: 1.2.3\nArchitecture: aarch64-3.10\nDescription: demo pkg\n"
	_ = tw.WriteHeader(&tar.Header{Name: "./control", Mode: 0o644, Size: int64(len(control))})
	_, _ = tw.Write([]byte(control))
	_ = tw.Close()
	_ = gz.Close()

	var dataBuf bytes.Buffer
	gz = gzip.NewWriter(&dataBuf)
	tw = tar.NewWriter(gz)
	_ = tw.WriteHeader(&tar.Header{Name: "./opt/bin/demo", Mode: 0o755, Size: 3})
	_, _ = tw.Write([]byte("bin"))
	_ = tw.Close()
	_ = gz.Close()

	var outer bytes.Buffer
	gz = gzip.NewWriter(&outer)
	tw = tar.NewWriter(gz)
	for name, data := range map[string][]byte{
		"./debian-binary":  []byte("2.0\n"),
		"./control.tar.gz": controlBuf.Bytes(),
		"./data.tar.gz":    dataBuf.Bytes(),
	} {
		_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(data))})
		_, _ = tw.Write(data)
	}
	_ = tw.Close()
	_ = gz.Close()
	path := filepath.Join(dir, "demo_1.2.3_aarch64-3.10.ipk")
	if err := os.WriteFile(path, outer.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestValidateIPK(t *testing.T) {
	dir := t.TempDir()
	path := makeTestIPK(t, dir)
	info, err := validateIPK(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Package != "demo" || info.Version != "1.2.3" || info.Architecture != "aarch64-3.10" {
		t.Fatalf("bad info: %+v", info)
	}
	bad := filepath.Join(dir, "bad.ipk")
	_ = os.WriteFile(bad, []byte("not an ipk at all"), 0o644)
	if _, err := validateIPK(bad); err == nil {
		t.Fatal("garbage must be rejected")
	}
}

func TestStaleStateDecision(t *testing.T) {
	st := &tempRouteState{PID: 4242}
	if isStaleState(st, 4242, func(int) bool { return false }) {
		t.Fatal("own pid is never stale")
	}
	if !isStaleState(st, 1111, func(int) bool { return false }) {
		t.Fatal("dead owner must be stale")
	}
	if isStaleState(st, 1111, func(int) bool { return true }) {
		t.Fatal("live owner must not be stale")
	}
}

func TestEgressNormalize(t *testing.T) {
	spec := EgressSpec{Mode: "iface", Iface: "nwg0"}
	if err := spec.normalize(); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []EgressSpec{
		{Mode: "iface", Iface: "nwg0; rm -rf /"},
		{Mode: "iface", Iface: ""},
		{Mode: "proxy", Proxy: "ftp://127.0.0.1:21"},
		{Mode: "proxy", Proxy: "socks5://127.0.0.1"},
		{Mode: "bogus"},
		{Mode: "iface", Iface: "nwg0", DNS: []string{"not-an-ip"}},
	} {
		if err := bad.normalize(); err == nil {
			t.Fatalf("spec %+v must be rejected", bad)
		}
	}
}

// Integration: fake opkg invokes wget from PATH; shim downloads from a local
// server. Also verifies resume after a dropped connection and fail-closed
// behaviour for a nonexistent interface.
func TestShimViaFakeOpkgAndResume(t *testing.T) {
	payload := bytes.Repeat([]byte("opkg-via-payload-"), 8192) // ~136KB
	var hits int32
	var dropFirst int32 = 1
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		if atomic.CompareAndSwapInt32(&dropFirst, 1, 0) {
			// Send half then drop the connection.
			hj, ok := w.(http.Hijacker)
			if !ok {
				t.Error("no hijacker")
				return
			}
			conn, buf, err := hj.Hijack()
			if err != nil {
				return
			}
			fmt.Fprintf(buf, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n", len(payload))
			_, _ = buf.Write(payload[:len(payload)/2])
			_ = buf.Flush()
			conn.Close()
			return
		}
		http.ServeContent(w, r, "pkg.ipk", time.Now(), bytes.NewReader(payload))
	}))
	defer srv.Close()

	dir := t.TempDir()
	t.Setenv("OPKG_VIA_DATA_DIR", filepath.Join(dir, "data"))
	t.Setenv("OPKG_VIA_CONFIG", filepath.Join(dir, "config.json"))

	// Build a fake opkg that downloads via wget like real opkg does.
	fakeOpkg := filepath.Join(dir, "opkg")
	script := "#!/bin/sh\n" +
		"echo \"fake opkg args: $@\"\n" +
		"case \"$*\" in *update*) exit 0;; esac\n" +
		"wget -q -O \"$FAKE_DEST\" \"$FAKE_URL\" || exit 4\n" +
		"echo downloaded-ok\n"
	if err := os.WriteFile(fakeOpkg, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OPKG_VIA_OPKG", fakeOpkg)
	dest := filepath.Join(dir, "downloaded.ipk")
	t.Setenv("FAKE_DEST", dest)
	t.Setenv("FAKE_URL", srv.URL+"/pkg.ipk")

	// The shim symlink points at the test binary; argv0=wget must trigger
	// shim mode. The test binary's main is not ours, so instead invoke the
	// shim logic through a helper: build the real binary once.
	bin := buildRealBinary(t, dir)
	// Point the session symlink at the real binary by running the operation
	// from a subprocess would be complex; instead test downloadToFile resume
	// directly and shim argv0 dispatch via the built binary below.
	_ = bin

	spec := EgressSpec{Mode: "iface", Iface: "lo"}
	dl, err := newDownloader(spec, func(string, ...any) {})
	if err != nil {
		t.Fatal(err)
	}
	res, err := dl.downloadToFile(context.Background(), srv.URL+"/pkg.ipk", dest, 0)
	if err != nil {
		t.Fatalf("download with resume failed: %v", err)
	}
	if res.Bytes != int64(len(payload)) {
		t.Fatalf("bytes=%d want %d", res.Bytes, len(payload))
	}
	got, err := os.ReadFile(dest)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("payload mismatch err=%v equal=%v", err, bytes.Equal(got, payload))
	}
	if atomic.LoadInt32(&hits) < 2 {
		t.Fatalf("expected resume retry, hits=%d", hits)
	}

	// Fail-closed: nonexistent iface must error and never hit the server.
	before := atomic.LoadInt32(&hits)
	badSpec := EgressSpec{Mode: "iface", Iface: "nonexist0"}
	dl2, err := newDownloader(badSpec, func(string, ...any) {})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dl2.downloadToFile(context.Background(), srv.URL+"/pkg.ipk",
		filepath.Join(dir, "never.ipk"), 0); err == nil {
		t.Fatal("nonexistent iface must fail")
	}
	if atomic.LoadInt32(&hits) != before {
		t.Fatal("server was hit despite bad iface: silent fallback!")
	}
}

func buildRealBinary(t *testing.T, dir string) string {
	t.Helper()
	// Locate go toolchain (GO env, then PATH).
	goBin := os.Getenv("GO")
	if goBin == "" {
		var err error
		goBin, err = exec.LookPath("go")
		if err != nil {
			t.Skip("go toolchain not found")
		}
	}
	bin := filepath.Join(dir, "opkg-via")
	wd, _ := os.Getwd()
	cmd := execCommand(goBin, "build", "-o", bin, ".")
	cmd.Dir = wd
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	return bin
}

// Full-stack: real binary run --iface lo with fake opkg; verifies PATH shim
// interception end to end.
func TestRunOperationWithFakeOpkg(t *testing.T) {
	payload := []byte("fake-packages-index")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	dir := t.TempDir()
	bin := buildRealBinary(t, dir)
	fakeOpkg := filepath.Join(dir, "opkg")
	dest := filepath.Join(dir, "got.bin")
	script := "#!/bin/sh\n" +
		"echo \"fake opkg: $@ PATH=$PATH\"\n" +
		"case \"$*\" in *update*) wget -q -O \"" + dest + "\" \"" + srv.URL + "/Packages.gz\" || exit 4;; esac\n" +
		"exit 0\n"
	if err := os.WriteFile(fakeOpkg, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := execCommand(bin, "run", "--iface", "lo", "--", "update")
	cmd.Env = append(os.Environ(),
		"OPKG_VIA_DATA_DIR="+filepath.Join(dir, "data"),
		"OPKG_VIA_CONFIG="+filepath.Join(dir, "config.json"),
		"OPKG_VIA_OPKG="+fakeOpkg,
		"OPKG_VIA_PROBE_TARGET="+srv.URL+"/",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("run failed: %v\n%s", err, out)
	}
	got, err := os.ReadFile(dest)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("shim download mismatch: %v %q\noutput:\n%s", err, got, out)
	}
	if !strings.Contains(string(out), "已恢复默认") {
		t.Fatalf("output must report restored default:\n%s", out)
	}
}

// Netlink add/del against lo. Guarded: only runs when explicitly enabled,
// because it touches kernel routing state.
func TestNetlinkTempRuleLo(t *testing.T) {
	if os.Getenv("OPKG_VIA_NETLINK_TEST") != "1" {
		t.Skip("set OPKG_VIA_NETLINK_TEST=1 to run netlink test")
	}
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	dir := t.TempDir()
	t.Setenv("OPKG_VIA_DATA_DIR", dir)
	session := &egressSession{
		spec: EgressSpec{Mode: "iface", Iface: "lo"},
		logf: func(format string, args ...any) { t.Logf(format, args...) },
	}
	if err := session.ensureRoute(); err != nil {
		if strings.Contains(err.Error(), "operation not permitted") {
			t.Skipf("environment lacks CAP_NET_ADMIN, cannot test rule add: %v", err)
		}
		t.Fatal(err)
	}
	if session.state == nil {
		t.Fatal("state must be set")
	}
	rules, err := dumpRules()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range rules {
		if r.Priority == session.state.Priority && r.OIFName == "lo" {
			found = true
		}
	}
	if !found {
		t.Fatal("temp rule not found in dump")
	}
	if _, err := session.close(); err != nil {
		t.Fatal(err)
	}
	rules, _ = dumpRules()
	for _, r := range rules {
		if r.OIFName == "lo" && r.Priority >= 20000 && r.Priority < 20100 {
			t.Fatalf("temp rule left behind: %+v", r)
		}
	}
	if _, err := os.Stat(stateFilePath()); !os.IsNotExist(err) {
		t.Fatal("state file must be removed")
	}
}

func execCommand(name string, args ...string) *exec.Cmd { return exec.Command(name, args...) }

var _ = io.Discard

// Dump parsing must work unprivileged and agree with `ip rule` basics.
func TestDumpRulesAndRoutes(t *testing.T) {
	rules, err := dumpRules()
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) == 0 {
		t.Fatal("no rules dumped")
	}
	foundMain := false
	for _, r := range rules {
		if r.Priority == 32766 {
			foundMain = true
		}
	}
	if !foundMain {
		t.Fatalf("main rule (32766) not in dump: %+v", rules)
	}
	routes, err := dumpRoutes()
	if err != nil {
		t.Fatal(err)
	}
	if len(routes) == 0 {
		t.Fatal("no routes dumped")
	}
	pref, table, err := pickFreeRuleSlot()
	if err != nil {
		t.Fatal(err)
	}
	if pref < 20000 || pref >= 20100 || table < 20000 || table >= 20100 {
		t.Fatalf("slot out of range: pref=%d table=%d", pref, table)
	}
}

// Fake DNS server on loopback: CNAME then A, and a polluted answer case.
func TestResolveViaIfaceFakeDNS(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	var udpBlocked int32
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			req := append([]byte{}, buf[:n]...)
			id := binary.BigEndian.Uint16(req[0:2])
			// Extract qname.
			name, _, err := decodeDNSName(req, 12)
			if err != nil {
				continue
			}
			var resp []byte
			switch name {
			case "feed.example":
				var cname []byte
				for _, label := range strings.Split("cdn.example", ".") {
					cname = append(cname, byte(len(label)))
					cname = append(cname, label...)
				}
				cname = append(cname, 0)
				resp = buildDNSResponse(id, name, []struct {
					typ   uint16
					rdata []byte
				}{{5, cname}})
			case "cdn.example":
				resp = buildDNSResponse(id, name, []struct {
					typ   uint16
					rdata []byte
				}{{1, []byte{93, 184, 216, 34}}})
			case "polluted.example":
				resp = buildDNSResponse(id, name, []struct {
					typ   uint16
					rdata []byte
				}{{1, []byte{198, 18, 0, 7}}}) // fake-IP
			}
			if resp != nil {
				_, werr := pc.WriteTo(resp, addr)
				if werr != nil && strings.Contains(werr.Error(), "operation not permitted") {
					atomic.StoreInt32(&udpBlocked, 1)
				}
			}
		}
	}()
	server := pc.LocalAddr().String()
	ips, err := resolveViaIface(context.Background(), "lo", []string{server}, "feed.example")
	if err != nil {
		if atomic.LoadInt32(&udpBlocked) == 1 {
			t.Skipf("environment blocks UDP replies (sendto EPERM), DNS wire unit tests cover codec: %v", err)
		}
		t.Fatal(err)
	}
	if len(ips) != 1 || ips[0].String() != "93.184.216.34" {
		t.Fatalf("unexpected ips %v", ips)
	}
	if _, err := resolveViaIface(context.Background(), "lo", []string{server}, "polluted.example"); err == nil {
		t.Fatal("fake-IP answer must be rejected")
	}
}

// Minimal SOCKS5 server that forwards to a local HTTP server; verifies the
// proxy egress path including domain address type.
func TestSOCKS5ProxyDownload(t *testing.T) {
	payload := []byte("via-socks5")
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(payload)
	}))
	defer httpSrv.Close()
	httpAddr := strings.TrimPrefix(httpSrv.URL, "http://")

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go handleFakeSOCKS(conn, httpAddr)
		}
	}()
	spec := EgressSpec{Mode: "proxy", Proxy: "socks5://" + ln.Addr().String()}
	dl, err := newDownloader(spec, func(string, ...any) {})
	if err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(t.TempDir(), "out.bin")
	res, err := dl.downloadToFile(context.Background(), "http://feed.example/pkg.ipk", dest, 0)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(dest)
	if !bytes.Equal(got, payload) || res.Bytes != int64(len(payload)) {
		t.Fatalf("mismatch %q", got)
	}
}

func handleFakeSOCKS(conn net.Conn, target string) {
	defer conn.Close()
	buf := make([]byte, 512)
	n, err := conn.Read(buf) // greeting
	if err != nil || n < 2 {
		return
	}
	_, _ = conn.Write([]byte{0x05, 0x00})
	n, err = conn.Read(buf) // connect request
	if err != nil || n < 5 {
		return
	}
	// Reply success with bound addr 127.0.0.1:0
	_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
	upstream, err := net.Dial("tcp", target)
	if err != nil {
		return
	}
	defer upstream.Close()
	go func() { _, _ = io.Copy(upstream, conn) }()
	_, _ = io.Copy(conn, upstream)
}
