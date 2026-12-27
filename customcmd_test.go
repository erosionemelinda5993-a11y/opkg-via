package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func startEchoTarget(t *testing.T) (addr string, closeFn func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	return ln.Addr().String(), func() { ln.Close() }
}

func startHTTPtarget(t *testing.T) (addr string, closeFn func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Proxy-Authorization") != "" {
			t.Error("Proxy-Authorization leaked to origin")
		}
		fmt.Fprintf(w, "hello %s", r.URL.Path)
	})}
	go func() { _ = srv.Serve(ln) }()
	return ln.Addr().String(), func() { srv.Close() }
}

func directDial(ctx context.Context, addr string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "tcp", addr)
}

func TestEgressProxyConnectAndAuth(t *testing.T) {
	target, closeTarget := startEchoTarget(t)
	defer closeTarget()
	proxy, err := startEgressProxy(directDial, func(string, ...any) {})
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.close()
	proxyAddr := proxy.ln.Addr().String()

	// Without token: 407.
	conn, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("unauthenticated CONNECT: got %d, want 407", resp.StatusCode)
	}
	conn.Close()

	// With token via proxy URL (as curl would): tunnel works.
	pu, _ := url.Parse(proxy.url())
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu)}}
	// CONNECT path is exercised by https; use raw dial through proxy instead
	// for the echo target to keep the test TLS-free.
	_ = client
	conn, err = net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	auth := "Basic " + b64("opkg-via:"+proxy.token)
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: %s\r\n\r\n", target, target, auth)
	br := bufio.NewReader(conn)
	resp, err = http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("authenticated CONNECT: got %d, want 200", resp.StatusCode)
	}
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(br, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "ping" {
		t.Fatalf("echo through tunnel: got %q", buf)
	}
}

func TestEgressProxyHTTPForward(t *testing.T) {
	target, closeTarget := startHTTPtarget(t)
	defer closeTarget()
	proxy, err := startEgressProxy(directDial, func(string, ...any) {})
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.close()
	pu, _ := url.Parse(proxy.url())
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu)}}
	resp, err := client.Get("http://" + target + "/path?x=1")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "hello /path" {
		t.Fatalf("forwarded body: got %q", body)
	}
}

func b64(s string) string {
	const enc = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	var out strings.Builder
	for i := 0; i < len(s); i += 3 {
		var v uint32
		n := 0
		for j := 0; j < 3 && i+j < len(s); j++ {
			v = v<<8 | uint32(s[i+j])
			n++
		}
		v <<= uint(8 * (3 - n))
		for j := 0; j < 4; j++ {
			if j < n+1 {
				out.WriteByte(enc[(v>>uint(18-6*j))&63])
			} else {
				out.WriteByte('=')
			}
		}
	}
	return out.String()
}

func TestBuildCommandEnv(t *testing.T) {
	spec := EgressSpec{Mode: "iface", Iface: "nwg1"}
	env := buildCommandEnv("/tmp/sess", spec, "http://opkg-via:tok@127.0.0.1:1234")
	joined := strings.Join(env, "\n")
	for _, want := range []string{
		"http_proxy=http://opkg-via:tok@127.0.0.1:1234",
		"HTTPS_PROXY=http://opkg-via:tok@127.0.0.1:1234",
		"all_proxy=http://opkg-via:tok@127.0.0.1:1234",
		"no_proxy=localhost,127.0.0.1",
		"PATH=/tmp/sess:",
		"OPKG_VIA_MODE=iface",
		"OPKG_VIA_IFACE=nwg1",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("env missing %q", want)
		}
	}
	// Default egress: no proxy vars injected.
	env = buildCommandEnv("/tmp/sess", EgressSpec{Mode: "default"}, "")
	for _, kv := range env {
		key := strings.ToLower(strings.SplitN(kv, "=", 2)[0])
		switch key {
		case "http_proxy", "https_proxy", "ftp_proxy", "all_proxy", "no_proxy":
			t.Errorf("default env should have no proxy vars, got %q", kv)
		}
	}
	// Proxy mode: socks5 -> socks5h for remote DNS.
	if got := proxyEnvURL(EgressSpec{Mode: "proxy", Proxy: "socks5://127.0.0.1:1080"}); got != "socks5h://127.0.0.1:1080" {
		t.Errorf("proxyEnvURL socks: got %q", got)
	}
	if got := proxyEnvURL(EgressSpec{Mode: "proxy", Proxy: "http://127.0.0.1:1080"}); got != "http://127.0.0.1:1080" {
		t.Errorf("proxyEnvURL http: got %q", got)
	}
}

func TestValidateCustomCommand(t *testing.T) {
	if err := validateCustomCommand("  \n "); err == nil {
		t.Error("empty command accepted")
	}
	if err := validateCustomCommand(strings.Repeat("x", maxCommandBytes+1)); err == nil {
		t.Error("oversized command accepted")
	}
	if err := validateCustomCommand("echo hi"); err != nil {
		t.Errorf("valid command rejected: %v", err)
	}
}

func TestRunStreamingCommandExitAndCancel(t *testing.T) {
	task := &Task{}
	if err := runStreamingCommand(context.Background(), task, nil, 10*time.Second,
		"/bin/sh", "-c", "echo out; exit 3"); err == nil || !strings.Contains(err.Error(), "3") {
		t.Fatalf("exit code error: %v", err)
	}
	task2 := &Task{}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(200 * time.Millisecond)
		cancel()
	}()
	start := time.Now()
	err := runStreamingCommand(ctx, task2, nil, time.Minute, "/bin/sh", "-c", "sleep 30")
	if err == nil {
		t.Fatal("cancelled command returned nil")
	}
	if time.Since(start) > 10*time.Second {
		t.Fatalf("cancel took too long: %v", time.Since(start))
	}
}

func TestRunStreamingCommandTimeout(t *testing.T) {
	task := &Task{}
	start := time.Now()
	err := runStreamingCommand(context.Background(), task, nil, 300*time.Millisecond,
		"/bin/sh", "-c", "sleep 30")
	if err == nil {
		t.Fatal("timed-out command returned nil")
	}
	if time.Since(start) > 10*time.Second {
		t.Fatalf("timeout took too long: %v", time.Since(start))
	}
}

func TestCatalogInstallerURLValidation(t *testing.T) {
	base := `{"schema_version":1,"updated_at":"2026-12-27","entries":[{
		"id":"x","name":"X","category":"系统工具","description":"d","method":"script-link",
		"url":"https://example.com","architectures":["mipsel-3.4"],
		"installer_url":"%s"}]}`
	if _, err := parseCatalog([]byte(fmt.Sprintf(base, "https://example.com/install.sh"))); err != nil {
		t.Errorf("https installer rejected: %v", err)
	}
	if _, err := parseCatalog([]byte(fmt.Sprintf(base, "http://example.com/install.sh"))); err == nil {
		t.Error("http installer accepted")
	}
	if _, err := parseCatalog([]byte(fmt.Sprintf(base, "https://example.com/{evil}.sh"))); err == nil {
		t.Error("bad placeholder installer accepted")
	}
}
