package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// F1: installer_url shell injection via tampered remote catalog.
func TestCatalogInstallerURLShellInjectionRejected(t *testing.T) {
	base := `{"schema_version":1,"updated_at":"2026-12-28","entries":[{
		"id":"x","name":"X","category":"系统工具","description":"d","method":"script-link",
		"url":"https://example.com","architectures":["mipsel-3.4"],
		"installer_url":%s}]}`
	bad := []string{
		"https://example.com/install.sh; rm -rf /",
		"https://example.com/install.sh && evil",
		"https://example.com/$(evil).sh",
		"https://example.com/`evil`.sh",
		"https://example.com/install.sh|evil",
		"https://example.com/it's.sh",
		`https://example.com/"evil".sh`,
		"https://example.com/install.sh\\evil",
		"https://example.com/install.sh\nevil",
		"https://example.com/install.sh evil",
		"https://example.com/install.sh\t",
	}
	for _, u := range bad {
		enc, _ := json.Marshal(u)
		if _, err := parseCatalog([]byte(fmt.Sprintf(base, enc))); err == nil {
			t.Errorf("installer_url injection accepted: %q", u)
		}
	}
	// All 9 embedded installer URLs must still pass.
	cat, err := parseCatalog(embeddedCatalog)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range cat.Entries {
		if e.InstallerURL != "" {
			n++
		}
	}
	if n != 9 {
		t.Fatalf("embedded installer_url count = %d, want 9", n)
	}
}

// F1: control characters (newline) in name/description would break out of
// the fillComment shell comment.
func TestCatalogTextControlCharsRejected(t *testing.T) {
	mk := func(name, desc string) string {
		n, _ := json.Marshal(name)
		d, _ := json.Marshal(desc)
		return fmt.Sprintf(`{"schema_version":1,"updated_at":"x","entries":[{
			"id":"x","name":%s,"category":"系统工具","description":%s,"method":"feed",
			"packages":["htop"],"architectures":["mipsel-3.4"]}]}`, n, d)
	}
	for _, doc := range []string{
		mk("X\nrm -rf / #", "d"),
		mk("X", "d\nevil"),
		mk("X\r evil", "d"),
		mk("X\x07", "d"),
	} {
		if _, err := parseCatalog([]byte(doc)); err == nil {
			t.Errorf("control-char catalog accepted: %q", doc)
		}
	}
	if _, err := parseCatalog([]byte(mk("Normal 名称", "desc"))); err != nil {
		t.Errorf("normal catalog rejected: %v", err)
	}
	// Localized object form with newline in en variant.
	doc := `{"schema_version":1,"updated_at":"x","entries":[{
		"id":"x","name":{"zh":"X","en":"X\nevil","ru":"X"},"category":"系统工具",
		"description":"d","method":"feed","packages":["htop"],
		"architectures":["mipsel-3.4"]}]}`
	if _, err := parseCatalog([]byte(doc)); err == nil {
		t.Error("localized newline name accepted")
	}
	// Homepage newline (fillComment second line) rejected too.
	doc = `{"schema_version":1,"updated_at":"x","entries":[{
		"id":"x","name":"X","category":"系统工具","description":"d","method":"feed",
		"packages":["htop"],"architectures":["mipsel-3.4"],
		"homepage":"https://example.com\nevil"}]}`
	if _, err := parseCatalog([]byte(doc)); err == nil {
		t.Error("homepage newline accepted")
	}
}

// F2: close() must not block on an open CONNECT tunnel.
func TestEgressProxyCloseWithOpenTunnel(t *testing.T) {
	target, closeTarget := startEchoTarget(t)
	defer closeTarget()
	proxy, err := startEgressProxy(directDial, func(string, ...any) {})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("tcp", proxy.ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	auth := "Basic " + b64("opkg-via:"+proxy.token)
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: %s\r\n\r\n", target, target, auth)
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("CONNECT: got %d", resp.StatusCode)
	}
	// Tunnel stays open and idle; close must cut it, not wait 10 minutes.
	start := time.Now()
	done := make(chan struct{})
	go func() { proxy.close(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("proxy.close() blocked >3s with open tunnel")
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("close took %v", elapsed)
	}
	// Idempotent second close.
	proxy.close()
}

// F3: a multi-megabyte single output line must be drained (truncated in
// log), not silently stop the reader and block the command on the pipe.
func TestRunStreamingCommandVeryLongLine(t *testing.T) {
	task := &Task{}
	start := time.Now()
	err := runStreamingCommand(context.Background(), task, nil, 20*time.Second,
		"/bin/sh", "-c", "head -c 3000000 /dev/zero | tr '\\0' 'x'; echo; echo AFTER_LONG_LINE")
	if err != nil {
		t.Fatalf("long-line command failed: %v", err)
	}
	if time.Since(start) > 15*time.Second {
		t.Fatalf("long-line command took %v (pipe blocked?)", time.Since(start))
	}
	task.mu.Lock()
	joined := strings.Join(task.lines, "\n")
	task.mu.Unlock()
	if !strings.Contains(joined, "AFTER_LONG_LINE") {
		t.Error("line after very long line not logged")
	}
	if !strings.Contains(joined, "[truncated") {
		t.Error("truncation marker not logged")
	}
}

// F4: proxy credentials must not appear in describe()/snapshot.
func TestDescribeMasksProxyPassword(t *testing.T) {
	spec := EgressSpec{Mode: "proxy", Proxy: "socks5://alice:s3cr3t-pass@127.0.0.1:1080"}
	d := spec.describe()
	if strings.Contains(d, "s3cr3t-pass") || strings.Contains(d, "alice") {
		t.Errorf("describe leaks credentials: %q", d)
	}
	if !strings.Contains(d, "socks5://") || !strings.Contains(d, "127.0.0.1:1080") {
		t.Errorf("describe lost scheme/host/port: %q", d)
	}
	task := &Task{Egress: spec}
	snap, _ := task.snapshot(0)
	enc, _ := json.Marshal(snap)
	if strings.Contains(string(enc), "s3cr3t-pass") {
		t.Errorf("task snapshot leaks proxy password: %s", enc)
	}
	// No userinfo: unchanged. Invalid with @: still masked.
	if got := maskProxyURL("http://127.0.0.1:8080"); got != "http://127.0.0.1:8080" {
		t.Errorf("mask changed credential-free URL: %q", got)
	}
	if got := maskProxyURL("socks5://bob:pw@host"); strings.Contains(got, "pw") {
		t.Errorf("mask failed: %q", got)
	}
	// normalize() error must not echo the password either.
	bad := EgressSpec{Mode: "proxy", Proxy: "socks5://alice:s3cr3t-pass@127.0.0.1"}
	if err := bad.normalize(); err == nil || strings.Contains(err.Error(), "s3cr3t-pass") {
		t.Errorf("normalize error leaks password: %v", err)
	}
}
