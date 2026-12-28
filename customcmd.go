package main

import (
	"bufio"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// Custom command execution with borrowed egress.
//
// iface mode: a temporary HTTP proxy on 127.0.0.1 (random port, random
// token, task lifetime only) whose outbound dials reuse the downloader's
// bound-interface dialer (SO_BINDTODEVICE + MSS clamp + tunnel DNS with
// polluted-answer rejection). The command environment points
// http_proxy/https_proxy/all_proxy at it, so downloads by tools that honor
// proxy env vars (curl/wget/git/...) really leave via the selected
// interface. The proxy itself never falls back to direct dialing.
//
// Honest boundary: a script that hardcodes DNS, dials IPs directly, ships
// its own downloader ignoring proxy env, or rewrites routing/firewall can
// still bypass the selected egress. A command that daemonizes itself
// (setsid/nohup/background) also escapes cancel/timeout: it may keep
// running as root after the task ends and its later downloads are not
// guaranteed to use the selected egress. Unlike opkg downloads this
// cannot be made fail-closed for arbitrary commands; the UI and docs
// say so.

const (
	maxCommandBytes   = 64 << 10
	customCmdTimeout  = 30 * time.Minute
	proxyDialTimeout  = 20 * time.Second
	proxyIdleDeadline = 10 * time.Minute
)

// egressProxy is the loopback-only temporary HTTP proxy for iface mode.
type egressProxy struct {
	token string
	dial  func(ctx context.Context, addr string) (net.Conn, error)
	logf  func(string, ...any)
	ln    net.Listener
	srv   *http.Server
	wg    sync.WaitGroup
	// conns registers hijacked tunnel connections so close() can cut
	// them immediately instead of waiting out their idle deadline
	// (which would also hold the session lock).
	mu        sync.Mutex
	conns     map[net.Conn]struct{}
	closeOnce sync.Once
}

func startEgressProxy(dial func(ctx context.Context, addr string) (net.Conn, error), logf func(string, ...any)) (*egressProxy, error) {
	token, err := randomToken()
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	p := &egressProxy{token: token, dial: dial, logf: logf, ln: ln, conns: map[net.Conn]struct{}{}}
	p.srv = &http.Server{
		Handler:           http.HandlerFunc(p.handle),
		ReadHeaderTimeout: 15 * time.Second,
	}
	go func() { _ = p.srv.Serve(ln) }()
	return p, nil
}

// url is the proxy URL injected into the command environment. It carries
// the token as the password; it must never be logged.
func (p *egressProxy) url() string {
	return "http://opkg-via:" + p.token + "@" + p.ln.Addr().String()
}

func (p *egressProxy) track(c net.Conn) {
	p.mu.Lock()
	p.conns[c] = struct{}{}
	p.mu.Unlock()
}

func (p *egressProxy) untrack(c net.Conn) {
	p.mu.Lock()
	delete(p.conns, c)
	p.mu.Unlock()
}

// close stops the listener and actively cuts every open tunnel, so it
// returns in seconds even with a live CONNECT tunnel; a short wait
// timeout is the final backstop. Idempotent.
func (p *egressProxy) close() {
	p.closeOnce.Do(func() {
		_ = p.srv.Close()
		_ = p.ln.Close()
		p.mu.Lock()
		for c := range p.conns {
			_ = c.Close()
		}
		p.mu.Unlock()
		done := make(chan struct{})
		go func() { p.wg.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
		}
	})
}

func (p *egressProxy) authorized(r *http.Request) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() {
		return false
	}
	auth := r.Header.Get("Proxy-Authorization")
	if !strings.HasPrefix(auth, "Basic ") {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(auth, "Basic "))
	if err != nil {
		return false
	}
	_, pass, ok := strings.Cut(string(raw), ":")
	return ok && subtle.ConstantTimeCompare([]byte(pass), []byte(p.token)) == 1
}

func (p *egressProxy) handle(w http.ResponseWriter, r *http.Request) {
	if !p.authorized(r) {
		w.Header().Set("Proxy-Authenticate", `Basic realm="opkg-via"`)
		http.Error(w, "proxy authentication required", http.StatusProxyAuthRequired)
		return
	}
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	p.handleHTTP(w, r)
}

func (p *egressProxy) dialTarget(ctx context.Context, addr string) (net.Conn, error) {
	dctx, cancel := context.WithTimeout(ctx, proxyDialTimeout)
	defer cancel()
	return p.dial(dctx, addr)
}

func (p *egressProxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	target := r.Host
	if _, _, err := net.SplitHostPort(target); err != nil {
		target = net.JoinHostPort(target, "443")
	}
	upstream, err := p.dialTarget(r.Context(), target)
	if err != nil {
		p.logf(tr("custom_proxy_connect_fail"), target, err)
		http.Error(w, "connect failed: "+err.Error(), http.StatusBadGateway)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		upstream.Close()
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}
	client, brw, err := hj.Hijack()
	if err != nil {
		upstream.Close()
		return
	}
	_, _ = io.WriteString(brw, "HTTP/1.1 200 Connection Established\r\n\r\n")
	_ = brw.Flush()
	p.tunnel(client, upstream, brw.Reader)
}

func (p *egressProxy) handleHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL == nil || r.URL.Host == "" || (r.URL.Scheme != "http" && r.URL.Scheme != "") {
		http.Error(w, "absolute http URL required", http.StatusBadRequest)
		return
	}
	target := r.URL.Host
	if _, _, err := net.SplitHostPort(target); err != nil {
		target = net.JoinHostPort(target, "80")
	}
	upstream, err := p.dialTarget(r.Context(), target)
	if err != nil {
		p.logf(tr("custom_proxy_connect_fail"), target, err)
		http.Error(w, "connect failed: "+err.Error(), http.StatusBadGateway)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		upstream.Close()
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}
	client, brw, err := hj.Hijack()
	if err != nil {
		upstream.Close()
		return
	}
	// Rewrite to origin-form and strip proxy headers.
	out := r.Clone(r.Context())
	out.RequestURI = r.URL.RequestURI()
	out.Header = r.Header.Clone()
	out.Header.Del("Proxy-Authorization")
	out.Header.Del("Proxy-Connection")
	if out.Header.Get("Connection") == "" {
		out.Header.Set("Connection", "close")
	}
	out.Close = true
	if err := out.Write(upstream); err != nil {
		client.Close()
		upstream.Close()
		return
	}
	p.tunnel(client, upstream, brw.Reader)
}

// tunnel copies both ways until either side ends. buffered holds any bytes
// the HTTP server already read from the client.
func (p *egressProxy) tunnel(client, upstream net.Conn, buffered *bufio.Reader) {
	p.wg.Add(1)
	defer p.wg.Done()
	p.track(client)
	p.track(upstream)
	defer p.untrack(client)
	defer p.untrack(upstream)
	defer client.Close()
	defer upstream.Close()
	// True idle timeout: any read/write activity refreshes both
	// deadlines, so an active long download is not cut at a fixed
	// wall-clock moment; only proxyIdleDeadline of silence ends it.
	var windingDown atomic.Bool
	refresh := func() {
		if windingDown.Load() {
			return
		}
		d := time.Now().Add(proxyIdleDeadline)
		_ = client.SetDeadline(d)
		_ = upstream.SetDeadline(d)
	}
	refresh()
	done := make(chan struct{}, 2)
	go func() {
		var src io.Reader = client
		if buffered != nil && buffered.Buffered() > 0 {
			src = io.MultiReader(buffered, client)
		}
		copyWithActivity(upstream, src, refresh)
		if tc, ok := upstream.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		copyWithActivity(client, upstream, refresh)
		if tc, ok := client.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
	// Give the other direction a brief chance to flush, then cut.
	windingDown.Store(true)
	_ = client.SetDeadline(time.Now().Add(2 * time.Second))
	_ = upstream.SetDeadline(time.Now().Add(2 * time.Second))
	<-done
}

// copyWithActivity copies src to dst, calling refresh after every chunk
// so idle deadlines track activity instead of tunnel start time.
func copyWithActivity(dst io.Writer, src io.Reader, refresh func()) {
	buf := make([]byte, 32*1024)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			refresh()
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return
			}
			refresh()
		}
		if err != nil {
			return
		}
	}
}

// proxyEnvURL returns the proxy URL to inject for proxy mode. SOCKS becomes
// socks5h so names resolve at the proxy (remote DNS), never locally.
func proxyEnvURL(spec EgressSpec) string {
	u, err := url.Parse(spec.Proxy)
	if err != nil {
		return spec.Proxy
	}
	if u.Scheme == "socks5" {
		u.Scheme = "socks5h"
	}
	return u.String()
}

// buildCommandEnv builds the environment for a custom command: inherited
// environment minus inherited proxy vars, PATH with the wget shim first,
// the egress spec for the shim, and proxy vars pointing at proxyURL when
// non-empty (iface local proxy or the user's proxy). Empty proxyURL means
// default egress: no proxy vars at all, direct execution.
func buildCommandEnv(sessDir string, spec EgressSpec, proxyURL string) []string {
	env := []string{}
	for _, kv := range os.Environ() {
		key := strings.SplitN(kv, "=", 2)[0]
		switch strings.ToLower(key) {
		case "http_proxy", "https_proxy", "ftp_proxy", "all_proxy", "no_proxy":
			continue
		}
		if strings.HasPrefix(key, "OPKG_VIA_") && key != "OPKG_VIA_DATA_DIR" && key != "OPKG_VIA_CONFIG" {
			continue
		}
		env = append(env, kv)
	}
	path := sessDir + ":/opt/sbin:/opt/bin:/opt/usr/sbin:/opt/usr/bin:/sbin:/bin:/usr/sbin:/usr/bin"
	env = append(env, "PATH="+path)
	env = append(env, spec.env()...)
	if proxyURL != "" {
		for _, k := range []string{"http_proxy", "https_proxy", "all_proxy",
			"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"} {
			env = append(env, k+"="+proxyURL)
		}
		env = append(env, "no_proxy=localhost,127.0.0.1", "NO_PROXY=localhost,127.0.0.1")
	}
	return env
}

func validateCustomCommand(command string) error {
	if strings.TrimSpace(command) == "" {
		return errors.New(tr("custom_cmd_empty"))
	}
	if len(command) > maxCommandBytes {
		return fmt.Errorf(tr("custom_cmd_too_long"), maxCommandBytes>>10)
	}
	return nil
}

// runCustomCommand executes a user command via sh -c with borrowed egress.
func runCustomCommand(ctx context.Context, t *Task, spec EgressSpec, command string) error {
	if err := spec.normalize(); err != nil {
		return err
	}
	if err := validateCustomCommand(command); err != nil {
		return err
	}
	lock, err := acquireSessionLock()
	if err != nil {
		return err
	}
	defer lock.Close()
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)

	if note, err := cleanupStaleState(); err != nil {
		t.logf(tr("cleanup_stale_error"), err)
	} else if note != "" {
		t.logf("%s", note)
	}

	session := &egressSession{spec: spec, logf: t.logf}
	defer func() {
		if restored, err := session.close(); err != nil {
			t.logf(tr("restore_error_log"), err)
			t.Restored = tr("restore_fail", err.Error())
		} else {
			t.Restored = restored
		}
	}()

	// Session dir with wget shim, same as opkg operations: script-internal
	// opkg/wget downloads bind the interface directly via the shim.
	sessDir, err := os.MkdirTemp(dataDir(), "session-")
	if err != nil {
		if err := os.MkdirAll(dataDir(), 0o755); err != nil {
			return err
		}
		sessDir, err = os.MkdirTemp(dataDir(), "session-")
		if err != nil {
			return err
		}
	}
	defer os.RemoveAll(sessDir)
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if resolved, err := filepath.EvalSymlinks(self); err == nil {
		self = resolved
	}
	if err := os.Symlink(self, filepath.Join(sessDir, "wget")); err != nil {
		return err
	}

	proxyURL := ""
	switch spec.Mode {
	case "iface":
		dl, err := newDownloader(spec, t.logf)
		if err != nil {
			return err
		}
		var routeMu sync.Mutex
		dial := func(dctx context.Context, addr string) (net.Conn, error) {
			conn, err := dl.dialViaIface(dctx, "tcp", addr)
			if err != nil && isRoutingError(err) {
				routeMu.Lock()
				rerr := session.ensureRoute()
				routeMu.Unlock()
				if rerr != nil {
					return nil, rerr
				}
				return dl.dialViaIface(dctx, "tcp", addr)
			}
			return conn, err
		}
		proxy, err := startEgressProxy(dial, t.logf)
		if err != nil {
			return fmt.Errorf(tr("custom_proxy_start_fail"), err)
		}
		defer proxy.close()
		proxyURL = proxy.url()
		t.logf(tr("custom_proxy_started"), spec.Iface)
	case "proxy":
		proxyURL = proxyEnvURL(spec)
	}

	t.logf(tr("custom_cmd_start"), spec.describe())
	if spec.Mode == "default" {
		t.logf(tr("custom_cmd_default_warn"))
	} else {
		t.logf(tr("custom_cmd_boundary_warn"))
	}
	for _, line := range strings.Split(strings.TrimRight(command, "\n"), "\n") {
		t.logf("$ %s", line)
	}

	env := buildCommandEnv(sessDir, spec, proxyURL)
	return runStreamingCommand(ctx, t, env, customCmdTimeout, "/bin/sh", "-c", command)
}

// runStreamingCommand runs a command, streaming combined output to the task
// log, killing the whole process group on cancel or timeout.
func runStreamingCommand(ctx context.Context, t *Task, env []string, timeout time.Duration, name string, args ...string) error {
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(runCtx, name, args...)
	cmd.Env = env
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		return fmt.Errorf(tr("custom_cmd_start_fail"), err)
	}
	done := make(chan struct{})
	go func() {
		select {
		case <-runCtx.Done():
			if cmd.Process != nil {
				_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
				time.Sleep(3 * time.Second)
				_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			}
		case <-done:
		}
	}()
	streamCommandOutput(stdout, t.logf)
	err = cmd.Wait()
	close(done)
	if ctx.Err() != nil {
		return errors.New(tr("op_cancelled"))
	}
	if runCtx.Err() == context.DeadlineExceeded {
		return fmt.Errorf(tr("custom_cmd_timeout"), timeout)
	}
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return fmt.Errorf(tr("custom_cmd_exit"), exitErr.ExitCode())
		}
		return err
	}
	return nil
}

// maxLogLineBytes caps one logged output line. Longer lines are truncated
// in the log (with a marker) but fully drained, so a command printing a
// multi-megabyte single line can never block on a full pipe while the
// reader has silently given up (the old bufio.Scanner behavior).
const maxLogLineBytes = 8 * 1024

func streamCommandOutput(r io.Reader, logf func(string, ...any)) {
	br := bufio.NewReaderSize(r, 32*1024)
	var line []byte
	truncated := 0
	flush := func() {
		if truncated > 0 {
			logf("%s …[truncated %d bytes]", string(line), truncated)
		} else {
			logf("%s", string(line))
		}
		line = line[:0]
		truncated = 0
	}
	for {
		chunk, err := br.ReadSlice('\n')
		data := chunk
		endsLine := len(data) > 0 && data[len(data)-1] == '\n'
		if endsLine {
			data = data[:len(data)-1]
			data = []byte(strings.TrimSuffix(string(data), "\r"))
		}
		if room := maxLogLineBytes - len(line); len(data) > room {
			if room > 0 {
				line = append(line, data[:room]...)
			}
			truncated += len(data) - max(room, 0)
		} else {
			line = append(line, data...)
		}
		if endsLine {
			flush()
		}
		if err != nil {
			if err != bufio.ErrBufferFull {
				if len(line) > 0 || truncated > 0 {
					flush()
				}
				return
			}
		}
	}
}
