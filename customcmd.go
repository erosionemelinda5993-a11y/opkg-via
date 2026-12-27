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
// still bypass the selected egress. Unlike opkg downloads this cannot be
// made fail-closed for arbitrary commands; the UI and docs say so.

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
	p := &egressProxy{token: token, dial: dial, logf: logf, ln: ln}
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

func (p *egressProxy) close() {
	_ = p.srv.Close()
	_ = p.ln.Close()
	p.wg.Wait()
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
	defer client.Close()
	defer upstream.Close()
	_ = client.SetDeadline(time.Now().Add(proxyIdleDeadline))
	_ = upstream.SetDeadline(time.Now().Add(proxyIdleDeadline))
	done := make(chan struct{}, 2)
	go func() {
		var src io.Reader = client
		if buffered != nil && buffered.Buffered() > 0 {
			src = io.MultiReader(buffered, client)
		}
		_, _ = io.Copy(upstream, src)
		if tc, ok := upstream.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(client, upstream)
		if tc, ok := client.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
	// Give the other direction a brief chance to flush, then cut.
	_ = client.SetDeadline(time.Now().Add(2 * time.Second))
	_ = upstream.SetDeadline(time.Now().Add(2 * time.Second))
	<-done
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
	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		t.logf("%s", scanner.Text())
	}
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
