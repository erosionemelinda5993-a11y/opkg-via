package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed assets/ca-certificates.crt
var embeddedCABundle []byte

var (
	caPoolOnce sync.Once
	caPool     *x509.CertPool
)

func rootCAPool() *x509.CertPool {
	caPoolOnce.Do(func() {
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(embeddedCABundle)
		// Merge system pool when present (Entware ca-certificates, etc.).
		if sys, err := x509.SystemCertPool(); err == nil && sys != nil {
			// CertPool has no public merge; re-add known system bundle files.
			_ = sys
			for _, p := range []string{
				"/opt/etc/ssl/certs/ca-certificates.crt",
				"/etc/ssl/certs/ca-certificates.crt",
				"/opt/share/ca-certificates/ca-certificates.crt",
			} {
				if data, err := os.ReadFile(p); err == nil {
					pool.AppendCertsFromPEM(data)
				}
			}
		}
		caPool = pool
	})
	return caPool
}

// knownHTTPSHosts are feed hosts that support HTTPS; plain http URLs for
// them are upgraded so a hijacked http index cannot substitute packages.
func upgradeToHTTPS(u *url.URL) bool {
	if u.Scheme != "http" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	switch {
	case host == "bin.entware.net",
		host == "github.com",
		host == "raw.githubusercontent.com",
		strings.HasSuffix(host, ".github.io"):
		u.Scheme = "https"
		if u.Port() == "80" {
			u.Host = u.Hostname()
		}
		return true
	}
	return false
}

func checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New(tr("too_many_redirects"))
	}
	if len(via) > 0 && via[len(via)-1].URL.Scheme == "https" && req.URL.Scheme == "http" {
		return fmt.Errorf(tr("redirect_downgrade"), req.URL)
	}
	return nil
}

type downloader struct {
	spec     EgressSpec
	logf     func(format string, args ...any)
	client   *http.Client
	lastSrc  string // local address of last connection
	lastIP   string // resolved IP last dialed (iface mode)
	resolved map[string][]net.IP
	mu       sync.Mutex
}

func newDownloader(spec EgressSpec, logf func(string, ...any)) (*downloader, error) {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	d := &downloader{spec: spec, logf: logf, resolved: map[string][]net.IP{}}
	transport := &http.Transport{
		Proxy:                 nil, // never inherit proxy env; egress is explicit
		MaxIdleConns:          4,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: 5 * time.Second,
		ForceAttemptHTTP2:     false,
		TLSClientConfig: &tls.Config{
			RootCAs:            rootCAPool(),
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: spec.AllowInsecure, //nolint:gosec // explicit per-operation opt-in
		},
	}
	switch spec.Mode {
	case "default":
		transport.DialContext = (&net.Dialer{Timeout: 15 * time.Second}).DialContext
	case "iface":
		transport.DialContext = d.dialViaIface
	case "proxy":
		u, err := url.Parse(spec.Proxy)
		if err != nil {
			return nil, err
		}
		if u.Scheme == "http" {
			transport.Proxy = http.ProxyURL(u)
			transport.DialContext = (&net.Dialer{Timeout: 15 * time.Second}).DialContext
		} else { // socks5, domain resolved by proxy
			transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				return dialSOCKS5(ctx, u, addr)
			}
		}
	default:
		return nil, fmt.Errorf(tr("egress_mode_unknown"), spec.Mode)
	}
	d.client = &http.Client{Transport: transport, CheckRedirect: checkRedirect}
	return d, nil
}

func (d *downloader) dialViaIface(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	var ips []net.IP
	if ip := net.ParseIP(host); ip != nil {
		if ip.To4() == nil {
			return nil, fmt.Errorf(tr("iface_ipv4_only"), host)
		}
		ips = []net.IP{ip.To4()}
	} else {
		d.mu.Lock()
		cached := d.resolved[host]
		d.mu.Unlock()
		if len(cached) > 0 {
			ips = cached
		} else {
			resolved, err := resolveViaIface(ctx, d.spec.Iface, d.spec.DNS, host)
			if err != nil {
				return nil, err
			}
			ips = resolved
			d.mu.Lock()
			d.resolved[host] = ips
			d.mu.Unlock()
			d.logf(tr("dns_via_iface"), host, ips, d.spec.Iface)
		}
	}
	dialer := net.Dialer{Timeout: 15 * time.Second, Control: bindControl(d.spec.Iface)}
	var lastErr error
	for _, ip := range ips {
		conn, err := dialer.DialContext(ctx, "tcp4", net.JoinHostPort(ip.String(), port))
		if err != nil {
			lastErr = err
			continue
		}
		d.mu.Lock()
		d.lastSrc = conn.LocalAddr().String()
		d.lastIP = ip.String()
		d.mu.Unlock()
		return conn, nil
	}
	return nil, fmt.Errorf(tr("connect_via_iface_fail"), d.spec.Iface, addr, lastErr)
}

// dialSOCKS5 implements a minimal SOCKS5 CONNECT client. The target is sent
// as a domain name so the proxy resolves it.
func dialSOCKS5(ctx context.Context, proxyURL *url.URL, addr string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, err
	}
	dialer := net.Dialer{Timeout: 15 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", proxyURL.Host)
	if err != nil {
		return nil, fmt.Errorf(tr("socks_connect_fail"), proxyURL.Host, err)
	}
	deadline := time.Now().Add(15 * time.Second)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)
	fail := func(err error) (net.Conn, error) {
		conn.Close()
		return nil, err
	}
	// Greeting: no-auth, plus username/password if provided.
	methods := []byte{0x00}
	if proxyURL.User != nil {
		methods = append(methods, 0x02)
	}
	if _, err := conn.Write(append([]byte{0x05, byte(len(methods))}, methods...)); err != nil {
		return fail(err)
	}
	br := bufio.NewReader(conn)
	resp := make([]byte, 2)
	if _, err := io.ReadFull(br, resp); err != nil {
		return fail(fmt.Errorf(tr("socks_handshake_fail"), err))
	}
	if resp[0] != 0x05 || resp[1] == 0xFF {
		return fail(errors.New(tr("socks_auth_rejected")))
	}
	if resp[1] == 0x02 {
		user := proxyURL.User.Username()
		pass, _ := proxyURL.User.Password()
		if len(user) > 255 || len(pass) > 255 {
			return fail(errors.New(tr("socks_cred_too_long")))
		}
		auth := []byte{0x01, byte(len(user))}
		auth = append(auth, user...)
		auth = append(auth, byte(len(pass)))
		auth = append(auth, pass...)
		if _, err := conn.Write(auth); err != nil {
			return fail(err)
		}
		if _, err := io.ReadFull(br, resp); err != nil {
			return fail(err)
		}
		if resp[1] != 0x00 {
			return fail(errors.New(tr("socks_auth_fail")))
		}
	}
	// CONNECT with domain address type.
	var req []byte
	req = append(req, 0x05, 0x01, 0x00)
	if ip := net.ParseIP(host); ip != nil && ip.To4() != nil {
		req = append(req, 0x01)
		req = append(req, ip.To4()...)
	} else {
		if len(host) > 255 {
			return fail(errors.New(tr("domain_too_long")))
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, host...)
	}
	req = append(req, byte(port>>8), byte(port))
	if _, err := conn.Write(req); err != nil {
		return fail(err)
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(br, head); err != nil {
		return fail(fmt.Errorf(tr("socks_connect_cmd_fail"), err))
	}
	if head[0] != 0x05 || head[1] != 0x00 {
		return fail(fmt.Errorf(tr("socks_connect_rejected"), head[1]))
	}
	// Consume bound address.
	var addrLen int
	switch head[3] {
	case 0x01:
		addrLen = 4
	case 0x03:
		lb := make([]byte, 1)
		if _, err := io.ReadFull(br, lb); err != nil {
			return fail(err)
		}
		addrLen = int(lb[0])
	case 0x04:
		addrLen = 16
	default:
		return fail(errors.New(tr("socks_bad_addr_type")))
	}
	if _, err := io.CopyN(io.Discard, br, int64(addrLen+2)); err != nil {
		return fail(err)
	}
	_ = conn.SetDeadline(time.Time{})
	if br.Buffered() > 0 {
		return &bufferedConn{Conn: conn, r: br}, nil
	}
	return conn, nil
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(b []byte) (int, error) { return c.r.Read(b) }

type downloadResult struct {
	Bytes      int64
	StatusCode int
	FinalURL   string
	SourceAddr string
	ResolvedIP string
}

// downloadToFile fetches rawURL to dest with resume + retries. dest "-" means
// stdout. It never falls back to a different egress.
func (d *downloader) downloadToFile(ctx context.Context, rawURL, dest string, maxBytes int64) (*downloadResult, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf(tr("url_invalid"), err)
	}
	switch u.Scheme {
	case "file":
		return d.copyFileURL(u, dest)
	case "ftp":
		return nil, errors.New(tr("ftp_unsupported"))
	case "http", "https":
	default:
		return nil, fmt.Errorf(tr("scheme_unsupported"), u.Scheme)
	}
	if upgradeToHTTPS(u) {
		d.logf(tr("http_upgraded_https"), u.Hostname())
		rawURL = u.String()
	}

	var out *os.File
	var existing int64
	if dest == "-" {
		out = os.Stdout
	} else {
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			return nil, err
		}
		// Resume from a .part file so an interrupted opkg download can
		// continue instead of restarting from zero.
		part := dest + ".opkg-via.part"
		f, err := os.OpenFile(part, os.O_CREATE|os.O_RDWR, 0o644)
		if err != nil {
			return nil, err
		}
		if st, err := f.Stat(); err == nil {
			existing = st.Size()
		}
		_ = existing // resume offset is re-read from the .part file size
		out = f
	}

	res, err := d.downloadWithRetries(ctx, rawURL, out, dest, maxBytes)
	if err != nil {
		return nil, err
	}
	if dest != "-" {
		part := dest + ".opkg-via.part"
		if err := out.Sync(); err != nil {
			return nil, err
		}
		out.Close()
		if err := os.Rename(part, dest); err != nil {
			return nil, err
		}
	}
	return res, nil
}

func (d *downloader) copyFileURL(u *url.URL, dest string) (*downloadResult, error) {
	src := u.Path
	if u.Host != "" && u.Host != "localhost" {
		return nil, fmt.Errorf(tr("file_host_unsupported"), u.Host)
	}
	in, err := os.Open(src)
	if err != nil {
		return nil, err
	}
	defer in.Close()
	var out io.Writer
	var f *os.File
	if dest == "-" {
		out = os.Stdout
	} else {
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			return nil, err
		}
		f, err = os.Create(dest)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		out = f
	}
	n, err := io.Copy(out, in)
	if err != nil {
		return nil, err
	}
	return &downloadResult{Bytes: n, StatusCode: 200, FinalURL: u.String()}, nil
}

func (d *downloader) downloadWithRetries(ctx context.Context, rawURL string, out *os.File, dest string, maxBytes int64) (*downloadResult, error) {
	const maxAttempts = 5
	var lastErr error
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		var offset int64
		if dest != "-" {
			if st, err := out.Stat(); err == nil {
				offset = st.Size()
			}
			if _, err := out.Seek(offset, io.SeekStart); err != nil {
				return nil, err
			}
		}
		res, retryable, err := d.downloadOnce(ctx, rawURL, out, offset, maxBytes)
		if err == nil {
			return res, nil
		}
		lastErr = err
		if !retryable || attempt == maxAttempts {
			break
		}
		wait := time.Duration(attempt) * 2 * time.Second
		d.logf(tr("download_retry"), attempt, err, wait)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(wait):
		}
	}
	return nil, lastErr
}

func (d *downloader) downloadOnce(ctx context.Context, rawURL string, out *os.File, offset, maxBytes int64) (*downloadResult, bool, error) {
	reqCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("User-Agent", "opkg-via/"+version+" (Entware)")
	req.Header.Set("Accept-Encoding", "identity")
	if offset > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", offset))
	}
	resp, err := d.client.Do(req)
	if err != nil {
		// Connection errors are retryable; TLS verification errors are not.
		var certErr *tls.CertificateVerificationError
		if errors.As(err, &certErr) {
			return nil, false, fmt.Errorf(tr("tls_verify_fail"), err)
		}
		return nil, true, err
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusOK:
		if offset > 0 {
			// Server ignored Range: restart from scratch.
			d.logf(tr("server_no_resume"))
			if err := out.Truncate(0); err != nil {
				return nil, false, err
			}
			if _, err := out.Seek(0, io.SeekStart); err != nil {
				return nil, false, err
			}
			offset = 0
		}
	case http.StatusPartialContent:
		cr := resp.Header.Get("Content-Range")
		var start int64 = -1
		if strings.HasPrefix(cr, "bytes ") {
			rest := strings.TrimPrefix(cr, "bytes ")
			if i := strings.IndexByte(rest, '-'); i > 0 {
				start, _ = strconv.ParseInt(rest[:i], 10, 64)
			}
		}
		if start != offset {
			return nil, true, fmt.Errorf(tr("content_range_mismatch"), start, offset)
		}
	case http.StatusRequestedRangeNotSatisfiable:
		// Already complete? Caller (opkg) verifies checksum anyway.
		if offset > 0 {
			return &downloadResult{Bytes: offset, StatusCode: resp.StatusCode,
				FinalURL: resp.Request.URL.String()}, false, nil
		}
		return nil, false, fmt.Errorf("HTTP %d", resp.StatusCode)
	default:
		retryable := resp.StatusCode >= 500 || resp.StatusCode == 429
		return nil, retryable, fmt.Errorf("HTTP %d %s", resp.StatusCode, resp.Status)
	}

	if maxBytes > 0 && resp.ContentLength > 0 && offset+resp.ContentLength > maxBytes {
		return nil, false, fmt.Errorf(tr("file_too_large"), maxBytes)
	}

	written, err := copyWithStallTimeout(reqCtx, cancel, out, resp.Body, 45*time.Second, maxBytes-offset)
	if err != nil {
		return nil, true, err
	}
	total := offset + written
	if resp.ContentLength >= 0 && written != resp.ContentLength {
		return nil, true, fmt.Errorf(tr("download_incomplete"), written, resp.ContentLength)
	}
	d.mu.Lock()
	src, ip := d.lastSrc, d.lastIP
	d.mu.Unlock()
	return &downloadResult{
		Bytes: total, StatusCode: resp.StatusCode,
		FinalURL: resp.Request.URL.String(), SourceAddr: src, ResolvedIP: ip,
	}, false, nil
}

// copyWithStallTimeout copies until EOF, cancelling if no bytes arrive for
// stallTimeout. maxBytes <= 0 means unlimited.
func copyWithStallTimeout(ctx context.Context, cancel context.CancelFunc, dst io.Writer, src io.Reader, stallTimeout time.Duration, maxBytes int64) (int64, error) {
	type chunk struct {
		data []byte
		err  error
	}
	ch := make(chan chunk, 4)
	go func() {
		buf := make([]byte, 64*1024)
		for {
			n, err := src.Read(buf)
			var data []byte
			if n > 0 {
				data = make([]byte, n)
				copy(data, buf[:n])
			}
			select {
			case ch <- chunk{data, err}:
			case <-ctx.Done():
				return
			}
			if err != nil {
				return
			}
		}
	}()
	var total int64
	timer := time.NewTimer(stallTimeout)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return total, ctx.Err()
		case <-timer.C:
			cancel()
			return total, fmt.Errorf(tr("download_stalled"), stallTimeout)
		case c := <-ch:
			if len(c.data) > 0 {
				if maxBytes > 0 && total+int64(len(c.data)) > maxBytes {
					cancel()
					return total, fmt.Errorf(tr("file_over_limit"), maxBytes)
				}
				if _, err := dst.Write(c.data); err != nil {
					cancel()
					return total, err
				}
				total += int64(len(c.data))
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				timer.Reset(stallTimeout)
			}
			if c.err != nil {
				if errors.Is(c.err, io.EOF) {
					return total, nil
				}
				return total, c.err
			}
		}
	}
}

// probeTarget performs DNS (iface mode) + an HTTP HEAD/GET against target and
// reports what happened. Used by CLI probe and the Web UI preflight button.
type probeResult struct {
	OK         bool   `json:"ok"`
	Target     string `json:"target"`
	Egress     string `json:"egress"`
	ResolvedIP string `json:"resolved_ip,omitempty"`
	SourceAddr string `json:"source_addr,omitempty"`
	StatusCode int    `json:"status_code,omitempty"`
	ElapsedMS  int64  `json:"elapsed_ms"`
	Error      string `json:"error,omitempty"`
}

func (d *downloader) probe(ctx context.Context, target string) probeResult {
	start := time.Now()
	res := probeResult{Target: target, Egress: d.spec.describe()}
	u, err := url.Parse(target)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		res.Error = tr("probe_target_scheme")
		res.ElapsedMS = time.Since(start).Milliseconds()
		return res
	}
	if upgradeToHTTPS(u) {
		target = u.String()
		res.Target = target
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		res.Error = err.Error()
		res.ElapsedMS = time.Since(start).Milliseconds()
		return res
	}
	req.Header.Set("User-Agent", "opkg-via/"+version+" probe")
	req.Header.Set("Range", "bytes=0-1023")
	resp, err := d.client.Do(req)
	res.ElapsedMS = time.Since(start).Milliseconds()
	d.mu.Lock()
	res.SourceAddr, res.ResolvedIP = d.lastSrc, d.lastIP
	d.mu.Unlock()
	if err != nil {
		res.Error = err.Error()
		return res
	}
	defer resp.Body.Close()
	_, _ = io.CopyN(io.Discard, resp.Body, 4096)
	res.StatusCode = resp.StatusCode
	res.OK = resp.StatusCode < 400
	if !res.OK {
		res.Error = fmt.Sprintf("HTTP %d", resp.StatusCode)
	}
	return res
}
