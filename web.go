package main

import (
	"context"
	_ "embed"
	"encoding/json"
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

//go:embed assets/index.html
var indexHTML []byte

const (
	maxUploadBytes = 64 << 20
	maxURLIPKBytes = 512 << 20
	sessionTTL     = 12 * time.Hour
)

type webSession struct {
	csrf    string
	expires time.Time
}

type webServer struct {
	cfg      *Config
	mu       sync.Mutex
	sessions map[string]*webSession
	failures map[string][]time.Time // login rate limiting by IP
}

func serveWeb(ctx context.Context) error {
	cfg, err := loadConfig()
	if err != nil {
		if _, _, ierr := initConfig(); ierr != nil {
			return fmt.Errorf("初始化配置失败: %w", ierr)
		}
		cfg, err = loadConfig()
		if err != nil {
			return err
		}
	}
	if note, err := cleanupStaleState(); err != nil {
		fmt.Fprintf(os.Stderr, "opkg-via: 清理残留临时规则失败: %v\n", err)
	} else if note != "" {
		fmt.Fprintf(os.Stderr, "opkg-via: %s\n", note)
	}
	ws := &webServer{cfg: cfg, sessions: map[string]*webSession{}, failures: map[string][]time.Time{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/", ws.handleIndex)
	mux.HandleFunc("/api/login", ws.handleLogin)
	mux.HandleFunc("/api/logout", ws.requireAuth(ws.handleLogout))
	mux.HandleFunc("/api/status", ws.requireAuth(ws.handleStatus))
	mux.HandleFunc("/api/probe", ws.requireAuth(ws.handleProbe))
	mux.HandleFunc("/api/task", ws.requireAuth(ws.handleTask))
	mux.HandleFunc("/api/task/cancel", ws.requireAuth(ws.handleTaskCancel))
	mux.HandleFunc("/api/packages", ws.requireAuth(ws.handlePackages))
	mux.HandleFunc("/api/stage-upload", ws.requireAuth(ws.handleStageUpload))
	mux.HandleFunc("/api/staging", ws.requireAuth(ws.handleStaging))
	mux.HandleFunc("/api/catalog", ws.requireAuth(ws.handleCatalog))
	mux.HandleFunc("/api/catalog/preview", ws.requireAuth(ws.handleCatalogPreview))
	addr := listenAddr(cfg)
	srv := &http.Server{
		Addr: addr, Handler: mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		<-ctx.Done()
		tasks.cancelCurrent()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()
	fmt.Fprintf(os.Stderr, "opkg-via %s Web UI: http://%s\n", version, addr)
	err = srv.ListenAndServe()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, err error) {
	writeJSON(w, status, map[string]any{"error": err.Error()})
}

func (ws *webServer) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(indexHTML)
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (ws *webServer) loginAllowed(ip string) bool {
	ws.mu.Lock()
	defer ws.mu.Unlock()
	cutoff := time.Now().Add(-5 * time.Minute)
	var recent []time.Time
	for _, t := range ws.failures[ip] {
		if t.After(cutoff) {
			recent = append(recent, t)
		}
	}
	ws.failures[ip] = recent
	return len(recent) < 10
}

func (ws *webServer) recordLoginFailure(ip string) {
	ws.mu.Lock()
	defer ws.mu.Unlock()
	ws.failures[ip] = append(ws.failures[ip], time.Now())
}

func (ws *webServer) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	ip := clientIP(r)
	if !ws.loginAllowed(ip) {
		writeErr(w, http.StatusTooManyRequests, errors.New("登录失败次数过多，请 5 分钟后再试"))
		return
	}
	var body struct {
		Password string `json:"password"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, errors.New("请求格式错误"))
		return
	}
	// Reload config so passwd changes take effect without restart.
	if cfg, err := loadConfig(); err == nil {
		ws.cfg = cfg
	}
	if !checkPassword(ws.cfg, body.Password) {
		ws.recordLoginFailure(ip)
		time.Sleep(500 * time.Millisecond)
		writeErr(w, http.StatusUnauthorized, errors.New("密码不正确"))
		return
	}
	token, err := randomToken()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	csrf, err := randomToken()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	ws.mu.Lock()
	ws.sessions[token] = &webSession{csrf: csrf, expires: time.Now().Add(sessionTTL)}
	delete(ws.failures, ip)
	ws.mu.Unlock()
	http.SetCookie(w, &http.Cookie{
		Name: "opkg_via_session", Value: token, Path: "/",
		HttpOnly: true, SameSite: http.SameSiteStrictMode,
		MaxAge: int(sessionTTL.Seconds()),
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "csrf": csrf})
}

func (ws *webServer) session(r *http.Request) *webSession {
	cookie, err := r.Cookie("opkg_via_session")
	if err != nil {
		return nil
	}
	ws.mu.Lock()
	defer ws.mu.Unlock()
	sess := ws.sessions[cookie.Value]
	if sess == nil || time.Now().After(sess.expires) {
		delete(ws.sessions, cookie.Value)
		return nil
	}
	return sess
}

func (ws *webServer) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess := ws.session(r)
		if sess == nil {
			writeErr(w, http.StatusUnauthorized, errors.New("未登录"))
			return
		}
		if r.Method == http.MethodPost {
			if r.Header.Get("X-CSRF-Token") != sess.csrf {
				writeErr(w, http.StatusForbidden, errors.New("CSRF token 不正确"))
				return
			}
		}
		next(w, r)
	}
}

func (ws *webServer) handleLogout(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie("opkg_via_session"); err == nil {
		ws.mu.Lock()
		delete(ws.sessions, cookie.Value)
		ws.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{
		Name: "opkg_via_session", Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, SameSite: http.SameSiteStrictMode,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (ws *webServer) handleStatus(w http.ResponseWriter, r *http.Request) {
	sess := ws.session(r)
	free, total := diskFree("/opt")
	opkgArch := ""
	if out, err := readOnlyOpkg(r.Context(), "print-architecture"); err == nil {
		// Lines like "arch aarch64-3.10 10"; pick the most specific.
		best := ""
		for _, line := range strings.Split(out, "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 2 && fields[0] == "arch" && fields[1] != "all" && fields[1] != "noarch" {
				best = fields[1]
			}
		}
		opkgArch = best
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"version": version, "arch": entwareArch(), "opkg_arch": opkgArch,
		"feeds": feedList(), "disk_free": free, "disk_total": total,
		"ifaces": listIfaces(), "csrf": sess.csrf,
	})
}

type probeRequest struct {
	Egress EgressSpec `json:"egress"`
	Target string     `json:"target"`
}

func (ws *webServer) handleProbe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	var body probeRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 16384)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, errors.New("请求格式错误"))
		return
	}
	spec := body.Egress
	if err := spec.normalize(); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	target := strings.TrimSpace(body.Target)
	if target == "" {
		target = "https://bin.entware.net/"
	}
	lock, err := acquireSessionLock()
	if err != nil {
		writeErr(w, http.StatusConflict, err)
		return
	}
	defer lock.Close()
	logLines := []string{}
	logf := func(format string, args ...any) {
		logLines = append(logLines, fmt.Sprintf(format, args...))
	}
	session := &egressSession{spec: spec, logf: logf}
	dl, err := newDownloader(spec, logf)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	res := dl.probe(r.Context(), target)
	if !res.OK && spec.Mode == "iface" && isRoutingError(errors.New(res.Error)) {
		if err := session.ensureRoute(); err != nil {
			res.Error = err.Error()
		} else {
			res = dl.probe(r.Context(), target)
		}
	}
	restored := "未添加临时规则，出口选择仅本次有效（已恢复默认）"
	if err := session.close(); err != nil {
		restored = "恢复默认失败: " + err.Error()
	} else {
		for _, line := range logLines {
			if strings.Contains(line, "已恢复默认") {
				restored = line
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": res.OK, "target": res.Target, "egress": res.Egress,
		"resolved_ip": res.ResolvedIP, "source_addr": res.SourceAddr,
		"status_code": res.StatusCode, "elapsed_ms": res.ElapsedMS,
		"error": res.Error, "restored": restored, "log": logLines,
	})
}

type taskRequest struct {
	Action      string     `json:"action"`
	Packages    []string   `json:"packages"`
	URL         string     `json:"url"`
	StagingID   string     `json:"staging_id"`
	SkipUpdate  bool       `json:"skip_update"`
	CatalogID   string     `json:"catalog_id"`
	ConfirmFeed bool       `json:"confirm_feed"`
	Egress      EgressSpec `json:"egress"`
}

func (ws *webServer) handleTask(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		since, _ := strconv.Atoi(r.URL.Query().Get("since"))
		t := tasks.get()
		if t == nil {
			writeJSON(w, http.StatusOK, map[string]any{"task": nil, "next": 0})
			return
		}
		snap, next := t.snapshot(since)
		writeJSON(w, http.StatusOK, map[string]any{"task": snap, "next": next})
	case http.MethodPost:
		var body taskRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 32768)).Decode(&body); err != nil {
			writeErr(w, http.StatusBadRequest, errors.New("请求格式错误"))
			return
		}
		spec := body.Egress
		if err := spec.normalize(); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		var fn func(ctx context.Context, t *Task) error
		switch body.Action {
		case "update", "install", "upgrade", "upgrade-all":
			req := opkgRequest{
				Action: body.Action, Packages: body.Packages,
				SkipUpdate: body.SkipUpdate, Egress: spec,
			}
			fn = func(ctx context.Context, t *Task) error {
				return runOpkgOperation(ctx, t, req)
			}
		case "stage-url":
			rawURL := strings.TrimSpace(body.URL)
			fn = func(ctx context.Context, t *Task) error {
				return stageURLDownload(ctx, t, spec, rawURL)
			}
		case "install-staged":
			staged, err := findStaging(body.StagingID)
			if err != nil {
				writeErr(w, http.StatusBadRequest, err)
				return
			}
			req := opkgRequest{
				Action: "install-file", FilePath: staged.Path,
				SkipUpdate: body.SkipUpdate, Egress: spec,
			}
			fn = func(ctx context.Context, t *Task) error {
				t.logf("安装已确认的 ipk: %s（SHA256 %s）", staged.Filename, staged.SHA256)
				return runOpkgOperation(ctx, t, req)
			}
		case "catalog-update":
			fn = func(ctx context.Context, t *Task) error {
				return updateCatalogTask(ctx, t, spec)
			}
		case "catalog-install":
			cat, _, _ := loadCatalog()
			entry := cat.find(body.CatalogID)
			if entry == nil {
				writeErr(w, http.StatusBadRequest, fmt.Errorf("清单中没有条目: %q", body.CatalogID))
				return
			}
			confirmFeed := body.ConfirmFeed
			fn = func(ctx context.Context, t *Task) error {
				return installCatalogEntry(ctx, t, spec, entry, confirmFeed)
			}
		default:
			writeErr(w, http.StatusBadRequest, fmt.Errorf("不允许的操作: %q", body.Action))
			return
		}
		t, err := tasks.start(body.Action, spec, fn)
		if err != nil {
			writeErr(w, http.StatusConflict, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": t.ID})
	default:
		writeErr(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
	}
}

// stageURLDownload downloads an ipk via the selected egress into staging and
// stops there; installation needs a second explicit confirmation.
func stageURLDownload(ctx context.Context, t *Task, spec EgressSpec, rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") {
		return errors.New("ipk URL 应为 http(s) 直链")
	}
	lock, err := acquireSessionLock()
	if err != nil {
		return err
	}
	defer lock.Close()
	session := &egressSession{spec: spec, logf: t.logf}
	defer func() {
		if err := session.close(); err != nil {
			t.Restored = "恢复默认失败: " + err.Error()
		}
	}()
	dl, err := newDownloader(spec, t.logf)
	if err != nil {
		return err
	}
	if spec.Mode == "iface" {
		probe := dl.probe(ctx, u.Scheme+"://"+u.Host+"/")
		if !probe.OK && isRoutingError(errors.New(probe.Error)) {
			if err := session.ensureRoute(); err != nil {
				return err
			}
		}
	}
	if err := os.MkdirAll(stagingDir(), 0o755); err != nil {
		return err
	}
	tmpFile, err := os.CreateTemp(stagingDir(), "download-*.ipk")
	if err != nil {
		return err
	}
	tmpPath := tmpFile.Name()
	tmpFile.Close()
	os.Remove(tmpPath) // downloader creates dest via .part rename
	t.logf("经 %s 下载 %s", spec.describe(), rawURL)
	res, err := dl.downloadToFile(ctx, rawURL, tmpPath, maxURLIPKBytes)
	if err != nil {
		if spec.Mode == "iface" && session.state == nil && isRoutingError(err) {
			t.logf("下载无路由，添加临时 oif 规则后重试")
			if rerr := session.ensureRoute(); rerr == nil {
				res, err = dl.downloadToFile(ctx, rawURL, tmpPath, maxURLIPKBytes)
			}
		}
		if err != nil {
			return fmt.Errorf("下载失败（未回退直连）: %w", err)
		}
	}
	t.logf("下载完成 %d 字节，最终 URL %s", res.Bytes, res.FinalURL)
	filename := filepath.Base(u.Path)
	staged, err := stageFile(tmpPath, filename)
	if err != nil {
		os.Remove(tmpPath)
		return fmt.Errorf("下载的文件不是合法 ipk: %w", err)
	}
	os.Remove(tmpPath)
	t.StagingID = staged.ID
	t.logf("待确认 ipk: %s，%d 字节，SHA256 %s，包 %s %s (%s)",
		staged.Filename, staged.Size, staged.SHA256,
		staged.Info.Package, staged.Info.Version, staged.Info.Architecture)
	return nil
}

func (ws *webServer) handleTaskCancel(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": tasks.cancelCurrent()})
}

func (ws *webServer) handlePackages(w http.ResponseWriter, r *http.Request) {
	kind := r.URL.Query().Get("kind")
	var arg string
	switch kind {
	case "upgradable":
		arg = "list-upgradable"
	case "installed":
		arg = "list-installed"
	default:
		writeErr(w, http.StatusBadRequest, errors.New("kind 应为 upgradable 或 installed"))
		return
	}
	out, err := readOnlyOpkg(r.Context(), arg)
	if err != nil {
		writeErr(w, http.StatusInternalServerError,
			fmt.Errorf("opkg %s 失败: %v %s", arg, err, strings.TrimSpace(out)))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"output": out})
}

func (ws *webServer) handleStageUpload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxUploadBytes)
	file, header, err := r.FormFile("file")
	if err != nil {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("上传失败（上限 %d MiB）: %v", maxUploadBytes>>20, err))
		return
	}
	defer file.Close()
	if !strings.HasSuffix(strings.ToLower(header.Filename), ".ipk") {
		writeErr(w, http.StatusBadRequest, errors.New("只接受 .ipk 文件"))
		return
	}
	if err := os.MkdirAll(stagingDir(), 0o755); err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	tmpFile, err := os.CreateTemp(stagingDir(), "upload-*.ipk")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	tmpPath := tmpFile.Name()
	if _, err := io.Copy(tmpFile, file); err != nil {
		tmpFile.Close()
		os.Remove(tmpPath)
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	tmpFile.Close()
	staged, err := stageFile(tmpPath, header.Filename)
	os.Remove(tmpPath)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, staged)
}

func (ws *webServer) handleStaging(w http.ResponseWriter, r *http.Request) {
	staged, err := findStaging(r.URL.Query().Get("id"))
	if err != nil {
		writeErr(w, http.StatusNotFound, err)
		return
	}
	writeJSON(w, http.StatusOK, staged)
}

func (ws *webServer) handleCatalog(w http.ResponseWriter, r *http.Request) {
	cat, source, note := loadCatalog()
	arch := entwareArch()
	writeJSON(w, http.StatusOK, map[string]any{
		"schema_version": cat.SchemaVersion, "updated_at": cat.UpdatedAt,
		"source": source, "note": note, "arch": arch,
		"entries": catalogViews(r.Context(), cat, arch),
	})
}

// handleCatalogPreview shows exactly what a thirdparty-feed / ipk-url entry
// will do, before the user confirms. It changes nothing.
func (ws *webServer) handleCatalogPreview(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	var body struct {
		CatalogID string `json:"catalog_id"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, errors.New("请求格式错误"))
		return
	}
	cat, _, _ := loadCatalog()
	entry := cat.find(body.CatalogID)
	if entry == nil {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("清单中没有条目: %q", body.CatalogID))
		return
	}
	arch := entwareArch()
	preview := map[string]any{
		"id": entry.ID, "name": entry.Name, "method": entry.Method,
		"risk": entry.Risk, "source": entry.Source,
		"arch_supported": entry.archSupported(arch),
	}
	switch entry.Method {
	case "thirdparty-feed":
		confPath := filepath.Join(opkgConfDir(), "opkg", entry.FeedConfFile)
		preview["conf_path"] = confPath
		preview["conf_content"] = entry.feedConfContent(arch)
		preview["packages"] = entry.Packages
		if existing, err := os.ReadFile(confPath); err == nil {
			preview["conf_exists"] = true
			preview["conf_existing"] = string(existing)
			preview["conf_same"] = string(existing) == entry.feedConfContent(arch)
		} else {
			preview["conf_exists"] = false
		}
	case "ipk-url":
		preview["url"] = entry.resolvedURL(arch)
	case "script-link":
		preview["url"] = entry.resolvedURL(arch)
	case "feed":
		preview["packages"] = entry.Packages
	}
	writeJSON(w, http.StatusOK, preview)
}
