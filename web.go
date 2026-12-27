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
			return fmt.Errorf(tr("init_config_fail"), ierr)
		}
		cfg, err = loadConfig()
		if err != nil {
			return err
		}
	}
	if note, err := cleanupStaleState(); err != nil {
		fmt.Fprintf(os.Stderr, "opkg-via: %s\n", tr("cleanup_stale_fail", err))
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
	mux.HandleFunc("/api/staging/discard", ws.requireAuth(ws.handleStagingDiscard))
	mux.HandleFunc("/api/catalog", ws.requireAuth(ws.handleCatalog))
	mux.HandleFunc("/api/catalog/preview", ws.requireAuth(ws.handleCatalogPreview))
	addr := listenAddr(cfg)
	srv := &http.Server{
		Addr: addr, Handler: langMiddleware(mux),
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

// langMiddleware selects the UI language for this request: explicit X-Lang
// header or ?lang= wins, then Accept-Language, else Chinese.
func langMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		explicit := r.Header.Get("X-Lang")
		if explicit == "" {
			explicit = r.URL.Query().Get("lang")
		}
		setLang(negotiateLang(explicit, r.Header.Get("Accept-Language")))
		next.ServeHTTP(w, r)
	})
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
		writeErr(w, http.StatusTooManyRequests, errors.New(tr("login_rate_limit")))
		return
	}
	var body struct {
		Password string `json:"password"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, errors.New(tr("bad_request")))
		return
	}
	// Reload config so passwd changes take effect without restart.
	if cfg, err := loadConfig(); err == nil {
		ws.cfg = cfg
	}
	if !checkPassword(ws.cfg, body.Password) {
		ws.recordLoginFailure(ip)
		time.Sleep(500 * time.Millisecond)
		writeErr(w, http.StatusUnauthorized, errors.New(tr("bad_password")))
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
			writeErr(w, http.StatusUnauthorized, errors.New(tr("not_logged_in")))
			return
		}
		if r.Method == http.MethodPost {
			if r.Header.Get("X-CSRF-Token") != sess.csrf {
				writeErr(w, http.StatusForbidden, errors.New(tr("bad_csrf")))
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
		writeErr(w, http.StatusBadRequest, errors.New(tr("bad_request")))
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
	restored, closeErr := session.close()
	if closeErr != nil {
		restored = tr("restore_fail", closeErr.Error())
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
	Command     string     `json:"command"`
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
		if err := json.NewDecoder(io.LimitReader(r.Body, 131072)).Decode(&body); err != nil {
			writeErr(w, http.StatusBadRequest, errors.New(tr("bad_request")))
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
				return stageURLDownload(ctx, t, spec, rawURL, "")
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
				t.logf(tr("install_confirmed_ipk"), staged.Filename, staged.SHA256)
				if err := runOpkgOperation(ctx, t, req); err != nil {
					return err
				}
				_ = removeStaging(staged.ID)
				return nil
			}
		case "catalog-update":
			fn = func(ctx context.Context, t *Task) error {
				return updateCatalogTask(ctx, t, spec)
			}
		case "catalog-install":
			cat, _, _ := loadCatalog()
			entry := cat.find(body.CatalogID)
			if entry == nil {
				writeErr(w, http.StatusBadRequest, fmt.Errorf(tr("catalog_no_entry"), body.CatalogID))
				return
			}
			confirmFeed := body.ConfirmFeed
			fn = func(ctx context.Context, t *Task) error {
				return installCatalogEntry(ctx, t, spec, entry, confirmFeed)
			}
		case "custom-command":
			command := body.Command
			if err := validateCustomCommand(command); err != nil {
				writeErr(w, http.StatusBadRequest, err)
				return
			}
			fn = func(ctx context.Context, t *Task) error {
				return runCustomCommand(ctx, t, spec, command)
			}
		default:
			writeErr(w, http.StatusBadRequest, fmt.Errorf(tr("action_not_allowed"), body.Action))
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
func stageURLDownload(ctx context.Context, t *Task, spec EgressSpec, rawURL, catalogID string) error {
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") {
		return errors.New(tr("ipk_url_scheme"))
	}
	lock, err := acquireSessionLock()
	if err != nil {
		return err
	}
	defer lock.Close()
	session := &egressSession{spec: spec, logf: t.logf}
	defer func() {
		if restored, err := session.close(); err != nil {
			t.Restored = tr("restore_fail", err.Error())
		} else {
			t.Restored = restored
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
	t.logf(tr("download_via"), spec.describe(), rawURL)
	res, err := dl.downloadToFile(ctx, rawURL, tmpPath, maxURLIPKBytes)
	if err != nil {
		if spec.Mode == "iface" && session.state == nil && isRoutingError(err) {
			t.logf(tr("download_no_route_retry"))
			if rerr := session.ensureRoute(); rerr == nil {
				res, err = dl.downloadToFile(ctx, rawURL, tmpPath, maxURLIPKBytes)
			}
		}
		if err != nil {
			return fmt.Errorf(tr("download_fail_no_fallback"), err)
		}
	}
	t.logf(tr("download_done"), res.Bytes, res.FinalURL)
	filename := filepath.Base(u.Path)
	source := "url"
	if catalogID != "" {
		source = "catalog"
	}
	staged, err := stageFile(tmpPath, filename, stagingMeta{Egress: &spec, CatalogID: catalogID, Source: source})
	if err != nil {
		os.Remove(tmpPath)
		return fmt.Errorf(tr("downloaded_not_ipk"), err)
	}
	os.Remove(tmpPath)
	t.StagingID = staged.ID
	t.logf(tr("staged_ipk"),
		staged.Filename, staged.Size, staged.SHA256,
		staged.Info.Package, staged.Info.Version, staged.Info.Architecture)
	t.logf(tr("staged_confirm_hint"))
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
		writeErr(w, http.StatusBadRequest, errors.New(tr("kind_invalid")))
		return
	}
	out, err := readOnlyOpkg(r.Context(), arg)
	if err != nil {
		writeErr(w, http.StatusInternalServerError,
			fmt.Errorf(tr("opkg_list_fail"), arg, err, strings.TrimSpace(out)))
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
		writeErr(w, http.StatusBadRequest, fmt.Errorf(tr("upload_fail"), maxUploadBytes>>20, err))
		return
	}
	defer file.Close()
	if !strings.HasSuffix(strings.ToLower(header.Filename), ".ipk") {
		writeErr(w, http.StatusBadRequest, errors.New(tr("only_ipk")))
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
	staged, err := stageFile(tmpPath, header.Filename, stagingMeta{Source: "upload"})
	os.Remove(tmpPath)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, staged)
}

func (ws *webServer) handleStaging(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	if id == "" {
		// Restore the pending confirmation after a page refresh.
		staged := latestStaging()
		if staged == nil {
			writeJSON(w, http.StatusOK, map[string]any{"staging": nil})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"staging": staged})
		return
	}
	staged, err := findStaging(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, err)
		return
	}
	writeJSON(w, http.StatusOK, staged)
}

// handleStagingDiscard drops a pending confirmation the user abandoned.
func (ws *webServer) handleStagingDiscard(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	var body struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, errors.New(tr("bad_request")))
		return
	}
	if t := tasks.get(); t != nil && t.Running {
		writeErr(w, http.StatusConflict, errors.New(tr("task_busy")))
		return
	}
	if err := removeStaging(body.ID); err != nil {
		writeErr(w, http.StatusNotFound, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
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
		writeErr(w, http.StatusBadRequest, errors.New(tr("bad_request")))
		return
	}
	cat, _, _ := loadCatalog()
	entry := cat.find(body.CatalogID)
	if entry == nil {
		writeErr(w, http.StatusBadRequest, fmt.Errorf(tr("catalog_no_entry"), body.CatalogID))
		return
	}
	arch := entwareArch()
	preview := map[string]any{
		"id": entry.ID, "name": entry.Name.get(curLang()), "method": entry.Method,
		"risk": entry.Risk.get(curLang()), "source": entry.Source.get(curLang()),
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
		if entry.InstallerURL != "" {
			preview["installer_url"] = entry.resolvedInstallerURL(arch)
		}
	case "feed":
		preview["packages"] = entry.Packages
	}
	writeJSON(w, http.StatusOK, preview)
}
