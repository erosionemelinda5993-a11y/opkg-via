package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Task is one user operation. Only one runs at a time (session lock).
type Task struct {
	ID        string     `json:"id"`
	Action    string     `json:"action"`
	Egress    EgressSpec `json:"egress"`
	StartedAt time.Time  `json:"started_at"`
	EndedAt   *time.Time `json:"ended_at,omitempty"`
	Running   bool       `json:"running"`
	Success   bool       `json:"success"`
	Error     string     `json:"error,omitempty"`
	Restored  string     `json:"restored,omitempty"`
	StagingID string     `json:"staging_id,omitempty"`

	mu     sync.Mutex
	lines  []string
	cancel context.CancelFunc
}

func (t *Task) logf(format string, args ...any) {
	line := time.Now().Format("15:04:05") + " " + fmt.Sprintf(format, args...)
	t.mu.Lock()
	t.lines = append(t.lines, line)
	if len(t.lines) > 4000 {
		t.lines = t.lines[len(t.lines)-4000:]
	}
	t.mu.Unlock()
}

func (t *Task) snapshot(since int) (map[string]any, int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if since < 0 || since > len(t.lines) {
		since = 0
	}
	lines := append([]string{}, t.lines[since:]...)
	return map[string]any{
		"id": t.ID, "action": t.Action, "egress": t.Egress.redacted(),
		"running": t.Running, "success": t.Success, "error": t.Error,
		"restored": t.Restored, "staging_id": t.StagingID,
		"started_at": t.StartedAt.Format(time.RFC3339),
		"lines":      lines,
	}, len(t.lines)
}

type taskManager struct {
	mu      sync.Mutex
	current *Task
	last    *Task
}

var tasks = &taskManager{}

func (m *taskManager) start(action string, spec EgressSpec, fn func(ctx context.Context, t *Task) error) (*Task, error) {
	m.mu.Lock()
	if m.current != nil && m.current.Running {
		m.mu.Unlock()
		return nil, errors.New(tr("task_busy"))
	}
	id, err := randomToken()
	if err != nil {
		m.mu.Unlock()
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	t := &Task{
		ID: id[:12], Action: action, Egress: spec,
		StartedAt: time.Now(), Running: true, cancel: cancel,
	}
	m.current = t
	m.mu.Unlock()
	go func() {
		err := fn(ctx, t)
		now := time.Now()
		t.mu.Lock()
		t.Running = false
		t.EndedAt = &now
		if err != nil {
			t.Success = false
			t.Error = err.Error()
			t.lines = append(t.lines, time.Now().Format("15:04:05")+" "+tr("task_failed", err.Error()))
		} else {
			t.Success = true
			t.lines = append(t.lines, time.Now().Format("15:04:05")+" "+tr("task_done"))
		}
		t.mu.Unlock()
		m.mu.Lock()
		m.last = t
		if m.current == t {
			m.current = nil
		}
		m.mu.Unlock()
		cancel()
	}()
	return t, nil
}

func (m *taskManager) get() *Task {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.current != nil {
		return m.current
	}
	return m.last
}

func (m *taskManager) cancelCurrent() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.current != nil && m.current.Running && m.current.cancel != nil {
		m.current.cancel()
		return true
	}
	return false
}

// acquireSessionLock takes an exclusive flock so CLI and Web operations (and
// two browser tabs) cannot interleave opkg runs.
func acquireSessionLock() (*os.File, error) {
	if err := os.MkdirAll(dataDir(), 0o755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(dataDir(), "session.lock"),
		os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, errors.New(tr("session_lock_busy"))
	}
	return f, nil
}

type opkgRequest struct {
	Action       string // update | install | upgrade | upgrade-all | install-file
	Packages     []string
	FilePath     string // install-file
	SkipUpdate   bool
	Egress       EgressSpec
	ProbeTarget  string // default https://bin.entware.net/
	DownloadOnly bool   // internal phase marker not used externally
}

// runOpkgOperation executes one full temporary-egress opkg session and always
// restores default egress afterwards.
func runOpkgOperation(ctx context.Context, t *Task, req opkgRequest) error {
	spec := req.Egress
	if err := spec.normalize(); err != nil {
		return err
	}
	if err := validatePackageNames(req.Packages); err != nil {
		return err
	}
	switch req.Action {
	case "update", "install", "upgrade", "upgrade-all", "install-file":
	default:
		return fmt.Errorf(tr("opkg_action_not_allowed"), req.Action)
	}
	if (req.Action == "install" || req.Action == "upgrade") && len(req.Packages) == 0 && req.Action == "install" {
		return errors.New(tr("fill_packages"))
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

	t.logf(tr("task_start"), req.Action, spec.describe())
	if spec.AllowInsecure {
		t.logf(tr("warn_insecure"))
	}

	// Preflight for iface mode: bound probe first; only a routing failure
	// triggers the temporary oif rule.
	if spec.Mode == "iface" {
		target := req.ProbeTarget
		if target == "" {
			target = os.Getenv("OPKG_VIA_PROBE_TARGET")
		}
		if target == "" {
			target = "https://bin.entware.net/"
		}
		dl, err := newDownloader(spec, t.logf)
		if err != nil {
			return err
		}
		probe := dl.probe(ctx, target)
		if !probe.OK {
			if isRoutingError(errors.New(probe.Error)) {
				t.logf(tr("probe_no_route"), probe.Error)
				if err := session.ensureRoute(); err != nil {
					return err
				}
				probe = dl.probe(ctx, target)
			}
		}
		if !probe.OK {
			return fmt.Errorf(tr("probe_fail_no_fallback"), spec.describe(), probe.Error)
		}
		t.logf(tr("probe_pass_log"),
			target, probe.StatusCode, probe.SourceAddr, probe.ResolvedIP, probe.ElapsedMS)
	}

	// Session directory with wget shim symlink.
	sessDir, err := os.MkdirTemp(dataDir(), "session-")
	if err != nil {
		// dataDir may not exist yet on first CLI use.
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
	cacheDir := filepath.Join(sessDir, "cache")
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		return err
	}

	env := buildOpkgEnv(sessDir, spec)

	run := func(args ...string) error {
		return runOpkgCommand(ctx, t, env, args...)
	}

	if !req.SkipUpdate && req.Action != "update" {
		t.logf(tr("run_opkg_update"))
		if err := run("update"); err != nil {
			return fmt.Errorf(tr("opkg_update_fail"), err)
		}
	}
	switch req.Action {
	case "update":
		if req.SkipUpdate {
			t.logf(tr("skip_update_nothing"))
			return nil
		}
		t.logf(tr("run_opkg_update"))
		return run("update")
	case "install", "upgrade", "upgrade-all", "install-file":
		var sub string
		var targets []string
		switch req.Action {
		case "install":
			sub, targets = "install", req.Packages
		case "upgrade":
			sub, targets = "upgrade", req.Packages
		case "upgrade-all":
			sub = "upgrade"
		case "install-file":
			sub, targets = "install", []string{req.FilePath}
		}
		// Phase 1: download everything (through the selected egress).
		dlArgs := append([]string{"--download-only", "--cache", cacheDir, sub}, targets...)
		t.logf(tr("download_all_first"), strings.Join(dlArgs, " "))
		if err := run(dlArgs...); err != nil {
			// Some opkg builds reject --download-only with a local file;
			// fall through to direct install only in that case, still via
			// the shim (never direct egress).
			if req.Action != "install-file" {
				return fmt.Errorf(tr("download_phase_fail"), err)
			}
			t.logf(tr("download_only_fallback"), err)
		} else {
			t.logf(tr("download_done_install"))
		}
		instArgs := append([]string{"--cache", cacheDir, sub}, targets...)
		t.logf(tr("run_opkg"), strings.Join(instArgs, " "))
		if err := run(instArgs...); err != nil {
			return fmt.Errorf(tr("install_phase_fail"), err)
		}
		return nil
	}
	return nil
}

func buildOpkgEnv(sessDir string, spec EgressSpec) []string {
	env := []string{}
	for _, kv := range os.Environ() {
		key := strings.SplitN(kv, "=", 2)[0]
		switch strings.ToLower(key) {
		case "http_proxy", "https_proxy", "ftp_proxy", "all_proxy":
			continue // egress is explicit; never inherit proxy env
		}
		if strings.HasPrefix(key, "OPKG_VIA_") && key != "OPKG_VIA_DATA_DIR" && key != "OPKG_VIA_CONFIG" {
			continue
		}
		env = append(env, kv)
	}
	path := sessDir + ":/opt/sbin:/opt/bin:/opt/usr/sbin:/opt/usr/bin:/sbin:/bin:/usr/sbin:/usr/bin"
	env = append(env, "PATH="+path)
	env = append(env, spec.env()...)
	return env
}

func runOpkgCommand(ctx context.Context, t *Task, env []string, args ...string) error {
	cmd := exec.CommandContext(ctx, opkgBinary(), args...)
	cmd.Env = env
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		return fmt.Errorf(tr("start_opkg_fail"), err)
	}
	// Kill the whole process group on cancellation.
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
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
		t.logf("opkg: %s", scanner.Text())
	}
	err = cmd.Wait()
	close(done)
	if ctx.Err() != nil {
		return errors.New(tr("op_cancelled"))
	}
	return err
}

// readOnlyOpkg runs list-upgradable / list-installed / print-architecture.
func readOnlyOpkg(ctx context.Context, args ...string) (string, error) {
	allowed := map[string]bool{
		"list-upgradable": true, "list-installed": true,
		"print-architecture": true, "list": true,
	}
	if len(args) == 0 || !allowed[args[0]] {
		return "", fmt.Errorf(tr("readonly_not_allowed"), args)
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, opkgBinary(), args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), err
	}
	return string(out), nil
}

// feedList parses src/gz lines from opkg.conf and opkg/*.conf.
func feedList() []string {
	var feeds []string
	files := []string{filepath.Join(opkgConfDir(), "opkg.conf")}
	if entries, err := os.ReadDir(filepath.Join(opkgConfDir(), "opkg")); err == nil {
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".conf") {
				files = append(files, filepath.Join(opkgConfDir(), "opkg", e.Name()))
			}
		}
	}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			fields := strings.Fields(strings.TrimSpace(line))
			if len(fields) >= 3 && (fields[0] == "src/gz" || fields[0] == "src") {
				feeds = append(feeds, fields[1]+" "+fields[2])
			}
		}
	}
	return feeds
}

func diskFree(path string) (free, total uint64) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, 0
	}
	return st.Bavail * uint64(st.Bsize), st.Blocks * uint64(st.Bsize)
}

func sha256File(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}
