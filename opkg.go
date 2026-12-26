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
		"id": t.ID, "action": t.Action, "egress": t.Egress,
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
		return nil, errors.New("已有操作正在进行，请等待完成或先取消")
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
			t.lines = append(t.lines, time.Now().Format("15:04:05")+" 操作失败: "+err.Error())
		} else {
			t.Success = true
			t.lines = append(t.lines, time.Now().Format("15:04:05")+" 操作完成")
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
		return nil, errors.New("另一个 opkg-via 操作正在进行（会话锁被占用）")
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
		return fmt.Errorf("不允许的 opkg 操作: %q", req.Action)
	}
	if (req.Action == "install" || req.Action == "upgrade") && len(req.Packages) == 0 && req.Action == "install" {
		return errors.New("请填写要安装的包名")
	}
	lock, err := acquireSessionLock()
	if err != nil {
		return err
	}
	defer lock.Close()
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)

	if note, err := cleanupStaleState(); err != nil {
		t.logf("清理残留临时规则时出错: %v", err)
	} else if note != "" {
		t.logf("%s", note)
	}

	session := &egressSession{spec: spec, logf: t.logf}
	restored := "出口选择仅本次有效，未做常驻更改（已恢复默认）"
	defer func() {
		if err := session.close(); err != nil {
			t.logf("恢复默认出口时出错: %v", err)
			t.Restored = "恢复默认失败: " + err.Error()
		} else if session.state == nil {
			t.Restored = restored
		}
	}()
	// Wrap close logging to capture the restored message.
	origLogf := session.logf
	session.logf = func(format string, args ...any) {
		msg := fmt.Sprintf(format, args...)
		if strings.Contains(msg, "已恢复默认") {
			restored = msg
			t.Restored = msg
		}
		origLogf("%s", msg)
	}

	t.logf("开始操作 %s，出口: %s（仅本次有效）", req.Action, spec.describe())
	if spec.AllowInsecure {
		t.logf("警告: 本次操作已显式允许不校验证书")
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
				t.logf("绑定网口预检无路由（%s），添加临时 oif 规则后重试", probe.Error)
				if err := session.ensureRoute(); err != nil {
					return err
				}
				probe = dl.probe(ctx, target)
			}
		}
		if !probe.OK {
			return fmt.Errorf("出口预检失败（%s）: %s。未回退直连", spec.describe(), probe.Error)
		}
		t.logf("预检通过: %s -> HTTP %d，源地址 %s，解析 IP %s，耗时 %dms",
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
		t.logf("执行 opkg update")
		if err := run("update"); err != nil {
			return fmt.Errorf("opkg update 失败: %w", err)
		}
	}
	switch req.Action {
	case "update":
		if req.SkipUpdate {
			t.logf("已跳过 update（无事可做）")
			return nil
		}
		t.logf("执行 opkg update")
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
		t.logf("先下载全部包: opkg %s", strings.Join(dlArgs, " "))
		if err := run(dlArgs...); err != nil {
			// Some opkg builds reject --download-only with a local file;
			// fall through to direct install only in that case, still via
			// the shim (never direct egress).
			if req.Action != "install-file" {
				return fmt.Errorf("下载阶段失败，未安装任何包: %w", err)
			}
			t.logf("download-only 阶段失败（%v），改为直接安装本地文件，依赖仍经所选出口下载", err)
		} else {
			t.logf("下载完成，开始安装")
		}
		instArgs := append([]string{"--cache", cacheDir, sub}, targets...)
		t.logf("执行 opkg %s", strings.Join(instArgs, " "))
		if err := run(instArgs...); err != nil {
			return fmt.Errorf("安装阶段失败: %w", err)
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
		return fmt.Errorf("启动 opkg 失败: %w", err)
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
		return errors.New("操作已取消")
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
		return "", fmt.Errorf("不允许的只读命令: %v", args)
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
