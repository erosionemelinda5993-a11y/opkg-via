package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func jsonUnmarshal(data []byte, v any) error { return json.Unmarshal(data, v) }

func main() {
	argv0 := filepath.Base(os.Args[0])
	if argv0 == "wget" {
		os.Exit(runWgetShim(os.Args[1:]))
	}
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "serve":
		err = cmdServe()
	case "ifaces":
		err = cmdIfaces()
	case "probe":
		err = cmdProbe(os.Args[2:])
	case "run":
		err = cmdRun(os.Args[2:])
	case "fetch":
		err = cmdFetch(os.Args[2:])
	case "cleanup":
		err = cmdCleanup()
	case "passwd":
		err = cmdPasswd(os.Args[2:])
	case "init-config":
		err = cmdInitConfig()
	case "version":
		fmt.Printf("opkg-via %s (%s)\n", version, entwareArch())
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "错误:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `opkg-via - Entware 借道更新（临时选择出口，完成后恢复默认）

用法:
  opkg-via serve                     启动 Web UI
  opkg-via ifaces                    列出网口
  opkg-via probe [--iface 网口|--proxy URL] [目标URL]
  opkg-via run [--iface 网口|--proxy URL] [--skip-update] [--dns IP,IP]
               [--allow-insecure] -- update|install 包...|upgrade [包...]
  opkg-via fetch [--iface 网口|--proxy URL] -O 文件 URL
  opkg-via cleanup                   清理残留临时规则
  opkg-via passwd [--random]         重置 Web UI 密码（默认从 stdin 读一行）
  opkg-via init-config               首次生成配置与初始密码（已有则不重置）
  opkg-via version
`)
}

func cmdServe() error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	return serveWeb(ctx)
}

func cmdIfaces() error {
	for _, f := range listIfaces() {
		state := "down"
		if f.Up {
			state = "up"
		}
		fmt.Printf("%-12s %-4s MTU %-5d %-22s %s", f.Name, state, f.MTU, f.Hint,
			strings.Join(f.Addrs, ", "))
		if f.Warning != "" {
			fmt.Printf("  [警告: %s]", f.Warning)
		}
		fmt.Println()
	}
	return nil
}

type egressFlags struct {
	iface         string
	proxy         string
	dns           string
	allowInsecure bool
	skipUpdate    bool
}

func addEgressFlags(fs *flag.FlagSet, ef *egressFlags) {
	fs.StringVar(&ef.iface, "iface", "", "借道网口名（如 nwg0）")
	fs.StringVar(&ef.proxy, "proxy", "", "代理 URL（socks5:// 或 http://）")
	fs.StringVar(&ef.dns, "dns", "", "自定义 DNS，逗号分隔（网口模式）")
	fs.BoolVar(&ef.allowInsecure, "allow-insecure", false, "本次允许不校验证书")
}

func (ef *egressFlags) spec() (EgressSpec, error) {
	spec := EgressSpec{Mode: "default", AllowInsecure: ef.allowInsecure}
	if ef.iface != "" && ef.proxy != "" {
		return spec, errors.New("--iface 与 --proxy 只能选一个")
	}
	if ef.iface != "" {
		spec.Mode, spec.Iface = "iface", ef.iface
	}
	if ef.proxy != "" {
		spec.Mode, spec.Proxy = "proxy", ef.proxy
	}
	if ef.dns != "" {
		spec.DNS = strings.Split(ef.dns, ",")
	}
	if err := spec.normalize(); err != nil {
		return spec, err
	}
	return spec, nil
}

func cmdProbe(args []string) error {
	fs := flag.NewFlagSet("probe", flag.ContinueOnError)
	var ef egressFlags
	addEgressFlags(fs, &ef)
	if err := fs.Parse(args); err != nil {
		return err
	}
	spec, err := ef.spec()
	if err != nil {
		return err
	}
	target := "https://bin.entware.net/"
	if fs.NArg() > 0 {
		target = fs.Arg(0)
	}
	lock, err := acquireSessionLock()
	if err != nil {
		return err
	}
	defer lock.Close()
	logf := func(format string, args ...any) { fmt.Printf(format+"\n", args...) }
	session := &egressSession{spec: spec, logf: logf}
	defer func() { _, _ = session.close() }()
	dl, err := newDownloader(spec, logf)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	res := dl.probe(ctx, target)
	if !res.OK && spec.Mode == "iface" && isRoutingError(errors.New(res.Error)) {
		fmt.Println("绑定网口预检无路由，添加临时 oif 规则后重试")
		if err := session.ensureRoute(); err != nil {
			return err
		}
		res = dl.probe(ctx, target)
	}
	fmt.Printf("目标 %s\n出口 %s\nHTTP %d\n源地址 %s\n解析 IP %s\n耗时 %dms\n",
		res.Target, res.Egress, res.StatusCode, res.SourceAddr, res.ResolvedIP, res.ElapsedMS)
	if !res.OK {
		return fmt.Errorf("预检失败: %s", res.Error)
	}
	fmt.Println("预检通过")
	return nil
}

func cmdRun(args []string) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	var ef egressFlags
	addEgressFlags(fs, &ef)
	fs.BoolVar(&ef.skipUpdate, "skip-update", false, "跳过 opkg update")
	if err := fs.Parse(args); err != nil {
		return err
	}
	spec, err := ef.spec()
	if err != nil {
		return err
	}
	rest := fs.Args()
	if len(rest) == 0 {
		return errors.New("缺少 opkg 操作（update|install|upgrade）")
	}
	action := rest[0]
	pkgs := rest[1:]
	switch action {
	case "update":
		if len(pkgs) > 0 {
			return errors.New("update 不接受包名")
		}
	case "install":
		if len(pkgs) == 0 {
			return errors.New("install 需要包名")
		}
	case "upgrade":
		// no packages = upgrade all
		if len(pkgs) == 0 {
			action = "upgrade-all"
		}
	default:
		return fmt.Errorf("不允许的操作 %q（只允许 update/install/upgrade）", action)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	t := &Task{Action: action, Egress: spec, StartedAt: time.Now(), Running: true}
	// Stream task log to stdout.
	done := make(chan struct{})
	go func() {
		since := 0
		for {
			select {
			case <-done:
				return
			case <-time.After(200 * time.Millisecond):
				snap, next := t.snapshot(since)
				for _, line := range snap["lines"].([]string) {
					fmt.Println(line)
				}
				since = next
			}
		}
	}()
	err = runOpkgOperation(ctx, t, opkgRequest{
		Action: action, Packages: pkgs, SkipUpdate: ef.skipUpdate, Egress: spec,
	})
	close(done)
	snap, _ := t.snapshot(0)
	_ = snap
	if t.Restored != "" {
		fmt.Println(t.Restored)
	}
	return err
}

func cmdFetch(args []string) error {
	fs := flag.NewFlagSet("fetch", flag.ContinueOnError)
	var ef egressFlags
	addEgressFlags(fs, &ef)
	out := fs.String("O", "", "输出文件（- 为 stdout）")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *out == "" || fs.NArg() != 1 {
		return errors.New("用法: opkg-via fetch [--iface 网口] -O 文件 URL")
	}
	spec, err := ef.spec()
	if err != nil {
		return err
	}
	lock, err := acquireSessionLock()
	if err != nil {
		return err
	}
	defer lock.Close()
	logf := func(format string, args ...any) { fmt.Fprintf(os.Stderr, format+"\n", args...) }
	session := &egressSession{spec: spec, logf: logf}
	defer func() { _, _ = session.close() }()
	dl, err := newDownloader(spec, logf)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	res, err := dl.downloadToFile(ctx, fs.Arg(0), *out, 0)
	if err != nil && spec.Mode == "iface" && session.state == nil && isRoutingError(err) {
		logf("下载无路由，添加临时 oif 规则后重试")
		if rerr := session.ensureRoute(); rerr == nil {
			res, err = dl.downloadToFile(ctx, fs.Arg(0), *out, 0)
		}
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "已下载 %d 字节到 %s（源地址 %s）\n", res.Bytes, *out, res.SourceAddr)
	return nil
}

func cmdCleanup() error {
	note, err := cleanupStaleState()
	if err != nil {
		return err
	}
	if note == "" {
		fmt.Println("无残留临时规则，出口为系统默认")
	} else {
		fmt.Println(note)
	}
	return nil
}

func cmdPasswd(args []string) error {
	fs := flag.NewFlagSet("passwd", flag.ContinueOnError)
	random := fs.Bool("random", false, "生成随机密码并写入 initial-password")
	if err := fs.Parse(args); err != nil {
		return err
	}
	var pw string
	if *random {
		var err error
		pw, err = randomPassword()
		if err != nil {
			return err
		}
	} else {
		fmt.Fprint(os.Stderr, "输入新密码（一行）: ")
		reader := bufio.NewReader(os.Stdin)
		line, err := reader.ReadString('\n')
		if err != nil && line == "" {
			return err
		}
		pw = strings.TrimRight(line, "\r\n")
		if len(pw) < 8 {
			return errors.New("密码至少 8 位")
		}
	}
	if err := setPassword(pw); err != nil {
		return err
	}
	if *random {
		pwFile := filepath.Join(configDir(), "initial-password")
		if err := os.WriteFile(pwFile, []byte(pw+"\n"), 0o600); err != nil {
			return err
		}
		fmt.Printf("新密码已写入 %s\n", pwFile)
	} else {
		fmt.Println("密码已更新")
	}
	return nil
}

func cmdInitConfig() error {
	created, pwFile, err := initConfig()
	if err != nil {
		return err
	}
	if created {
		fmt.Printf("已生成配置 %s，初始密码在 %s\n", configPath(), pwFile)
	} else {
		fmt.Printf("配置已存在 %s，未重置密码（初始密码文件 %s）\n", configPath(), pwFile)
	}
	return nil
}

// --- wget shim mode ---

type wgetArgs struct {
	output      string
	url         string
	noCheckCert bool
	timeoutSec  int
	proxyOn     bool
	spider      bool
	bindAddress string
}

func parseWgetArgs(args []string) (*wgetArgs, error) {
	wa := &wgetArgs{}
	var positional []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "-q" || arg == "--quiet":
			// ignore
		case arg == "--no-check-certificate":
			wa.noCheckCert = true
		case arg == "--timeout":
			if i+1 >= len(args) {
				return nil, errors.New("--timeout 缺少参数")
			}
			i++
			wa.timeoutSec, _ = strconv.Atoi(args[i])
		case strings.HasPrefix(arg, "--timeout="):
			wa.timeoutSec, _ = strconv.Atoi(strings.TrimPrefix(arg, "--timeout="))
		case arg == "-T":
			// GNU wget short timeout, used by installer scripts
			// (e.g. keenetic-entware-extras fallback downloads).
			if i+1 >= len(args) {
				return nil, errors.New("-T 缺少参数")
			}
			i++
			wa.timeoutSec, _ = strconv.Atoi(args[i])
		case strings.HasPrefix(arg, "-T") && len(arg) > 2:
			wa.timeoutSec, _ = strconv.Atoi(arg[2:])
		case arg == "--tries":
			if i+1 >= len(args) {
				return nil, errors.New("--tries 缺少参数")
			}
			i++ // retry count: downloader has its own bounded retries
		case strings.HasPrefix(arg, "--tries="):
			// accepted, see above
		case arg == "--spider":
			wa.spider = true
		case arg == "--bind-address":
			if i+1 >= len(args) {
				return nil, errors.New("--bind-address 缺少参数")
			}
			i++
			wa.bindAddress = args[i]
		case strings.HasPrefix(arg, "--bind-address="):
			wa.bindAddress = strings.TrimPrefix(arg, "--bind-address=")
		case arg == "-Y":
			if i+1 >= len(args) {
				return nil, errors.New("-Y 缺少参数")
			}
			i++
			wa.proxyOn = args[i] == "on"
		case arg == "-O":
			if i+1 >= len(args) {
				return nil, errors.New("-O 缺少参数")
			}
			i++
			wa.output = args[i]
		case strings.HasPrefix(arg, "-O") && len(arg) > 2:
			wa.output = arg[2:]
		case strings.HasPrefix(arg, "-"):
			// Unknown flag from opkg: refuse rather than guess.
			return nil, fmt.Errorf("wget shim 不支持的参数: %s", arg)
		default:
			positional = append(positional, arg)
		}
	}
	if len(positional) != 1 {
		return nil, fmt.Errorf("wget shim 期望 1 个 URL，得到 %d 个", len(positional))
	}
	wa.url = positional[0]
	if wa.output == "" {
		wa.output = filepath.Base(strings.Split(wa.url, "?")[0])
		if wa.output == "" || wa.output == "." || wa.output == "/" {
			wa.output = "index.html"
		}
	}
	return wa, nil
}

func runWgetShim(args []string) int {
	wa, err := parseWgetArgs(args)
	if err != nil {
		fmt.Fprintln(os.Stderr, "wget(opkg-via shim):", err)
		return 2
	}
	spec := egressFromEnv()
	if err := spec.normalize(); err != nil {
		fmt.Fprintln(os.Stderr, "wget(opkg-via shim): 出口规格不合法:", err)
		return 2
	}
	logf := func(format string, args ...any) {
		fmt.Fprintf(os.Stderr, "wget(opkg-via): "+format+"\n", args...)
	}
	if wa.noCheckCert && !spec.AllowInsecure {
		logf("opkg 要求 --no-check-certificate，但本次操作未显式允许，仍校验证书")
	}
	if wa.proxyOn {
		logf("忽略 opkg 的代理设置，出口按本次选择: %s", spec.describe())
	}
	if wa.bindAddress != "" {
		if spec.Mode == "default" {
			// Honoring bind-address would need a local-address dialer;
			// ignoring it would silently go direct instead of via the
			// tunnel the caller asked for. Refuse, fail-closed.
			fmt.Fprintln(os.Stderr, "wget(opkg-via shim): --bind-address 在默认出口下不受支持，已拒绝（避免静默直连）；请在面板选择借道网口后重试")
			return 2
		}
		logf("忽略脚本的 --bind-address=%s，出口按本次选择: %s", wa.bindAddress, spec.describe())
	}
	dl, err := newDownloader(spec, logf)
	if err != nil {
		fmt.Fprintln(os.Stderr, "wget(opkg-via shim):", err)
		return 1
	}
	ctx := context.Background()
	if wa.timeoutSec > 0 {
		// opkg timeout is per-read in GNU wget; use a generous overall cap
		// so large packages on slow tunnels are not killed mid-download.
		overall := time.Duration(wa.timeoutSec)*time.Second*20 + 10*time.Minute
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, overall)
		defer cancel()
	}
	if wa.spider {
		// Existence check only: probe via the selected egress, save nothing.
		if res := dl.probe(ctx, wa.url); !res.OK {
			fmt.Fprintln(os.Stderr, "wget(opkg-via shim): spider 失败:", res.Error)
			return 4
		}
		return 0
	}
	if _, err := dl.downloadToFile(ctx, wa.url, wa.output, 0); err != nil {
		fmt.Fprintln(os.Stderr, "wget(opkg-via shim): 下载失败:", err)
		// GNU wget exit code 4 = network failure; opkg reports it.
		return 4
	}
	return 0
}
