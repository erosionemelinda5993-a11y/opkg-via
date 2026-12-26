package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

//go:embed catalog.json
var embeddedCatalog []byte

const catalogRemoteURL = "https://raw.githubusercontent.com/erosionemelinda5993-a11y/opkg-via/main/catalog.json"
const maxCatalogBytes = 2 << 20

var catalogCategories = map[string]bool{
	"代理与 VPN": true, "DNS 与广告过滤": true, "下载与文件共享": true,
	"系统工具": true, "开发运行环境": true, "中文汉化项目": true,
}

var catalogArchs = map[string]bool{
	"mipsel-3.4": true, "aarch64-3.10": true, "mips-3.4": true,
}

type catalogEntry struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Category      string   `json:"category"`
	Description   string   `json:"description"`
	Method        string   `json:"method"` // feed | thirdparty-feed | ipk-url | script-link
	Packages      []string `json:"packages,omitempty"`
	URL           string   `json:"url,omitempty"`
	Homepage      string   `json:"homepage,omitempty"`
	Architectures []string `json:"architectures"`
	SizeHint      string   `json:"size_hint,omitempty"`
	Risk          string   `json:"risk,omitempty"`
	Source        string   `json:"source,omitempty"`
	// thirdparty-feed only:
	FeedName        string `json:"feed_name,omitempty"`
	FeedURLTemplate string `json:"feed_url_template,omitempty"`
	FeedConfFile    string `json:"feed_conf_file,omitempty"`
}

type catalog struct {
	SchemaVersion int            `json:"schema_version"`
	UpdatedAt     string         `json:"updated_at"`
	Entries       []catalogEntry `json:"entries"`
}

var (
	catalogIDRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	feedNameRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$`)
	feedConfRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\.conf$`)
	placeholderRe = regexp.MustCompile(`\{[a-z_]+\}`)
)

// parseCatalog strictly validates structure. Unknown fields are ignored,
// but any missing/invalid required field rejects the whole catalog: a
// tampered remote catalog must never turn into shell commands, so every
// installable value (package names, feed template, URL) is whitelisted here.
func parseCatalog(data []byte) (*catalog, error) {
	if len(data) == 0 || len(data) > maxCatalogBytes {
		return nil, fmt.Errorf("清单大小不合法: %d 字节", len(data))
	}
	// Decode into raw maps first so type errors are caught per-field and
	// required-field presence can be checked exactly.
	var raw struct {
		SchemaVersion *int              `json:"schema_version"`
		UpdatedAt     *string           `json:"updated_at"`
		Entries       []json.RawMessage `json:"entries"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("清单 JSON 解析失败: %w", err)
	}
	if raw.SchemaVersion == nil || *raw.SchemaVersion != 1 {
		return nil, errors.New("清单 schema_version 缺失或不支持（应为 1）")
	}
	if raw.UpdatedAt == nil || strings.TrimSpace(*raw.UpdatedAt) == "" {
		return nil, errors.New("清单 updated_at 缺失")
	}
	if len(raw.Entries) == 0 || len(raw.Entries) > 500 {
		return nil, fmt.Errorf("清单条目数不合法: %d", len(raw.Entries))
	}
	cat := &catalog{SchemaVersion: 1, UpdatedAt: *raw.UpdatedAt}
	seen := map[string]bool{}
	for i, rawEntry := range raw.Entries {
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(rawEntry, &fields); err != nil {
			return nil, fmt.Errorf("清单第 %d 条不是对象", i+1)
		}
		for _, req := range []string{"id", "name", "category", "description", "method", "architectures"} {
			if _, ok := fields[req]; !ok {
				return nil, fmt.Errorf("清单第 %d 条缺少必填字段 %s", i+1, req)
			}
		}
		var e catalogEntry
		if err := json.Unmarshal(rawEntry, &e); err != nil {
			return nil, fmt.Errorf("清单第 %d 条字段类型错误: %w", i+1, err)
		}
		if err := validateCatalogEntry(&e); err != nil {
			return nil, fmt.Errorf("清单条目 %q 不合法: %w", e.ID, err)
		}
		if seen[e.ID] {
			return nil, fmt.Errorf("清单条目 id 重复: %s", e.ID)
		}
		seen[e.ID] = true
		cat.Entries = append(cat.Entries, e)
	}
	return cat, nil
}

func validateCatalogEntry(e *catalogEntry) error {
	if !catalogIDRe.MatchString(e.ID) {
		return fmt.Errorf("id 不合法: %q", e.ID)
	}
	if strings.TrimSpace(e.Name) == "" || strings.TrimSpace(e.Description) == "" {
		return errors.New("name/description 不能为空")
	}
	if !catalogCategories[e.Category] {
		return fmt.Errorf("未知分类: %q", e.Category)
	}
	if len(e.Architectures) == 0 {
		return errors.New("architectures 不能为空")
	}
	for _, a := range e.Architectures {
		if !catalogArchs[a] {
			return fmt.Errorf("未知架构: %q", a)
		}
	}
	if e.Homepage != "" {
		if err := validateHTTPSURL(e.Homepage); err != nil {
			return fmt.Errorf("homepage 不合法: %w", err)
		}
	}
	switch e.Method {
	case "feed":
		if len(e.Packages) == 0 || len(e.Packages) > 8 {
			return errors.New("feed 条目必须有 1–8 个包名")
		}
		if err := validatePackageNames(e.Packages); err != nil {
			return err
		}
	case "thirdparty-feed":
		if len(e.Packages) == 0 || len(e.Packages) > 8 {
			return errors.New("thirdparty-feed 条目必须有 1–8 个包名")
		}
		if err := validatePackageNames(e.Packages); err != nil {
			return err
		}
		if !feedNameRe.MatchString(e.FeedName) {
			return fmt.Errorf("feed_name 不合法: %q", e.FeedName)
		}
		if !feedConfRe.MatchString(e.FeedConfFile) || strings.Contains(e.FeedConfFile, "..") {
			return fmt.Errorf("feed_conf_file 不合法: %q", e.FeedConfFile)
		}
		if err := validateFeedTemplate(e.FeedURLTemplate); err != nil {
			return err
		}
	case "ipk-url", "script-link":
		if err := validateHTTPSURL(e.URL); err != nil {
			return fmt.Errorf("url 不合法: %w", err)
		}
		// Only {arch} placeholder is allowed in download URLs.
		for _, ph := range placeholderRe.FindAllString(e.URL, -1) {
			if ph != "{arch}" {
				return fmt.Errorf("url 含不允许的占位符: %s", ph)
			}
		}
	default:
		return fmt.Errorf("未知安装方式: %q", e.Method)
	}
	return nil
}

func validateHTTPSURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("应为 https URL: %q", raw)
	}
	if u.User != nil {
		return errors.New("URL 不得含用户信息")
	}
	return nil
}

func validateFeedTemplate(tmpl string) error {
	if tmpl == "" {
		return errors.New("feed_url_template 缺失")
	}
	for _, ph := range placeholderRe.FindAllString(tmpl, -1) {
		if ph != "{arch}" && ph != "{repo_arch}" {
			return fmt.Errorf("feed_url_template 含不允许的占位符: %s", ph)
		}
	}
	probe := strings.NewReplacer("{arch}", "aarch64-3.10", "{repo_arch}", "aarch64-k3.10").Replace(tmpl)
	u, err := url.Parse(probe)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return fmt.Errorf("feed_url_template 不是合法 http(s) URL: %q", tmpl)
	}
	if u.User != nil || strings.ContainsAny(probe, " \t\n\r;|&$`\"'\\") {
		return errors.New("feed_url_template 含不允许的字符")
	}
	return nil
}

// feedConfContent renders the exact opkg feed config line for this router.
// repo_arch maps aarch64-3.10 -> aarch64-k3.10 (Entware directory naming).
func (e *catalogEntry) feedConfContent(arch string) string {
	repoArch := strings.Replace(arch, "-3", "-k3", 1)
	feedURL := strings.NewReplacer("{arch}", arch, "{repo_arch}", repoArch).Replace(e.FeedURLTemplate)
	return fmt.Sprintf("src/gz %s %s\n", e.FeedName, feedURL)
}

func (e *catalogEntry) resolvedURL(arch string) string {
	return strings.ReplaceAll(e.URL, "{arch}", arch)
}

func (e *catalogEntry) archSupported(arch string) bool {
	for _, a := range e.Architectures {
		if a == arch {
			return true
		}
	}
	return false
}

func catalogCachePath() string { return filepath.Join(dataDir(), "catalog.json") }

// loadCatalog prefers a previously downloaded catalog in the data dir and
// falls back to the embedded copy. An invalid downloaded copy is reported
// via the returned note, never silently used.
func loadCatalog() (cat *catalog, source string, note string) {
	if data, err := os.ReadFile(catalogCachePath()); err == nil {
		if parsed, err := parseCatalog(data); err == nil {
			return parsed, "downloaded", ""
		} else {
			note = "已下载的清单校验失败（" + err.Error() + "），已改用内置清单"
		}
	}
	parsed, err := parseCatalog(embeddedCatalog)
	if err != nil {
		// Embedded catalog is build-time data; this is a programming error.
		panic("embedded catalog invalid: " + err.Error())
	}
	return parsed, "embedded", note
}

func (c *catalog) find(id string) *catalogEntry {
	for i := range c.Entries {
		if c.Entries[i].ID == id {
			return &c.Entries[i]
		}
	}
	return nil
}

// parseOpkgList parses `opkg list-installed` ("name - version - desc") and
// `opkg list-upgradable` ("name - old - new") output into name -> versions.
func parseOpkgList(out string) map[string][]string {
	result := map[string][]string{}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.Split(line, " - ")
		name := strings.TrimSpace(parts[0])
		if !packageNameRe.MatchString(name) {
			continue
		}
		var versions []string
		for _, p := range parts[1:] {
			versions = append(versions, strings.TrimSpace(p))
		}
		result[name] = versions
	}
	return result
}

type catalogEntryView struct {
	catalogEntry
	Status        string `json:"status"` // installed | upgradable | not-installed | unknown
	InstalledVer  string `json:"installed_version,omitempty"`
	UpgradableVer string `json:"upgradable_version,omitempty"`
	ArchSupported bool   `json:"arch_supported"`
	ResolvedURL   string `json:"resolved_url,omitempty"`
}

// catalogViews enriches entries with local install status (no network).
func catalogViews(ctx context.Context, cat *catalog, arch string) []catalogEntryView {
	installed := map[string][]string{}
	upgradable := map[string][]string{}
	known := false
	if out, err := readOnlyOpkg(ctx, "list-installed"); err == nil {
		installed = parseOpkgList(out)
		known = true
	}
	if out, err := readOnlyOpkg(ctx, "list-upgradable"); err == nil {
		upgradable = parseOpkgList(out)
	}
	views := make([]catalogEntryView, 0, len(cat.Entries))
	for _, e := range cat.Entries {
		v := catalogEntryView{
			catalogEntry:  e,
			Status:        "unknown",
			ArchSupported: e.archSupported(arch),
		}
		if e.Method == "ipk-url" || e.Method == "script-link" {
			v.ResolvedURL = e.resolvedURL(arch)
		}
		if known && len(e.Packages) > 0 {
			v.Status = "not-installed"
			allInstalled := true
			for _, p := range e.Packages {
				vers, ok := installed[p]
				if !ok {
					allInstalled = false
					continue
				}
				if v.InstalledVer == "" && len(vers) > 0 {
					v.InstalledVer = vers[0]
				}
				if up, ok := upgradable[p]; ok && len(up) >= 2 {
					v.Status = "upgradable"
					v.UpgradableVer = up[1]
				}
			}
			if allInstalled && v.Status == "not-installed" {
				v.Status = "installed"
			}
		}
		views = append(views, v)
	}
	return views
}

// updateCatalogTask downloads catalog.json via the selected egress, validates
// it, and only then replaces the cached copy. Failure keeps the old catalog
// and never falls back to direct egress.
func updateCatalogTask(ctx context.Context, t *Task, spec EgressSpec) error {
	lock, err := acquireSessionLock()
	if err != nil {
		return err
	}
	defer lock.Close()
	session := &egressSession{spec: spec, logf: t.logf}
	defer func() {
		if err := session.close(); err != nil {
			t.Restored = "恢复默认失败: " + err.Error()
		} else {
			t.Restored = "出口选择仅本次有效，未做常驻更改（已恢复默认）"
		}
	}()
	dl, err := newDownloader(spec, t.logf)
	if err != nil {
		return err
	}
	if spec.Mode == "iface" {
		probe := dl.probe(ctx, "https://raw.githubusercontent.com/")
		if !probe.OK && isRoutingError(errors.New(probe.Error)) {
			if err := session.ensureRoute(); err != nil {
				return err
			}
		}
	}
	if err := os.MkdirAll(dataDir(), 0o755); err != nil {
		return err
	}
	tmpPath := catalogCachePath() + ".download"
	os.Remove(tmpPath)
	t.logf("经 %s 更新插件清单: %s", spec.describe(), catalogRemoteURL)
	res, err := dl.downloadToFile(ctx, catalogRemoteURL, tmpPath, maxCatalogBytes)
	if err != nil {
		if spec.Mode == "iface" && session.state == nil && isRoutingError(err) {
			t.logf("下载无路由，添加临时 oif 规则后重试")
			if rerr := session.ensureRoute(); rerr == nil {
				res, err = dl.downloadToFile(ctx, catalogRemoteURL, tmpPath, maxCatalogBytes)
			}
		}
		if err != nil {
			os.Remove(tmpPath)
			return fmt.Errorf("清单下载失败（未回退直连，继续使用现有清单）: %w", err)
		}
	}
	data, err := os.ReadFile(tmpPath)
	if err != nil {
		os.Remove(tmpPath)
		return err
	}
	cat, err := parseCatalog(data)
	if err != nil {
		os.Remove(tmpPath)
		return fmt.Errorf("新清单校验失败，未替换现有清单: %w", err)
	}
	if err := os.Rename(tmpPath, catalogCachePath()); err != nil {
		os.Remove(tmpPath)
		return err
	}
	t.logf("清单已更新: %d 条，版本日期 %s（下载 %d 字节）", len(cat.Entries), cat.UpdatedAt, res.Bytes)
	return nil
}

// installCatalogEntry runs a confirmed catalog install. For thirdparty-feed
// the caller must have shown the feed config preview and set confirmFeed;
// an existing different config file is never overwritten.
func installCatalogEntry(ctx context.Context, t *Task, spec EgressSpec, entry *catalogEntry, confirmFeed bool) error {
	arch := entwareArch()
	if !entry.archSupported(arch) {
		return fmt.Errorf("该条目不支持本机架构 %s（支持: %s）", arch, strings.Join(entry.Architectures, ", "))
	}
	switch entry.Method {
	case "feed":
		t.logf("清单安装 %s（官方源包: %s）", entry.Name, strings.Join(entry.Packages, " "))
		return runOpkgOperation(ctx, t, opkgRequest{
			Action: "install", Packages: entry.Packages, Egress: spec,
		})
	case "thirdparty-feed":
		if !confirmFeed {
			return errors.New("第三方源安装需要先查看将写入的 feed 配置并确认")
		}
		confPath := filepath.Join(opkgConfDir(), "opkg", entry.FeedConfFile)
		content := entry.feedConfContent(arch)
		if existing, err := os.ReadFile(confPath); err == nil {
			if string(existing) != content {
				return fmt.Errorf("已存在不同的 feed 配置 %s，未覆盖。现有内容:\n%s\n请手动核对后再处理", confPath, strings.TrimSpace(string(existing)))
			}
			t.logf("feed 配置已存在且一致: %s", confPath)
		} else if errors.Is(err, os.ErrNotExist) {
			if err := os.MkdirAll(filepath.Dir(confPath), 0o755); err != nil {
				return err
			}
			if err := os.WriteFile(confPath, []byte(content), 0o644); err != nil {
				return err
			}
			t.logf("已写入 feed 配置 %s:\n%s", confPath, strings.TrimSpace(content))
		} else {
			return err
		}
		t.logf("清单安装 %s（第三方源 %s，包: %s）", entry.Name, entry.FeedName, strings.Join(entry.Packages, " "))
		return runOpkgOperation(ctx, t, opkgRequest{
			Action: "install", Packages: entry.Packages, Egress: spec,
		})
	case "ipk-url":
		// Download + hash confirmation happens in the staging flow.
		return stageURLDownload(ctx, t, spec, entry.resolvedURL(arch))
	default:
		return fmt.Errorf("该条目为脚本/链接类，不支持一键安装: %s", entry.Name)
	}
}
