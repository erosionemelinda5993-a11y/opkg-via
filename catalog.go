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
	ID            string        `json:"id"`
	Name          localizedText `json:"name"`
	Category      string        `json:"category"` // internal Chinese key; display name localized via categoryName
	Description   localizedText `json:"description"`
	Method        string        `json:"method"` // feed | thirdparty-feed | ipk-url | script-link
	Packages      []string      `json:"packages,omitempty"`
	URL           string        `json:"url,omitempty"`
	InstallerURL  string        `json:"installer_url,omitempty"` // official install script (https); UI only fills it into the custom-command box
	Homepage      string        `json:"homepage,omitempty"`
	Architectures []string      `json:"architectures"`
	SizeHint      localizedText `json:"size_hint,omitempty"`
	Risk          localizedText `json:"risk,omitempty"`
	Source        localizedText `json:"source,omitempty"`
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
		return nil, fmt.Errorf(tr("catalog_bad_size"), len(data))
	}
	// Decode into raw maps first so type errors are caught per-field and
	// required-field presence can be checked exactly.
	var raw struct {
		SchemaVersion *int              `json:"schema_version"`
		UpdatedAt     *string           `json:"updated_at"`
		Entries       []json.RawMessage `json:"entries"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf(tr("catalog_parse_fail"), err)
	}
	if raw.SchemaVersion == nil || *raw.SchemaVersion != 1 {
		return nil, errors.New(tr("catalog_schema"))
	}
	if raw.UpdatedAt == nil || strings.TrimSpace(*raw.UpdatedAt) == "" {
		return nil, errors.New(tr("catalog_updated_at_missing"))
	}
	if len(raw.Entries) == 0 || len(raw.Entries) > 500 {
		return nil, fmt.Errorf(tr("catalog_count_invalid"), len(raw.Entries))
	}
	cat := &catalog{SchemaVersion: 1, UpdatedAt: *raw.UpdatedAt}
	seen := map[string]bool{}
	for i, rawEntry := range raw.Entries {
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(rawEntry, &fields); err != nil {
			return nil, fmt.Errorf(tr("catalog_entry_not_object"), i+1)
		}
		for _, req := range []string{"id", "name", "category", "description", "method", "architectures"} {
			if _, ok := fields[req]; !ok {
				return nil, fmt.Errorf(tr("catalog_entry_missing_field"), i+1, req)
			}
		}
		var e catalogEntry
		if err := json.Unmarshal(rawEntry, &e); err != nil {
			return nil, fmt.Errorf(tr("catalog_entry_type_error"), i+1, err)
		}
		if err := validateCatalogEntry(&e); err != nil {
			return nil, fmt.Errorf(tr("catalog_entry_invalid"), e.ID, err)
		}
		if seen[e.ID] {
			return nil, fmt.Errorf(tr("catalog_id_duplicate"), e.ID)
		}
		seen[e.ID] = true
		cat.Entries = append(cat.Entries, e)
	}
	return cat, nil
}

func validateCatalogEntry(e *catalogEntry) error {
	if !catalogIDRe.MatchString(e.ID) {
		return fmt.Errorf(tr("catalog_id_invalid"), e.ID)
	}
	if e.Name.empty() || e.Description.empty() {
		return errors.New(tr("catalog_name_desc_empty"))
	}
	// Display text is later interpolated into the custom-command box as a
	// shell comment (fillComment); a newline or other control character in
	// a tampered remote catalog would break out of the comment into a
	// root command line. Reject control characters in every text field.
	for _, txt := range []localizedText{e.Name, e.Description, e.SizeHint, e.Risk, e.Source} {
		for _, v := range []string{txt.ZH, txt.EN, txt.RU} {
			if hasControlChars(v) {
				return errors.New(tr("catalog_text_control_chars"))
			}
		}
	}
	if !catalogCategories[e.Category] {
		return fmt.Errorf(tr("catalog_category_unknown"), e.Category)
	}
	if len(e.Architectures) == 0 {
		return errors.New(tr("catalog_archs_empty"))
	}
	for _, a := range e.Architectures {
		if !catalogArchs[a] {
			return fmt.Errorf(tr("catalog_arch_unknown"), a)
		}
	}
	if e.InstallerURL != "" {
		if err := validateHTTPSURL(e.InstallerURL); err != nil {
			return fmt.Errorf(tr("catalog_url_invalid"), err)
		}
		// The UI fills this into a shell command line
		// (curl -fsSL '<url>' | sh), so it must not carry shell
		// metacharacters: same blacklist as validateFeedTemplate.
		// A tampered remote catalog must not inject extra root commands.
		if strings.ContainsAny(e.InstallerURL, shellUnsafeChars) || hasControlChars(e.InstallerURL) {
			return errors.New(tr("catalog_url_shell_chars"))
		}
		for _, ph := range placeholderRe.FindAllString(e.InstallerURL, -1) {
			if ph != "{arch}" {
				return fmt.Errorf(tr("catalog_url_placeholder"), ph)
			}
		}
	}
	if e.Homepage != "" {
		if err := validateHTTPSURL(e.Homepage); err != nil {
			return fmt.Errorf(tr("catalog_homepage_invalid"), err)
		}
	}
	switch e.Method {
	case "feed":
		if len(e.Packages) == 0 || len(e.Packages) > 8 {
			return errors.New(tr("catalog_feed_packages"))
		}
		if err := validatePackageNames(e.Packages); err != nil {
			return err
		}
	case "thirdparty-feed":
		if len(e.Packages) == 0 || len(e.Packages) > 8 {
			return errors.New(tr("catalog_thirdparty_packages"))
		}
		if err := validatePackageNames(e.Packages); err != nil {
			return err
		}
		if !feedNameRe.MatchString(e.FeedName) {
			return fmt.Errorf(tr("catalog_feed_name_invalid"), e.FeedName)
		}
		if !feedConfRe.MatchString(e.FeedConfFile) || strings.Contains(e.FeedConfFile, "..") {
			return fmt.Errorf(tr("catalog_feed_conf_invalid"), e.FeedConfFile)
		}
		if err := validateFeedTemplate(e.FeedURLTemplate); err != nil {
			return err
		}
	case "ipk-url", "script-link":
		if err := validateHTTPSURL(e.URL); err != nil {
			return fmt.Errorf(tr("catalog_url_invalid"), err)
		}
		// Only {arch} placeholder is allowed in download URLs.
		for _, ph := range placeholderRe.FindAllString(e.URL, -1) {
			if ph != "{arch}" {
				return fmt.Errorf(tr("catalog_url_placeholder"), ph)
			}
		}
	default:
		return fmt.Errorf(tr("catalog_method_unknown"), e.Method)
	}
	return nil
}

// shellUnsafeChars are characters that must never appear in a catalog
// value that ends up on a shell command line.
const shellUnsafeChars = " \t\n\r;|&$`\"'\\<>()"

func hasControlChars(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func validateHTTPSURL(raw string) error {
	// URLs are shown in confirmations and shell comments; whitespace or
	// control characters (above all newline) would allow line injection.
	if hasControlChars(raw) || strings.Contains(raw, " ") {
		return errors.New(tr("catalog_url_shell_chars"))
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf(tr("catalog_https_required"), raw)
	}
	if u.User != nil {
		return errors.New(tr("catalog_url_userinfo"))
	}
	return nil
}

func validateFeedTemplate(tmpl string) error {
	if tmpl == "" {
		return errors.New(tr("catalog_feed_template_missing"))
	}
	for _, ph := range placeholderRe.FindAllString(tmpl, -1) {
		if ph != "{arch}" && ph != "{repo_arch}" {
			return fmt.Errorf(tr("catalog_feed_template_placeholder"), ph)
		}
	}
	probe := strings.NewReplacer("{arch}", "aarch64-3.10", "{repo_arch}", "aarch64-k3.10").Replace(tmpl)
	u, err := url.Parse(probe)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return fmt.Errorf(tr("catalog_feed_template_invalid"), tmpl)
	}
	if u.User != nil || strings.ContainsAny(probe, " \t\n\r;|&$`\"'\\") {
		return errors.New(tr("catalog_feed_template_chars"))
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

func (e *catalogEntry) resolvedInstallerURL(arch string) string {
	return strings.ReplaceAll(e.InstallerURL, "{arch}", arch)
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
			note = tr("catalog_downloaded_invalid_note", err.Error())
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

// catalogEntryView is one entry flattened into the request language.
type catalogEntryView struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Category      string   `json:"category"`    // localized display name
	CategoryID    string   `json:"category_id"` // internal key
	Description   string   `json:"description"`
	Method        string   `json:"method"`
	Packages      []string `json:"packages,omitempty"`
	URL           string   `json:"url,omitempty"`
	Homepage      string   `json:"homepage,omitempty"`
	Architectures []string `json:"architectures"`
	SizeHint      string   `json:"size_hint,omitempty"`
	Risk          string   `json:"risk,omitempty"`
	Source        string   `json:"source,omitempty"`
	Status        string   `json:"status"` // installed | upgradable | not-installed | unknown
	InstalledVer  string   `json:"installed_version,omitempty"`
	UpgradableVer string   `json:"upgradable_version,omitempty"`
	ArchSupported bool     `json:"arch_supported"`
	ResolvedURL   string   `json:"resolved_url,omitempty"`
	InstallerURL  string   `json:"installer_url,omitempty"`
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
		lang := curLang()
		v := catalogEntryView{
			ID: e.ID, Name: e.Name.get(lang),
			Category: categoryName(e.Category, lang), CategoryID: e.Category,
			Description: e.Description.get(lang), Method: e.Method,
			Packages: e.Packages, URL: e.URL, Homepage: e.Homepage,
			Architectures: e.Architectures, SizeHint: e.SizeHint.get(lang),
			Risk: e.Risk.get(lang), Source: e.Source.get(lang),
			Status:        "unknown",
			ArchSupported: e.archSupported(arch),
		}
		if e.Method == "ipk-url" || e.Method == "script-link" {
			v.ResolvedURL = e.resolvedURL(arch)
		}
		if e.InstallerURL != "" {
			v.InstallerURL = e.resolvedInstallerURL(arch)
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
	t.logf(tr("catalog_update_via"), spec.describe(), catalogRemoteURL)
	res, err := dl.downloadToFile(ctx, catalogRemoteURL, tmpPath, maxCatalogBytes)
	if err != nil {
		if spec.Mode == "iface" && session.state == nil && isRoutingError(err) {
			t.logf(tr("download_no_route_retry"))
			if rerr := session.ensureRoute(); rerr == nil {
				res, err = dl.downloadToFile(ctx, catalogRemoteURL, tmpPath, maxCatalogBytes)
			}
		}
		if err != nil {
			os.Remove(tmpPath)
			return fmt.Errorf(tr("catalog_download_fail"), err)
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
		return fmt.Errorf(tr("catalog_new_invalid"), err)
	}
	if err := os.Rename(tmpPath, catalogCachePath()); err != nil {
		os.Remove(tmpPath)
		return err
	}
	t.logf(tr("catalog_updated"), len(cat.Entries), cat.UpdatedAt, res.Bytes)
	return nil
}

// installCatalogEntry runs a confirmed catalog install. For thirdparty-feed
// the caller must have shown the feed config preview and set confirmFeed;
// an existing different config file is never overwritten.
func installCatalogEntry(ctx context.Context, t *Task, spec EgressSpec, entry *catalogEntry, confirmFeed bool) error {
	arch := entwareArch()
	if !entry.archSupported(arch) {
		return fmt.Errorf(tr("catalog_arch_unsupported"), arch, strings.Join(entry.Architectures, ", "))
	}
	switch entry.Method {
	case "feed":
		t.logf(tr("catalog_install_feed_log"), entry.Name.get(curLang()), strings.Join(entry.Packages, " "))
		return runOpkgOperation(ctx, t, opkgRequest{
			Action: "install", Packages: entry.Packages, Egress: spec,
		})
	case "thirdparty-feed":
		if !confirmFeed {
			return errors.New(tr("catalog_confirm_feed_required"))
		}
		confPath := filepath.Join(opkgConfDir(), "opkg", entry.FeedConfFile)
		content := entry.feedConfContent(arch)
		if existing, err := os.ReadFile(confPath); err == nil {
			if string(existing) != content {
				return fmt.Errorf(tr("catalog_feed_conf_differs"), confPath, strings.TrimSpace(string(existing)))
			}
			t.logf(tr("catalog_feed_conf_same"), confPath)
		} else if errors.Is(err, os.ErrNotExist) {
			if err := os.MkdirAll(filepath.Dir(confPath), 0o755); err != nil {
				return err
			}
			if err := os.WriteFile(confPath, []byte(content), 0o644); err != nil {
				return err
			}
			t.logf(tr("catalog_feed_conf_written"), confPath, strings.TrimSpace(content))
		} else {
			return err
		}
		t.logf(tr("catalog_install_thirdparty_log"), entry.Name.get(curLang()), entry.FeedName, strings.Join(entry.Packages, " "))
		return runOpkgOperation(ctx, t, opkgRequest{
			Action: "install", Packages: entry.Packages, Egress: spec,
		})
	case "ipk-url":
		// Download + hash confirmation happens in the staging flow.
		return stageURLDownload(ctx, t, spec, entry.resolvedURL(arch), entry.ID)
	default:
		return fmt.Errorf(tr("catalog_script_not_supported"), entry.Name.get(curLang()))
	}
}
