package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEmbeddedCatalogValid(t *testing.T) {
	cat, err := parseCatalog(embeddedCatalog)
	if err != nil {
		t.Fatal(err)
	}
	if len(cat.Entries) < 40 {
		t.Fatalf("embedded catalog too small: %d", len(cat.Entries))
	}
	cats := map[string]int{}
	methods := map[string]int{}
	for _, e := range cat.Entries {
		cats[e.Category]++
		methods[e.Method]++
	}
	for c := range catalogCategories {
		if cats[c] == 0 {
			t.Errorf("category %s has no entries", c)
		}
	}
	for _, m := range []string{"feed", "thirdparty-feed", "ipk-url", "script-link"} {
		if methods[m] == 0 {
			t.Errorf("method %s has no entries", m)
		}
	}
}

func TestParseCatalogRejectsTampered(t *testing.T) {
	base := `{"schema_version":1,"updated_at":"2026-12-26","entries":[
		{"id":"ok","name":"Ok","category":"系统工具","description":"d","method":"feed",
		 "packages":["htop"],"architectures":["mipsel-3.4"]}]}`
	if _, err := parseCatalog([]byte(base)); err != nil {
		t.Fatalf("valid catalog rejected: %v", err)
	}
	bad := map[string]string{
		"shell injection package": strings.Replace(base, `"htop"`, `"htop; rm -rf /"`, 1),
		"missing name":            strings.Replace(base, `"name":"Ok",`, ``, 1),
		"wrong schema":            strings.Replace(base, `"schema_version":1`, `"schema_version":2`, 1),
		"unknown category":        strings.Replace(base, "系统工具", "未知分类", 1),
		"unknown arch":            strings.Replace(base, "mipsel-3.4", "x86_64", 1),
		"type error":              strings.Replace(base, `"packages":["htop"]`, `"packages":"htop"`, 1),
		"script method":           strings.Replace(base, `"method":"feed"`, `"method":"shell"`, 1),
	}
	for name, doc := range bad {
		if _, err := parseCatalog([]byte(doc)); err == nil {
			t.Errorf("%s: tampered catalog accepted", name)
		}
	}
	// Feed template injection and path traversal must be rejected.
	feedDoc := `{"schema_version":1,"updated_at":"x","entries":[
		{"id":"tp","name":"TP","category":"代理与 VPN","description":"d","method":"thirdparty-feed",
		 "packages":["awg-manager"],"architectures":["aarch64-3.10"],
		 "feed_name":"hoaxisr","feed_url_template":"http://repo.example/{repo_arch};evil",
		 "feed_conf_file":"awg_manager.conf"}]}`
	if _, err := parseCatalog([]byte(feedDoc)); err == nil {
		t.Error("feed template injection accepted")
	}
	traversal := strings.Replace(feedDoc, "http://repo.example/{repo_arch};evil", "http://repo.example/{repo_arch}", 1)
	traversal = strings.Replace(traversal, "awg_manager.conf", "../evil.conf", 1)
	if _, err := parseCatalog([]byte(traversal)); err == nil {
		t.Error("feed conf path traversal accepted")
	}
	// http (non-https) ipk URL must be rejected.
	ipkDoc := `{"schema_version":1,"updated_at":"x","entries":[
		{"id":"ip","name":"IP","category":"系统工具","description":"d","method":"ipk-url",
		 "url":"http://example.com/x.ipk","architectures":["aarch64-3.10"]}]}`
	if _, err := parseCatalog([]byte(ipkDoc)); err == nil {
		t.Error("http ipk-url accepted")
	}
}

func TestCatalogFeedConfAndURL(t *testing.T) {
	cat, _ := parseCatalog(embeddedCatalog)
	awg := cat.find("awg-manager")
	if awg == nil {
		t.Fatal("awg-manager entry missing")
	}
	got := awg.feedConfContent("aarch64-3.10")
	if got != "src/gz hoaxisr http://repo.hoaxisr.ru/aarch64-k3.10\n" {
		t.Errorf("feed conf = %q", got)
	}
	got = awg.feedConfContent("mipsel-3.4")
	if got != "src/gz hoaxisr http://repo.hoaxisr.ru/mipsel-k3.4\n" {
		t.Errorf("feed conf = %q", got)
	}
	zh := cat.find("awg-manager-zh")
	if zh == nil || !strings.Contains(zh.resolvedURL("mipsel-3.4"), "awg-manager_2.22.2-zh.1_mipsel-3.4-kn.ipk") {
		t.Errorf("zh resolved URL wrong: %+v", zh)
	}
}

func TestParseOpkgListAndViews(t *testing.T) {
	installed := parseOpkgList("htop - 3.5.3-1 - process viewer\ncurl - 8.23.0-1 - transfer\nbad line\n")
	if installed["htop"][0] != "3.5.3-1" {
		t.Fatalf("installed parse: %v", installed)
	}
	up := parseOpkgList("htop - 3.5.3-1 - 3.6.0-1\n")
	if up["htop"][1] != "3.6.0-1" {
		t.Fatalf("upgradable parse: %v", up)
	}
}

func TestLoadCatalogFallback(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("OPKG_VIA_DATA_DIR", dir)
	cat, source, _ := loadCatalog()
	if source != "embedded" || len(cat.Entries) == 0 {
		t.Fatalf("expected embedded, got %s", source)
	}
	// Invalid downloaded copy: fall back with note, never use it.
	if err := os.WriteFile(filepath.Join(dir, "catalog.json"), []byte("{broken"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, source, note := loadCatalog()
	if source != "embedded" || note == "" {
		t.Fatalf("expected embedded+note, got %s %q", source, note)
	}
	// Valid downloaded copy wins.
	doc := `{"schema_version":1,"updated_at":"2099-01-01","entries":[
		{"id":"only","name":"Only","category":"系统工具","description":"d","method":"feed",
		 "packages":["htop"],"architectures":["mipsel-3.4"]}]}`
	if err := os.WriteFile(filepath.Join(dir, "catalog.json"), []byte(doc), 0o644); err != nil {
		t.Fatal(err)
	}
	cat, source, _ = loadCatalog()
	if source != "downloaded" || cat.UpdatedAt != "2099-01-01" {
		t.Fatalf("expected downloaded, got %s %s", source, cat.UpdatedAt)
	}
}

func TestCatalogViewsStatusWithFakeOpkg(t *testing.T) {
	dir := t.TempDir()
	fake := filepath.Join(dir, "opkg")
	script := "#!/bin/sh\ncase \"$1\" in\n" +
		"list-installed) echo 'htop - 3.5.3-1 - viewer'; echo 'curl - 8.0-1 - x';;\n" +
		"list-upgradable) echo 'curl - 8.0-1 - 8.23.0-1';;\n" +
		"esac\n"
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OPKG_VIA_OPKG", fake)
	cat, _ := parseCatalog(embeddedCatalog)
	views := catalogViews(context.Background(), cat, "mipsel-3.4")
	byID := map[string]catalogEntryView{}
	for _, v := range views {
		byID[v.ID] = v
	}
	if byID["htop"].Status != "installed" {
		t.Errorf("htop status = %s", byID["htop"].Status)
	}
	if byID["curl"].Status != "upgradable" || byID["curl"].UpgradableVer != "8.23.0-1" {
		t.Errorf("curl status = %s %s", byID["curl"].Status, byID["curl"].UpgradableVer)
	}
	if byID["mc"].Status != "not-installed" {
		t.Errorf("mc status = %s", byID["mc"].Status)
	}
	if byID["node"].ArchSupported != true {
		t.Error("node should support mipsel-3.4")
	}
	viewsMips := catalogViews(context.Background(), cat, "mips-3.4")
	for _, v := range viewsMips {
		if v.ID == "node" && v.ArchSupported {
			t.Error("node must not support mips-3.4")
		}
	}
}
