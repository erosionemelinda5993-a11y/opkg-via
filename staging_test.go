package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestStagingMetaRoundTripAndLatest(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("OPKG_VIA_DATA_DIR", filepath.Join(dir, "data"))
	src := makeTestIPK(t, dir)

	spec := EgressSpec{Mode: "iface", Iface: "nwg1", DNS: []string{"1.1.1.1"}}
	staged, err := stageFile(src, "demo_1.2.3_aarch64-3.10.ipk",
		stagingMeta{Egress: &spec, CatalogID: "awg-manager-zh", Source: "catalog"})
	if err != nil {
		t.Fatal(err)
	}
	if staged.Egress == nil || staged.Egress.Iface != "nwg1" || staged.CatalogID != "awg-manager-zh" {
		t.Fatalf("staged meta lost: %+v", staged)
	}

	// Refresh restore: findStaging and latestStaging must recover the
	// egress and catalog entry from the sidecar metadata.
	found, err := findStaging(staged.ID)
	if err != nil {
		t.Fatal(err)
	}
	if found.Egress == nil || found.Egress.Mode != "iface" || found.Egress.Iface != "nwg1" ||
		len(found.Egress.DNS) != 1 || found.CatalogID != "awg-manager-zh" || found.Source != "catalog" {
		t.Fatalf("restored meta wrong: %+v egress=%+v", found, found.Egress)
	}
	latest := latestStaging()
	if latest == nil || latest.ID != staged.ID {
		t.Fatalf("latestStaging = %+v, want %s", latest, staged.ID)
	}

	// A newer upload supersedes as latest; discard removes it.
	up, err := stageFile(src, "demo_1.2.3_aarch64-3.10.ipk", stagingMeta{Source: "upload"})
	if err != nil {
		t.Fatal(err)
	}
	// Ensure a strictly newer mtime regardless of filesystem granularity.
	future := time.Now().Add(2 * time.Second)
	if err := os.Chtimes(up.Path, future, future); err != nil {
		t.Fatal(err)
	}
	if latest = latestStaging(); latest == nil || latest.ID != up.ID || latest.Source != "upload" {
		t.Fatalf("latest after upload = %+v", latest)
	}
	if err := removeStaging(up.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := findStaging(up.ID); err == nil {
		t.Fatal("discarded staging must not be found")
	}
	if latest = latestStaging(); latest == nil || latest.ID != staged.ID {
		t.Fatalf("latest after discard = %+v", latest)
	}
}

func TestStagingExpiredNotRestored(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("OPKG_VIA_DATA_DIR", filepath.Join(dir, "data"))
	src := makeTestIPK(t, dir)
	staged, err := stageFile(src, "demo_1.2.3_aarch64-3.10.ipk", stagingMeta{Source: "url"})
	if err != nil {
		t.Fatal(err)
	}
	// Backdate both the file and its sidecar created_at beyond the TTL.
	old := time.Now().Add(-stagingTTL - time.Hour)
	if err := os.Chtimes(staged.Path, old, old); err != nil {
		t.Fatal(err)
	}
	meta := []byte(`{"id":"` + staged.ID + `","source":"url","created_at":"` +
		old.Format(time.RFC3339) + `"}`)
	if err := os.WriteFile(staged.Path+".json", meta, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := findStaging(staged.ID); err == nil {
		t.Fatal("expired staging must not be confirmable")
	}
	if latest := latestStaging(); latest != nil {
		t.Fatalf("expired staging must not be restored, got %+v", latest)
	}
}

func TestLatestStagingEmpty(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("OPKG_VIA_DATA_DIR", filepath.Join(dir, "data"))
	if latest := latestStaging(); latest != nil {
		t.Fatalf("no staging dir must yield nil, got %+v", latest)
	}
}
