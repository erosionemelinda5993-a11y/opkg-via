package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type ipkInfo struct {
	Package      string `json:"package"`
	Version      string `json:"version"`
	Architecture string `json:"architecture"`
	Description  string `json:"description,omitempty"`
}

// validateIPK checks the ipk container structure and parses control fields.
// Entware ipk = tar.gz(debian-binary, control.tar.gz, data.tar.gz).
// The ar variant is also accepted structurally.
func validateIPK(path string) (*ipkInfo, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	head := make([]byte, 8)
	if _, err := io.ReadFull(f, head); err != nil {
		return nil, errors.New(tr("ipk_too_small"))
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	if string(head) == "!<arch>\n" {
		return validateIPKAr(f)
	}
	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, fmt.Errorf(tr("ipk_bad_gzip"), err)
	}
	defer gz.Close()
	tarR := tar.NewReader(gz)
	var haveDebian, haveControl, haveData bool
	var controlData []byte
	for {
		hdr, err := tarR.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf(tr("ipk_tar_broken"), err)
		}
		name := strings.TrimPrefix(hdr.Name, "./")
		switch name {
		case "debian-binary":
			data, err := io.ReadAll(io.LimitReader(tarR, 64))
			if err != nil || strings.TrimSpace(string(data)) != "2.0" {
				return nil, errors.New(tr("ipk_debian_binary"))
			}
			haveDebian = true
		case "control.tar.gz":
			data, err := io.ReadAll(io.LimitReader(tarR, 4<<20))
			if err != nil {
				return nil, err
			}
			controlData = data
			haveControl = true
		case "data.tar.gz", "data.tar.xz", "data.tar.zst":
			haveData = true
			if _, err := io.Copy(io.Discard, tarR); err != nil {
				return nil, err
			}
		default:
			if _, err := io.Copy(io.Discard, tarR); err != nil {
				return nil, err
			}
		}
	}
	if !haveDebian || !haveControl || !haveData {
		return nil, fmt.Errorf(tr("ipk_incomplete"),
			haveDebian, haveControl, haveData)
	}
	return parseControlTarGz(controlData)
}

func validateIPKAr(f *os.File) (*ipkInfo, error) {
	// Minimal ar parsing: members debian-binary, control.tar.*, data.tar.*
	if _, err := f.Seek(8, io.SeekStart); err != nil {
		return nil, err
	}
	var haveDebian, haveData bool
	var controlData []byte
	hdr := make([]byte, 60)
	for {
		if _, err := io.ReadFull(f, hdr); err != nil {
			break
		}
		name := strings.TrimSpace(string(hdr[0:16]))
		name = strings.TrimSuffix(name, "/")
		var size int64
		if _, err := fmt.Sscanf(strings.TrimSpace(string(hdr[48:58])), "%d", &size); err != nil {
			return nil, errors.New(tr("ipk_ar_header"))
		}
		data := make([]byte, size)
		if _, err := io.ReadFull(f, data); err != nil {
			return nil, err
		}
		if size%2 == 1 {
			_, _ = f.Seek(1, io.SeekCurrent)
		}
		switch {
		case name == "debian-binary":
			haveDebian = strings.TrimSpace(string(data)) == "2.0"
		case strings.HasPrefix(name, "control.tar"):
			controlData = data
		case strings.HasPrefix(name, "data.tar"):
			haveData = true
		}
	}
	if !haveDebian || !haveData || controlData == nil {
		return nil, errors.New(tr("ipk_ar_incomplete"))
	}
	return parseControlTarGz(controlData)
}

func parseControlTarGz(data []byte) (*ipkInfo, error) {
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		// control.tar may be uncompressed in ar variant; try plain tar.
		return parseControlTar(bytes.NewReader(data))
	}
	defer gz.Close()
	return parseControlTar(gz)
}

func parseControlTar(r io.Reader) (*ipkInfo, error) {
	tarR := tar.NewReader(r)
	for {
		hdr, err := tarR.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf(tr("control_tar_broken"), err)
		}
		name := strings.TrimPrefix(hdr.Name, "./")
		if name == "control" {
			data, err := io.ReadAll(io.LimitReader(tarR, 256<<10))
			if err != nil {
				return nil, err
			}
			return parseControlFields(string(data))
		}
	}
	return nil, errors.New(tr("control_missing"))
}

func parseControlFields(text string) (*ipkInfo, error) {
	info := &ipkInfo{}
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			continue // continuation
		}
		key, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		val = strings.TrimSpace(val)
		switch strings.TrimSpace(key) {
		case "Package":
			info.Package = val
		case "Version":
			info.Version = val
		case "Architecture":
			info.Architecture = val
		case "Description":
			info.Description = val
		}
	}
	if info.Package == "" || info.Version == "" || info.Architecture == "" {
		return nil, errors.New(tr("control_fields_missing"))
	}
	if !packageNameRe.MatchString(info.Package) {
		return nil, fmt.Errorf(tr("control_pkg_invalid"), info.Package)
	}
	return info, nil
}

// --- staging area for URL-downloaded / uploaded ipk files ---

// stagingTTL bounds how long a downloaded/uploaded ipk stays confirmable.
// Past it the pending confirmation is treated as expired and not restored.
const stagingTTL = 24 * time.Hour

type stagingInfo struct {
	ID        string      `json:"id"`
	Filename  string      `json:"filename"`
	Size      int64       `json:"size"`
	SHA256    string      `json:"sha256"`
	Info      *ipkInfo    `json:"info"`
	Path      string      `json:"-"`
	Egress    *EgressSpec `json:"egress,omitempty"`     // egress used for the download; confirm step reuses it
	CatalogID string      `json:"catalog_id,omitempty"` // catalog entry it came from, if any
	Source    string      `json:"source,omitempty"`     // url | catalog | upload
	CreatedAt time.Time   `json:"created_at,omitempty"`
}

// stagingMeta is what stageFile records next to the ipk so the pending
// confirmation (and its egress) survives a page refresh or service restart.
type stagingMeta struct {
	Egress    *EgressSpec
	CatalogID string
	Source    string
}

func stagingDir() string { return filepath.Join(dataDir(), "staging") }

func stageFile(srcPath, filename string, meta stagingMeta) (*stagingInfo, error) {
	info, err := validateIPK(srcPath)
	if err != nil {
		return nil, err
	}
	sha, size, err := sha256File(srcPath)
	if err != nil {
		return nil, err
	}
	id, err := randomToken()
	if err != nil {
		return nil, err
	}
	id = id[:16]
	if err := os.MkdirAll(stagingDir(), 0o755); err != nil {
		return nil, err
	}
	safeName := filepath.Base(filename)
	if safeName == "" || safeName == "." || !strings.HasSuffix(strings.ToLower(safeName), ".ipk") {
		safeName = info.Package + "_" + info.Version + "_" + info.Architecture + ".ipk"
	}
	dst := filepath.Join(stagingDir(), id+"-"+safeName)
	if srcPath != dst {
		in, err := os.Open(srcPath)
		if err != nil {
			return nil, err
		}
		out, err := os.Create(dst)
		if err != nil {
			in.Close()
			return nil, err
		}
		if _, err := io.Copy(out, in); err != nil {
			in.Close()
			out.Close()
			return nil, err
		}
		in.Close()
		if err := out.Close(); err != nil {
			return nil, err
		}
	}
	staged := &stagingInfo{
		ID: id, Filename: safeName, Size: size, SHA256: sha, Info: info, Path: dst,
		Egress: meta.Egress, CatalogID: meta.CatalogID, Source: meta.Source,
		CreatedAt: time.Now(),
	}
	// Sidecar metadata so confirm-install can find it after restart, and a
	// refreshed page can restore the pending confirmation with its egress.
	if data, err := json.Marshal(staged); err == nil {
		_ = os.WriteFile(dst+".json", data, 0o644)
	}
	return staged, nil
}

func validStagingID(id string) bool {
	if len(id) != 16 {
		return false
	}
	for _, c := range id {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// loadStagingFile rebuilds a stagingInfo from a staged ipk file plus its
// sidecar metadata. The hash is recomputed so what the user confirms is
// always what is on disk now.
func loadStagingFile(path string) (*stagingInfo, error) {
	base := filepath.Base(path)
	id, filename, ok := strings.Cut(base, "-")
	if !ok || !validStagingID(id) {
		return nil, errors.New(tr("staging_not_found"))
	}
	info, err := validateIPK(path)
	if err != nil {
		return nil, err
	}
	sha, size, err := sha256File(path)
	if err != nil {
		return nil, err
	}
	staged := &stagingInfo{
		ID: id, Filename: filename, Size: size, SHA256: sha, Info: info, Path: path,
	}
	if st, err := os.Stat(path); err == nil {
		staged.CreatedAt = st.ModTime()
	}
	if data, err := os.ReadFile(path + ".json"); err == nil {
		var meta stagingInfo
		if json.Unmarshal(data, &meta) == nil {
			staged.Egress = meta.Egress
			staged.CatalogID = meta.CatalogID
			staged.Source = meta.Source
			if !meta.CreatedAt.IsZero() {
				staged.CreatedAt = meta.CreatedAt
			}
		}
	}
	if time.Since(staged.CreatedAt) > stagingTTL {
		return nil, errors.New(tr("staging_not_found"))
	}
	return staged, nil
}

func findStaging(id string) (*stagingInfo, error) {
	if !validStagingID(id) {
		return nil, errors.New(tr("staging_id_invalid"))
	}
	entries, err := os.ReadDir(stagingDir())
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), id+"-") && strings.HasSuffix(e.Name(), ".ipk") {
			return loadStagingFile(filepath.Join(stagingDir(), e.Name()))
		}
	}
	return nil, errors.New(tr("staging_not_found"))
}

// latestStaging returns the newest still-valid staged ipk, for restoring
// the pending confirmation after a page refresh. Nil when none exists.
func latestStaging() *stagingInfo {
	entries, err := os.ReadDir(stagingDir())
	if err != nil {
		return nil
	}
	type candidate struct {
		path string
		mod  time.Time
	}
	var cands []candidate
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".ipk") {
			continue
		}
		if id, _, ok := strings.Cut(e.Name(), "-"); !ok || !validStagingID(id) {
			continue
		}
		st, err := e.Info()
		if err != nil {
			continue
		}
		cands = append(cands, candidate{filepath.Join(stagingDir(), e.Name()), st.ModTime()})
	}
	sort.Slice(cands, func(i, j int) bool { return cands[i].mod.After(cands[j].mod) })
	for _, c := range cands {
		if staged, err := loadStagingFile(c.path); err == nil {
			return staged
		}
	}
	return nil
}

// removeStaging deletes a staged ipk and its sidecar (after a successful
// install, or when the user discards the pending confirmation).
func removeStaging(id string) error {
	staged, err := findStaging(id)
	if err != nil {
		return err
	}
	_ = os.Remove(staged.Path + ".json")
	return os.Remove(staged.Path)
}

// --- interface listing ---

type ifaceInfo struct {
	Name    string   `json:"name"`
	Index   int      `json:"index"`
	MTU     int      `json:"mtu"`
	Up      bool     `json:"up"`
	Addrs   []string `json:"addrs"`
	Hint    string   `json:"hint"`
	Warning string   `json:"warning,omitempty"`
	Usable  bool     `json:"usable"`
}

func listIfaces() []ifaceInfo {
	ifcs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []ifaceInfo
	for _, ifc := range ifcs {
		info := ifaceInfo{
			Name: ifc.Name, Index: ifc.Index, MTU: ifc.MTU,
			Up: ifc.Flags&net.FlagUp != 0, Usable: true,
		}
		if addrs, err := ifc.Addrs(); err == nil {
			for _, a := range addrs {
				info.Addrs = append(info.Addrs, a.String())
			}
		}
		name := ifc.Name
		switch {
		case name == "lo":
			info.Hint, info.Warning, info.Usable = tr("iface_hint_loopback"), tr("iface_warn_loopback"), false
		case name == "br0" || strings.HasPrefix(name, "br"):
			info.Hint, info.Warning, info.Usable = tr("iface_hint_bridge"), tr("iface_warn_bridge"), false
		case strings.HasPrefix(name, "opkgtun") || strings.HasPrefix(name, "t2s"):
			info.Hint = tr("iface_hint_tun_engine")
			info.Warning = tr("iface_warn_tun_engine")
			info.Usable = false
		case strings.HasPrefix(name, "nwg") || strings.HasPrefix(name, "wg") ||
			strings.HasPrefix(name, "awg"):
			info.Hint = tr("iface_hint_wg")
		case strings.HasPrefix(name, "ovpn") || strings.HasPrefix(name, "tun"):
			info.Hint = tr("iface_hint_ovpn")
		case strings.HasPrefix(name, "ppp"):
			info.Hint = tr("iface_hint_ppp")
		case strings.HasPrefix(name, "eth") || strings.HasPrefix(name, "en"):
			info.Hint = tr("iface_hint_eth")
		case strings.HasPrefix(name, "ra") || strings.HasPrefix(name, "wlan") ||
			strings.HasPrefix(name, "wl"):
			info.Hint, info.Warning = tr("iface_hint_wifi"), tr("iface_warn_wifi")
		default:
			info.Hint = tr("iface_hint_other")
		}
		if !info.Up {
			info.Warning = strings.TrimSpace(info.Warning + " " + tr("iface_warn_down"))
		}
		out = append(out, info)
	}
	return out
}
