package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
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

type stagingInfo struct {
	ID       string   `json:"id"`
	Filename string   `json:"filename"`
	Size     int64    `json:"size"`
	SHA256   string   `json:"sha256"`
	Info     *ipkInfo `json:"info"`
	Path     string   `json:"-"`
}

func stagingDir() string { return filepath.Join(dataDir(), "staging") }

func stageFile(srcPath, filename string) (*stagingInfo, error) {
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
	// Sidecar metadata so confirm-install can find it after restart.
	meta := fmt.Sprintf(`{"id":%q,"filename":%q,"size":%d,"sha256":%q}`,
		id, safeName, size, sha)
	_ = os.WriteFile(dst+".json", []byte(meta), 0o644)
	return &stagingInfo{ID: id, Filename: safeName, Size: size, SHA256: sha, Info: info, Path: dst}, nil
}

func findStaging(id string) (*stagingInfo, error) {
	if len(id) != 16 {
		return nil, errors.New(tr("staging_id_invalid"))
	}
	for _, c := range id {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return nil, errors.New(tr("staging_id_invalid"))
		}
	}
	entries, err := os.ReadDir(stagingDir())
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), id+"-") && strings.HasSuffix(e.Name(), ".ipk") {
			path := filepath.Join(stagingDir(), e.Name())
			info, err := validateIPK(path)
			if err != nil {
				return nil, err
			}
			sha, size, err := sha256File(path)
			if err != nil {
				return nil, err
			}
			return &stagingInfo{
				ID: id, Filename: strings.TrimPrefix(e.Name(), id+"-"),
				Size: size, SHA256: sha, Info: info, Path: path,
			}, nil
		}
	}
	return nil, errors.New(tr("staging_not_found"))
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
