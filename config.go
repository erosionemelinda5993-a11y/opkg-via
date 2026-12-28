package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
)

// version is overridden at release build time via -ldflags -X.
var version = "0.4.1"

const defaultPort = 8931

// Paths are overridable via environment for tests and non-standard layouts.
func configPath() string {
	if p := os.Getenv("OPKG_VIA_CONFIG"); p != "" {
		return p
	}
	return "/opt/etc/opkg-via/config.json"
}

func configDir() string { return filepath.Dir(configPath()) }

func dataDir() string {
	if p := os.Getenv("OPKG_VIA_DATA_DIR"); p != "" {
		return p
	}
	if cfg, err := loadConfig(); err == nil && cfg.DataDir != "" {
		return cfg.DataDir
	}
	return "/opt/var/lib/opkg-via"
}

func opkgBinary() string {
	if p := os.Getenv("OPKG_VIA_OPKG"); p != "" {
		return p
	}
	return "/opt/bin/opkg"
}

func opkgConfDir() string {
	if p := os.Getenv("OPKG_VIA_OPKG_CONF_DIR"); p != "" {
		return p
	}
	return "/opt/etc"
}

type Config struct {
	Listen       string `json:"listen,omitempty"` // empty = auto (br0 IPv4, else 127.0.0.1)
	Port         int    `json:"port,omitempty"`
	DataDir      string `json:"data_dir,omitempty"`
	PasswordSalt string `json:"password_salt"`
	PasswordHash string `json:"password_hash"`
}

func loadConfig() (*Config, error) {
	data, err := os.ReadFile(configPath())
	if err != nil {
		return nil, err
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf(tr("parse_config_fail"), configPath(), err)
	}
	if cfg.Port == 0 {
		cfg.Port = defaultPort
	}
	return &cfg, nil
}

func saveConfig(cfg *Config) error {
	if err := os.MkdirAll(configDir(), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	tmp := configPath() + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, configPath())
}

// pbkdf2SHA256 is a minimal PBKDF2-HMAC-SHA256 (stdlib only).
func pbkdf2SHA256(password, salt []byte, iter, keyLen int) []byte {
	hLen := sha256.Size
	numBlocks := (keyLen + hLen - 1) / hLen
	var dk []byte
	for block := 1; block <= numBlocks; block++ {
		mac := hmac.New(sha256.New, password)
		mac.Write(salt)
		var blk [4]byte
		binary.BigEndian.PutUint32(blk[:], uint32(block))
		mac.Write(blk[:])
		u := mac.Sum(nil)
		t := make([]byte, len(u))
		copy(t, u)
		for i := 1; i < iter; i++ {
			mac = hmac.New(sha256.New, password)
			mac.Write(u)
			u = mac.Sum(nil)
			for j := range t {
				t[j] ^= u[j]
			}
		}
		dk = append(dk, t...)
	}
	return dk[:keyLen]
}

const pbkdf2Iter = 100000

func hashPassword(password string) (saltB64, hashB64 string, err error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", "", err
	}
	hash := pbkdf2SHA256([]byte(password), salt, pbkdf2Iter, 32)
	return base64.StdEncoding.EncodeToString(salt),
		base64.StdEncoding.EncodeToString(hash), nil
}

func checkPassword(cfg *Config, password string) bool {
	salt, err1 := base64.StdEncoding.DecodeString(cfg.PasswordSalt)
	want, err2 := base64.StdEncoding.DecodeString(cfg.PasswordHash)
	if err1 != nil || err2 != nil || len(want) == 0 {
		return false
	}
	got := pbkdf2SHA256([]byte(password), salt, pbkdf2Iter, len(want))
	return subtle.ConstantTimeCompare(got, want) == 1
}

func randomPassword() (string, error) {
	const alphabet = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789"
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	var sb strings.Builder
	for i, b := range buf {
		if i > 0 && i%4 == 0 {
			sb.WriteByte('-')
		}
		sb.WriteByte(alphabet[int(b)%len(alphabet)])
	}
	return sb.String(), nil
}

func randomToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// initConfig creates config + initial password if absent. It never resets an
// existing config. Returns (created, initialPasswordFile, error).
func initConfig() (bool, string, error) {
	if _, err := os.Stat(configPath()); err == nil {
		return false, filepath.Join(configDir(), "initial-password"), nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, "", err
	}
	pw, err := randomPassword()
	if err != nil {
		return false, "", err
	}
	salt, hash, err := hashPassword(pw)
	if err != nil {
		return false, "", err
	}
	cfg := &Config{Port: defaultPort, PasswordSalt: salt, PasswordHash: hash}
	if err := saveConfig(cfg); err != nil {
		return false, "", err
	}
	pwFile := filepath.Join(configDir(), "initial-password")
	if err := os.WriteFile(pwFile, []byte(pw+"\n"), 0o600); err != nil {
		return false, "", err
	}
	return true, pwFile, nil
}

func setPassword(password string) error {
	cfg, err := loadConfig()
	if err != nil {
		// Allow passwd to bootstrap a missing config.
		if _, _, ierr := initConfig(); ierr != nil {
			return ierr
		}
		cfg, err = loadConfig()
		if err != nil {
			return err
		}
	}
	salt, hash, err := hashPassword(password)
	if err != nil {
		return err
	}
	cfg.PasswordSalt, cfg.PasswordHash = salt, hash
	return saveConfig(cfg)
}

// EgressSpec is the per-operation egress choice. It is never persisted as an
// active setting: every operation starts from default.
type EgressSpec struct {
	Mode          string   `json:"mode"` // default | iface | proxy
	Iface         string   `json:"iface,omitempty"`
	Proxy         string   `json:"proxy,omitempty"` // socks5://host:port or http://host:port
	DNS           []string `json:"dns,omitempty"`   // iface mode only; host or host:port
	AllowInsecure bool     `json:"allow_insecure,omitempty"`
}

var ifaceNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.\-]{0,14}$`)

func (s *EgressSpec) normalize() error {
	if s.Mode == "" {
		s.Mode = "default"
	}
	switch s.Mode {
	case "default":
		s.Iface, s.Proxy = "", ""
	case "iface":
		s.Iface = strings.TrimSpace(s.Iface)
		if !ifaceNameRe.MatchString(s.Iface) {
			return fmt.Errorf(tr("iface_name_invalid"), s.Iface)
		}
		s.Proxy = ""
	case "proxy":
		s.Proxy = strings.TrimSpace(s.Proxy)
		u, err := url.Parse(s.Proxy)
		if err != nil || (u.Scheme != "socks5" && u.Scheme != "http") || u.Host == "" {
			return fmt.Errorf(tr("proxy_invalid"), maskProxyURL(s.Proxy))
		}
		if _, _, err := net.SplitHostPort(u.Host); err != nil {
			return fmt.Errorf(tr("proxy_no_port"), maskProxyURL(s.Proxy))
		}
		s.Iface = ""
	default:
		return fmt.Errorf(tr("egress_mode_unknown"), s.Mode)
	}
	// Validate DNS entries.
	var dns []string
	for _, d := range s.DNS {
		d = strings.TrimSpace(d)
		if d == "" {
			continue
		}
		host := d
		if h, _, err := net.SplitHostPort(d); err == nil {
			host = h
		}
		if net.ParseIP(host) == nil {
			return fmt.Errorf(tr("dns_must_ip"), d)
		}
		dns = append(dns, d)
	}
	s.DNS = dns
	return nil
}

// maskProxyURL redacts userinfo (user:password) from a proxy URL for
// logs and snapshots, keeping scheme/host/port recognizable.
func maskProxyURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.User == nil {
		if err != nil {
			// Unparseable: still never echo a possible credential.
			if i := strings.LastIndex(raw, "@"); i >= 0 {
				if j := strings.Index(raw, "://"); j >= 0 && j < i {
					return raw[:j+3] + "***@" + raw[i+1:]
				}
				return "***@" + raw[i+1:]
			}
		}
		return raw
	}
	u.User = url.User("***")
	return u.String()
}

// redacted returns a copy safe for task snapshots shown in the UI.
func (s EgressSpec) redacted() EgressSpec {
	s.Proxy = maskProxyURL(s.Proxy)
	return s
}

func (s EgressSpec) describe() string {
	switch s.Mode {
	case "iface":
		return tr("describe_iface", s.Iface)
	case "proxy":
		return tr("describe_proxy", maskProxyURL(s.Proxy))
	default:
		return tr("describe_default")
	}
}

// egressFromEnv reconstructs the spec passed to the wget shim.
func egressFromEnv() EgressSpec {
	spec := EgressSpec{
		Mode:          os.Getenv("OPKG_VIA_MODE"),
		Iface:         os.Getenv("OPKG_VIA_IFACE"),
		Proxy:         os.Getenv("OPKG_VIA_PROXY"),
		AllowInsecure: os.Getenv("OPKG_VIA_ALLOW_INSECURE") == "1",
	}
	if d := os.Getenv("OPKG_VIA_DNS"); d != "" {
		spec.DNS = strings.Split(d, ",")
	}
	if spec.Mode == "" {
		spec.Mode = "default"
	}
	// wget shim inherits the Web UI language for its log lines.
	setLang(negotiateLang(os.Getenv("OPKG_VIA_LANG"), ""))
	return spec
}

func (s EgressSpec) env() []string {
	allow := "0"
	if s.AllowInsecure {
		allow = "1"
	}
	return []string{
		"OPKG_VIA_MODE=" + s.Mode,
		"OPKG_VIA_IFACE=" + s.Iface,
		"OPKG_VIA_PROXY=" + s.Proxy,
		"OPKG_VIA_DNS=" + strings.Join(s.DNS, ","),
		"OPKG_VIA_ALLOW_INSECURE=" + allow,
		"OPKG_VIA_LANG=" + curLang(),
	}
}

var packageNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+._-]*$`)

func validatePackageNames(pkgs []string) error {
	for _, p := range pkgs {
		if !packageNameRe.MatchString(p) {
			return fmt.Errorf(tr("package_name_invalid"), p)
		}
	}
	return nil
}

func entwareArch() string {
	switch runtime.GOARCH {
	case "arm64":
		return "aarch64-3.10"
	case "mipsle":
		return "mipsel-3.4"
	case "mips":
		return "mips-3.4"
	default:
		return runtime.GOARCH
	}
}

// listenAddr resolves the Web UI bind address: explicit config wins, else
// br0 IPv4 (LAN), else loopback. Never 0.0.0.0 by default.
func listenAddr(cfg *Config) string {
	port := cfg.Port
	if port == 0 {
		port = defaultPort
	}
	if cfg.Listen != "" {
		if _, _, err := net.SplitHostPort(cfg.Listen); err == nil {
			return cfg.Listen
		}
		return net.JoinHostPort(cfg.Listen, fmt.Sprint(port))
	}
	if ip := ifaceIPv4("br0"); ip != "" {
		return net.JoinHostPort(ip, fmt.Sprint(port))
	}
	return net.JoinHostPort("127.0.0.1", fmt.Sprint(port))
}

func ifaceIPv4(name string) string {
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return ""
	}
	addrs, err := ifc.Addrs()
	if err != nil {
		return ""
	}
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip4 := ip.To4(); ip4 != nil {
			return ip4.String()
		}
	}
	return ""
}
