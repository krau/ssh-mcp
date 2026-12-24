package config

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Mode controls which commands and file writes are permitted on a host.
type Mode string

const (
	ModeReadOnly  Mode = "readonly"
	ModeAllowlist Mode = "allowlist"
	ModeFull      Mode = "full"
)

const (
	DefaultPort           = 22
	DefaultConnectTimeout = 10 * time.Second
	DefaultIdleTimeout    = 5 * time.Minute
	DefaultExecTimeout    = 30 * time.Second
	DefaultMaxExecTimeout = 5 * time.Minute
	DefaultMaxOutputBytes = 64 * 1024
	DefaultMaxFileBytes   = 1024 * 1024
)

var envVarNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// Duration wraps time.Duration for human-readable YAML parsing (e.g. "30s", "5m").
type Duration time.Duration

func (d *Duration) UnmarshalYAML(value *yaml.Node) error {
	var s string
	if err := value.Decode(&s); err != nil {
		return fmt.Errorf("invalid duration: %w", err)
	}
	s = strings.TrimSpace(s)
	if s == "" {
		*d = 0
		return nil
	}
	parsed, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", s, err)
	}
	*d = Duration(parsed)
	return nil
}

func (d Duration) Std() time.Duration {
	return time.Duration(d)
}

// Defaults defines global fallback values for all configured hosts.
type Defaults struct {
	KnownHostsPath string   `yaml:"known_hosts_path"`
	ConnectTimeout Duration `yaml:"connect_timeout"`
	IdleTimeout    Duration `yaml:"idle_timeout"`
	ExecTimeout    Duration `yaml:"exec_timeout"`
	MaxExecTimeout Duration `yaml:"max_exec_timeout"`
	MaxOutputBytes int      `yaml:"max_output_bytes"`
	MaxFileBytes   int      `yaml:"max_file_bytes"`
	Denylist       []string `yaml:"denylist"`
}

// HostConfig defines a single managed SSH target.
// Sensitive fields are tagged json:"-" so they are never accidentally serialized.
type HostConfig struct {
	Name                  string   `yaml:"-" json:"name"`
	Host                  string   `yaml:"host" json:"host"`
	Port                  int      `yaml:"port" json:"port"`
	User                  string   `yaml:"user" json:"user"`
	KeyPath               string   `yaml:"key_path" json:"-"`
	KeyPassphraseEnv      string   `yaml:"key_passphrase_env" json:"-"`
	UseAgent              bool     `yaml:"use_agent" json:"-"`
	Description           string   `yaml:"description" json:"description,omitempty"`
	Tags                  []string `yaml:"tags" json:"tags,omitempty"`
	Mode                  Mode     `yaml:"mode" json:"mode"`
	Allowlist             []string `yaml:"allowlist" json:"-"`
	Denylist              []string `yaml:"denylist" json:"-"`
	AllowedPaths          []string `yaml:"allowed_paths" json:"allowed_paths,omitempty"`
	InsecureIgnoreHostKey bool     `yaml:"insecure_ignore_host_key" json:"-"`
	KnownHostsPath        string   `yaml:"known_hosts_path" json:"-"`
}

// PublicHostInfo is the sanitized representation returned by list_hosts.
type PublicHostInfo struct {
	Name         string   `json:"name"`
	Host         string   `json:"host"`
	Port         int      `json:"port"`
	User         string   `json:"user"`
	Description  string   `json:"description,omitempty"`
	Tags         []string `json:"tags,omitempty"`
	Mode         Mode     `json:"mode"`
	AllowedPaths []string `json:"allowed_paths,omitempty"`
}

// Config is the root configuration loaded from hosts.yaml.
type Config struct {
	Defaults Defaults               `yaml:"defaults"`
	Hosts    map[string]*HostConfig `yaml:"hosts"`
}

// Load reads, parses, normalizes, and validates a YAML configuration file.
func Load(filePath string) (*Config, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", filePath, err)
	}
	return Parse(data)
}

// Parse unmarshals, applies defaults, and validates raw YAML bytes.
func Parse(data []byte) (*Config, error) {
	var cfg Config
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("parse yaml config: %w", err)
	}
	if err := cfg.normalizeAndValidate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (c *Config) normalizeAndValidate() error {
	if c.Defaults.ConnectTimeout == 0 {
		c.Defaults.ConnectTimeout = Duration(DefaultConnectTimeout)
	}
	if c.Defaults.IdleTimeout == 0 {
		c.Defaults.IdleTimeout = Duration(DefaultIdleTimeout)
	}
	if c.Defaults.ExecTimeout == 0 {
		c.Defaults.ExecTimeout = Duration(DefaultExecTimeout)
	}
	if c.Defaults.MaxExecTimeout == 0 {
		c.Defaults.MaxExecTimeout = Duration(max(DefaultMaxExecTimeout, c.Defaults.ExecTimeout.Std()))
	}
	if c.Defaults.MaxOutputBytes == 0 {
		c.Defaults.MaxOutputBytes = DefaultMaxOutputBytes
	}
	if c.Defaults.MaxFileBytes == 0 {
		c.Defaults.MaxFileBytes = DefaultMaxFileBytes
	}

	if c.Defaults.ConnectTimeout.Std() <= 0 {
		return errors.New("defaults.connect_timeout must be > 0")
	}
	if c.Defaults.IdleTimeout.Std() <= 0 {
		return errors.New("defaults.idle_timeout must be > 0")
	}
	if c.Defaults.ExecTimeout.Std() <= 0 {
		return errors.New("defaults.exec_timeout must be > 0")
	}
	if c.Defaults.MaxExecTimeout.Std() < c.Defaults.ExecTimeout.Std() {
		return errors.New("defaults.max_exec_timeout must be >= defaults.exec_timeout")
	}
	if c.Defaults.MaxOutputBytes <= 0 {
		return errors.New("defaults.max_output_bytes must be > 0")
	}
	if c.Defaults.MaxFileBytes <= 0 {
		return errors.New("defaults.max_file_bytes must be > 0")
	}
	for i, pat := range c.Defaults.Denylist {
		if strings.TrimSpace(pat) == "" {
			return fmt.Errorf("defaults.denylist[%d] cannot be empty", i)
		}
		if _, err := regexp.Compile(pat); err != nil {
			return fmt.Errorf("defaults.denylist[%d] invalid regex %q: %w", i, pat, err)
		}
	}

	if len(c.Hosts) == 0 {
		return errors.New("at least one host must be configured under hosts")
	}

	// Lazily resolve defaults.known_hosts_path only when configured or inherited by a host.
	c.Defaults.KnownHostsPath = strings.TrimSpace(c.Defaults.KnownHostsPath)
	needsDefaultKnownHosts := c.Defaults.KnownHostsPath != ""
	if !needsDefaultKnownHosts {
		for _, h := range c.Hosts {
			if h != nil && !h.InsecureIgnoreHostKey && strings.TrimSpace(h.KnownHostsPath) == "" {
				needsDefaultKnownHosts = true
				break
			}
		}
	}
	if needsDefaultKnownHosts {
		rawKH := c.Defaults.KnownHostsPath
		if rawKH == "" {
			rawKH = "~/.ssh/known_hosts"
		}
		expandedKnownHosts, err := expandHome(rawKH)
		if err != nil {
			return fmt.Errorf("expand defaults.known_hosts_path: %w", err)
		}
		c.Defaults.KnownHostsPath = expandedKnownHosts
	}

	for name, h := range c.Hosts {
		if name == "" || strings.TrimSpace(name) != name || hasControlChars(name) {
			return fmt.Errorf("host alias %q must be non-empty without surrounding whitespace or control characters", name)
		}
		if h == nil {
			return fmt.Errorf("host %q has empty configuration", name)
		}
		h.Name = name
		h.Host = strings.TrimSpace(h.Host)
		h.User = strings.TrimSpace(h.User)
		h.KeyPath = strings.TrimSpace(h.KeyPath)
		h.KeyPassphraseEnv = strings.TrimSpace(h.KeyPassphraseEnv)
		h.KnownHostsPath = strings.TrimSpace(h.KnownHostsPath)
		h.Mode = Mode(strings.TrimSpace(string(h.Mode)))

		if err := validateHostAddress(h.Host); err != nil {
			return fmt.Errorf("host %q: %w", name, err)
		}
		if h.User == "" || hasControlChars(h.User) {
			return fmt.Errorf("host %q: user is required and must not contain control characters", name)
		}
		if h.Port == 0 {
			h.Port = DefaultPort
		}
		if h.Port < 1 || h.Port > 65535 {
			return fmt.Errorf("host %q: invalid port %d", name, h.Port)
		}
		if h.KeyPath == "" && !h.UseAgent {
			return fmt.Errorf("host %q: either key_path or use_agent must be configured", name)
		}
		if h.KeyPassphraseEnv != "" {
			if h.KeyPath == "" {
				return fmt.Errorf("host %q: key_passphrase_env requires key_path", name)
			}
			if !envVarNameRe.MatchString(h.KeyPassphraseEnv) {
				return fmt.Errorf("host %q: key_passphrase_env must be a valid environment variable name", name)
			}
		}
		if h.KeyPath != "" {
			expandedKey, err := expandHome(h.KeyPath)
			if err != nil {
				return fmt.Errorf("host %q: expand key_path: %w", name, err)
			}
			h.KeyPath = expandedKey
		}
		if !h.InsecureIgnoreHostKey {
			if h.KnownHostsPath == "" {
				h.KnownHostsPath = c.Defaults.KnownHostsPath
			} else {
				expandedKH, err := expandHome(h.KnownHostsPath)
				if err != nil {
					return fmt.Errorf("host %q: expand known_hosts_path: %w", name, err)
				}
				h.KnownHostsPath = expandedKH
			}
		} else if h.KnownHostsPath != "" {
			expandedKH, err := expandHome(h.KnownHostsPath)
			if err != nil {
				return fmt.Errorf("host %q: expand known_hosts_path: %w", name, err)
			}
			h.KnownHostsPath = expandedKH
		}

		if h.Mode == "" {
			h.Mode = ModeReadOnly
		}
		switch h.Mode {
		case ModeReadOnly, ModeAllowlist, ModeFull:
		default:
			return fmt.Errorf("host %q: invalid mode %q (expected readonly, allowlist, or full)", name, h.Mode)
		}

		if h.Mode == ModeAllowlist && len(h.Allowlist) == 0 {
			return fmt.Errorf("host %q: mode is allowlist but allowlist is empty", name)
		}
		for i, pat := range h.Allowlist {
			if strings.TrimSpace(pat) == "" {
				return fmt.Errorf("host %q: allowlist[%d] cannot be empty", name, i)
			}
			if _, err := regexp.Compile(pat); err != nil {
				return fmt.Errorf("host %q: allowlist[%d] invalid regex %q: %w", name, i, pat, err)
			}
		}
		for i, pat := range h.Denylist {
			if strings.TrimSpace(pat) == "" {
				return fmt.Errorf("host %q: denylist[%d] cannot be empty", name, i)
			}
			if _, err := regexp.Compile(pat); err != nil {
				return fmt.Errorf("host %q: denylist[%d] invalid regex %q: %w", name, i, pat, err)
			}
		}

		cleanedPaths := make([]string, 0, len(h.AllowedPaths))
		for i, rawPath := range h.AllowedPaths {
			if hasControlChars(rawPath) {
				return fmt.Errorf("host %q: allowed_paths[%d] must not contain control characters", name, i)
			}
			p := strings.TrimSpace(rawPath)
			if p == "" || !strings.HasPrefix(p, "/") {
				return fmt.Errorf("host %q: allowed_paths[%d] %q must be an absolute path starting with /", name, i, rawPath)
			}
			if hasDotDotSegment(p) {
				return fmt.Errorf("host %q: allowed_paths[%d] %q cannot contain '..' segments", name, i, rawPath)
			}
			cleanedPaths = append(cleanedPaths, path.Clean(p))
		}
		h.AllowedPaths = cleanedPaths
	}

	return nil
}

func validateHostAddress(addr string) error {
	if addr == "" {
		return errors.New("host address is required")
	}
	if hasControlChars(addr) || strings.ContainsAny(addr, " \t") {
		return fmt.Errorf("invalid host address %q: must not contain whitespace or control characters", addr)
	}
	// Bare IPv6 literals are valid; otherwise reject host:port embedded in host field.
	if _, err := netip.ParseAddr(addr); err != nil {
		if _, _, splitErr := net.SplitHostPort(addr); splitErr == nil {
			return fmt.Errorf("host address %q must not embed a port (use the port field instead)", addr)
		}
	}
	return nil
}

// Host returns the HostConfig for the given alias.
func (c *Config) Host(name string) (*HostConfig, bool) {
	h, ok := c.Hosts[name]
	return h, ok
}

// PublicHosts returns sanitized host info sorted alphabetically by alias.
func (c *Config) PublicHosts() []PublicHostInfo {
	names := make([]string, 0, len(c.Hosts))
	for name := range c.Hosts {
		names = append(names, name)
	}
	sort.Strings(names)

	out := make([]PublicHostInfo, 0, len(names))
	for _, name := range names {
		h := c.Hosts[name]
		tags := append([]string(nil), h.Tags...)
		paths := append([]string(nil), h.AllowedPaths...)
		out = append(out, PublicHostInfo{
			Name:         h.Name,
			Host:         h.Host,
			Port:         h.Port,
			User:         h.User,
			Description:  h.Description,
			Tags:         tags,
			Mode:         h.Mode,
			AllowedPaths: paths,
		})
	}
	return out
}

func expandHome(p string) (string, error) {
	if p == "~" || strings.HasPrefix(p, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		if p == "~" {
			return home, nil
		}
		return filepath.Join(home, p[2:]), nil
	}
	return p, nil
}

func hasDotDotSegment(p string) bool {
	for seg := range strings.SplitSeq(p, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

func hasControlChars(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}
