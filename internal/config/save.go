package config

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"gopkg.in/yaml.v3"
)

// MarshalYAML formats Duration as a readable Go duration string (e.g. "30s", "5m0s").
func (d Duration) MarshalYAML() (any, error) {
	return time.Duration(d).String(), nil
}

// Clone returns a deep copy of Config so callers can edit hosts safely before saving.
func (c *Config) Clone() *Config {
	if c == nil {
		return nil
	}
	cp := &Config{
		Defaults: Defaults{
			KnownHostsPath: c.Defaults.KnownHostsPath,
			ConnectTimeout: c.Defaults.ConnectTimeout,
			IdleTimeout:    c.Defaults.IdleTimeout,
			ExecTimeout:    c.Defaults.ExecTimeout,
			MaxExecTimeout: c.Defaults.MaxExecTimeout,
			MaxOutputBytes: c.Defaults.MaxOutputBytes,
			MaxFileBytes:   c.Defaults.MaxFileBytes,
			Denylist:       append([]string(nil), c.Defaults.Denylist...),
		},
		Hosts: make(map[string]*HostConfig, len(c.Hosts)),
	}
	for name, h := range c.Hosts {
		if h == nil {
			continue
		}
		hcp := *h
		hcp.Tags = append([]string(nil), h.Tags...)
		hcp.Allowlist = append([]string(nil), h.Allowlist...)
		hcp.Denylist = append([]string(nil), h.Denylist...)
		hcp.AllowedPaths = append([]string(nil), h.AllowedPaths...)
		cp.Hosts[name] = &hcp
	}
	return cp
}

// MarshalAndValidate serializes cfg to YAML and re-validates it via Parse, returning both
// the YAML bytes and the normalized Config.
func MarshalAndValidate(cfg *Config) ([]byte, *Config, error) {
	raw, err := yaml.Marshal(cfg)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal yaml config: %w", err)
	}
	validated, err := Parse(raw)
	if err != nil {
		return nil, nil, err
	}
	return raw, validated, nil
}

// Save validates cfg and atomically writes it to filePath with 0600 permissions, refusing symlinks.
func Save(filePath string, cfg *Config) (*Config, error) {
	raw, validated, err := MarshalAndValidate(cfg)
	if err != nil {
		return nil, err
	}

	if info, err := os.Lstat(filePath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("config path %q must not be a symlink", filePath)
		}
		if info.IsDir() {
			return nil, fmt.Errorf("config path %q is a directory", filePath)
		}
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("stat config %q: %w", filePath, err)
	}

	dir := filepath.Dir(filePath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create config dir %q: %w", dir, err)
	}

	tmp, err := os.CreateTemp(dir, ".hosts-*.yaml.tmp")
	if err != nil {
		return nil, fmt.Errorf("create temp config file: %w", err)
	}
	tmpName := tmp.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpName)
		}
	}()

	if runtime.GOOS != "windows" {
		if err := tmp.Chmod(0o600); err != nil {
			_ = tmp.Close()
			return nil, fmt.Errorf("chmod temp config file: %w", err)
		}
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return nil, fmt.Errorf("write temp config file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return nil, fmt.Errorf("sync temp config file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return nil, fmt.Errorf("close temp config file: %w", err)
	}
	if err := os.Rename(tmpName, filePath); err != nil {
		return nil, fmt.Errorf("replace config file %q: %w", filePath, err)
	}
	cleanupTmp = false
	return validated, nil
}
