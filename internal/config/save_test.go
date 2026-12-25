package config

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestSaveRoundTripAndSymlinkRejection(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "hosts.yaml")
	khPath := filepath.Join(dir, "known_hosts")

	orig := &Config{
		Defaults: Defaults{
			KnownHostsPath: khPath,
			ConnectTimeout: Duration(10 * time.Second),
			IdleTimeout:    Duration(5 * time.Minute),
			ExecTimeout:    Duration(30 * time.Second),
			MaxExecTimeout: Duration(5 * time.Minute),
			MaxOutputBytes: 65536,
			MaxFileBytes:   1048576,
		},
		Hosts: map[string]*HostConfig{
			"vm1": {
				Host:         "10.0.0.1",
				Port:         22,
				User:         "root",
				KeyPath:      "/tmp/id_ed25519",
				Mode:         ModeFull,
				AllowedPaths: []string{"/"},
			},
		},
	}

	saved, err := Save(cfgPath, orig)
	if err != nil {
		t.Fatalf("Save: %v", err)
	}
	if _, ok := saved.Host("vm1"); !ok {
		t.Fatal("expected vm1 in saved config")
	}

	if runtime.GOOS != "windows" {
		info, err := os.Stat(cfgPath)
		if err != nil {
			t.Fatalf("stat saved config: %v", err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("expected 0600 permissions, got %04o", perm)
		}
	}

	reloaded, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load after Save: %v", err)
	}
	h, ok := reloaded.Host("vm1")
	if !ok || h.Host != "10.0.0.1" || h.Mode != ModeFull {
		t.Fatalf("unexpected reloaded host: %+v", h)
	}

	// Refuse symlink target.
	linkPath := filepath.Join(dir, "link.yaml")
	if err := os.Symlink(cfgPath, linkPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := Save(linkPath, orig); err == nil {
		t.Fatal("expected Save to reject symlink path")
	}
}
