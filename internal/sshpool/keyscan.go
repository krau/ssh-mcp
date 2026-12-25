package sshpool

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

var errHostKeyCaptured = errors.New("host key captured")

// HostKeyScanResult holds a scanned remote SSH server host key.
type HostKeyScanResult struct {
	Host        string `json:"host"`
	Port        int    `json:"port"`
	KeyType     string `json:"key_type"`
	Fingerprint string `json:"fingerprint"`
	Line        string `json:"known_hosts_line"`
}

// ScanHostKey connects to host:port using Go's native SSH handshake (without authenticating)
// to capture the server's public host key and format a known_hosts entry.
func ScanHostKey(ctx context.Context, host string, port int) (*HostKeyScanResult, error) {
	host = strings.TrimSpace(host)
	if host == "" {
		return nil, errors.New("host is required")
	}
	if port <= 0 {
		port = 22
	}
	if port > 65535 {
		return nil, fmt.Errorf("invalid port %d", port)
	}

	scanCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	addr := net.JoinHostPort(host, strconv.Itoa(port))
	rawConn, err := (&net.Dialer{}).DialContext(scanCtx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", addr, err)
	}
	defer rawConn.Close()

	if deadline, ok := scanCtx.Deadline(); ok {
		_ = rawConn.SetDeadline(deadline)
	}
	stopCancel := context.AfterFunc(scanCtx, func() {
		_ = rawConn.Close()
	})
	defer stopCancel()

	var captured ssh.PublicKey
	sshCfg := &ssh.ClientConfig{
		User: "ssh-mcp-probe",
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			captured = key
			return errHostKeyCaptured
		},
	}

	c, _, _, err := ssh.NewClientConn(rawConn, addr, sshCfg)
	if c != nil {
		_ = c.Close()
	}
	if captured == nil {
		if err != nil {
			return nil, fmt.Errorf("scan host key %s: %w", addr, err)
		}
		return nil, fmt.Errorf("scan host key %s: server presented no host key", addr)
	}

	normHost := knownhosts.Normalize(addr)
	line := knownhosts.Line([]string{normHost}, captured)
	return &HostKeyScanResult{
		Host:        host,
		Port:        port,
		KeyType:     captured.Type(),
		Fingerprint: ssh.FingerprintSHA256(captured),
		Line:        line,
	}, nil
}

// UpsertKnownHosts atomically adds or replaces the entry for (host, port, keyType) in knownHostsPath.
func UpsertKnownHosts(knownHostsPath string, res *HostKeyScanResult) error {
	knownHostsPath = strings.TrimSpace(knownHostsPath)
	if knownHostsPath == "" {
		return errors.New("known_hosts path is required")
	}
	if res == nil || strings.TrimSpace(res.Line) == "" {
		return errors.New("empty host key scan result")
	}

	if info, err := os.Lstat(knownHostsPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("known_hosts path %q must not be a symlink", knownHostsPath)
		}
		if info.IsDir() {
			return fmt.Errorf("known_hosts path %q is a directory", knownHostsPath)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("stat known_hosts %q: %w", knownHostsPath, err)
	}

	addr := net.JoinHostPort(res.Host, strconv.Itoa(res.Port))
	normHost := knownhosts.Normalize(addr)

	var kept []string
	if f, err := os.Open(knownHostsPath); err == nil {
		scanner := bufio.NewScanner(f)
		for scanner.Scan() {
			line := scanner.Text()
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				kept = append(kept, line)
				continue
			}
			fields := strings.Fields(trimmed)
			if len(fields) >= 2 && fields[0] == normHost && fields[1] == res.KeyType {
				continue
			}
			kept = append(kept, line)
		}
		_ = f.Close()
		if err := scanner.Err(); err != nil {
			return fmt.Errorf("read known_hosts %q: %w", knownHostsPath, err)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("open known_hosts %q: %w", knownHostsPath, err)
	}

	kept = append(kept, strings.TrimSpace(res.Line))
	content := strings.Join(kept, "\n") + "\n"

	dir := filepath.Dir(knownHostsPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create known_hosts dir %q: %w", dir, err)
	}

	tmp, err := os.CreateTemp(dir, ".known_hosts-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp known_hosts: %w", err)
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
			return fmt.Errorf("chmod temp known_hosts: %w", err)
		}
	}
	if _, err := tmp.WriteString(content); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp known_hosts: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp known_hosts: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp known_hosts: %w", err)
	}
	if err := os.Rename(tmpName, knownHostsPath); err != nil {
		return fmt.Errorf("replace known_hosts %q: %w", knownHostsPath, err)
	}
	cleanupTmp = false
	return nil
}
