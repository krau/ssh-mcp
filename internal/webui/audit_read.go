package webui

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	maxAuditReadTailBytes = 2 * 1024 * 1024
	defaultAuditLimit     = 100
	maxAuditLimit         = 500
)

// AuditEntry mirrors the JSONL lines written by internal/audit.
type AuditEntry struct {
	Time       string `json:"time"`
	Tool       string `json:"tool"`
	Host       string `json:"host,omitempty"`
	ClientID   string `json:"client_id,omitempty"`
	RemoteAddr string `json:"remote_addr,omitempty"`
	Command    string `json:"command,omitempty"`
	Path       string `json:"path,omitempty"`
	ExitCode   *int   `json:"exit_code,omitempty"`
	DurationMS int64  `json:"duration_ms"`
	Allowed    bool   `json:"allowed"`
	Truncated  bool   `json:"truncated,omitempty"`
	Error      string `json:"error,omitempty"`
}

// AuditFilter controls filtering of returned audit entries.
type AuditFilter struct {
	Host    string
	Tool    string
	Allowed string // "", "true", "false"
	Query   string
	Limit   int
}

func readAuditEntries(filePath string, filter AuditFilter) ([]AuditEntry, error) {
	p, err := expandHomePath(filePath)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(p)
	if err != nil {
		if os.IsNotExist(err) {
			return []AuditEntry{}, nil
		}
		return nil, fmt.Errorf("open audit log: %w", err)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat audit log: %w", err)
	}
	size := info.Size()
	start := max(size-maxAuditReadTailBytes, int64(0))
	if start > 0 {
		if _, err := f.Seek(start, io.SeekStart); err != nil {
			return nil, fmt.Errorf("seek audit log: %w", err)
		}
	}

	raw, err := io.ReadAll(io.LimitReader(f, maxAuditReadTailBytes))
	if err != nil {
		return nil, fmt.Errorf("read audit log: %w", err)
	}
	if start > 0 {
		// Drop partial leading line after seeking into the middle of the file.
		if idx := bytes.IndexByte(raw, '\n'); idx >= 0 {
			raw = raw[idx+1:]
		} else {
			return []AuditEntry{}, nil
		}
	}

	limit := filter.Limit
	if limit <= 0 {
		limit = defaultAuditLimit
	}
	if limit > maxAuditLimit {
		limit = maxAuditLimit
	}

	hostFilter := strings.ToLower(strings.TrimSpace(filter.Host))
	toolFilter := strings.ToLower(strings.TrimSpace(filter.Tool))
	allowedFilter := strings.ToLower(strings.TrimSpace(filter.Allowed))
	queryFilter := strings.ToLower(strings.TrimSpace(filter.Query))

	lines := bytes.Split(raw, []byte("\n"))
	entries := make([]AuditEntry, 0, min(limit, len(lines)))
	for i := len(lines) - 1; i >= 0 && len(entries) < limit; i-- {
		line := bytes.TrimSpace(lines[i])
		if len(line) == 0 {
			continue
		}
		var ev AuditEntry
		if err := json.Unmarshal(line, &ev); err != nil {
			continue
		}
		if ev.Tool == "" && ev.Time == "" {
			continue
		}
		if hostFilter != "" && strings.ToLower(ev.Host) != hostFilter {
			continue
		}
		if toolFilter != "" && strings.ToLower(ev.Tool) != toolFilter {
			continue
		}
		if allowedFilter == "true" && !ev.Allowed {
			continue
		}
		if allowedFilter == "false" && ev.Allowed {
			continue
		}
		if queryFilter != "" {
			haystack := strings.ToLower(strings.Join([]string{
				ev.Tool, ev.Host, ev.ClientID, ev.RemoteAddr, ev.Command, ev.Path, ev.Error,
			}, " "))
			if !strings.Contains(haystack, queryFilter) {
				continue
			}
		}
		entries = append(entries, ev)
	}
	return entries, nil
}

func expandHomePath(p string) (string, error) {
	p = strings.TrimSpace(p)
	if p == "" {
		return "", nil
	}
	if p == "~" || strings.HasPrefix(p, "~/") {
		home, err := os.UserHomeDir()
		if err != nil || home == "" {
			return "", fmt.Errorf("resolve home directory for %q: %w", p, err)
		}
		if p == "~" {
			return home, nil
		}
		return filepath.Join(home, p[2:]), nil
	}
	return p, nil
}
