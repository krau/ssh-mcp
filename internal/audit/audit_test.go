package audit

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuditFieldClamping(t *testing.T) {
	var buf bytes.Buffer
	l := New(&buf)
	l.Log(context.Background(), Event{
		Tool:    "exec_command",
		Host:    "prod",
		Command: strings.Repeat("a", maxAuditFieldBytes+500),
		Allowed: false,
		Error:   "blocked",
	})
	out := buf.String()
	if !strings.Contains(out, "...[truncated]") {
		t.Fatalf("expected oversized command to be truncated in audit log")
	}
	if len(out) > maxAuditFieldBytes+512 {
		t.Fatalf("audit entry unexpectedly large: %d bytes", len(out))
	}
}

func TestAuditNewFromPathRejectsSymlinkAndEnforces0600(t *testing.T) {
	dir := t.TempDir()
	realFile := filepath.Join(dir, "audit.jsonl")
	if err := os.WriteFile(realFile, nil, 0o644); err != nil {
		t.Fatalf("create file: %v", err)
	}

	linkPath := filepath.Join(dir, "link.jsonl")
	if err := os.Symlink(realFile, linkPath); err != nil {
		t.Fatalf("create symlink: %v", err)
	}
	if _, _, err := NewFromPath(linkPath); err == nil {
		t.Fatal("expected NewFromPath to reject symlink")
	}

	_, closer, err := NewFromPath(realFile)
	if err != nil {
		t.Fatalf("NewFromPath failed: %v", err)
	}
	defer closer()

	info, err := os.Stat(realFile)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected 0600 permissions on audit log, got %04o", perm)
	}
}

func TestAuditExpandsHomeAndLogsRequestMeta(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	logger, closer, err := NewFromPath("~/sub-audit.jsonl")
	if err != nil {
		t.Fatalf("NewFromPath with tilde: %v", err)
	}
	ctx := WithRequestMeta(context.Background(), RequestMeta{
		ClientID:   "sshmcp_c_test",
		RemoteAddr: "203.0.113.42",
	})
	logger.Log(ctx, Event{
		Tool:    "exec_command",
		Host:    "vm1",
		Command: "uptime",
		Allowed: true,
	})
	_ = closer()

	raw, err := os.ReadFile(filepath.Join(home, "sub-audit.jsonl"))
	if err != nil {
		t.Fatalf("read expanded audit file: %v", err)
	}
	out := string(raw)
	if !strings.Contains(out, `"client_id":"sshmcp_c_test"`) || !strings.Contains(out, `"remote_addr":"203.0.113.42"`) {
		t.Fatalf("expected client_id and remote_addr in audit output, got: %s", out)
	}
}
