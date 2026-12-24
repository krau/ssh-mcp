package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/krau/ssh-mcp/internal/audit"
	"github.com/krau/ssh-mcp/internal/config"
	"github.com/krau/ssh-mcp/internal/policy"
	"github.com/krau/ssh-mcp/internal/sshpool"
)

type fakeRunner struct {
	execCalls  int
	readCalls  int
	writeCalls int
	lastMode   os.FileMode
	files      map[string][]byte
}

func (f *fakeRunner) Exec(_ context.Context, host, command string, _ time.Duration, maxOutputBytes int) (*sshpool.ExecResult, error) {
	f.execCalls++
	out := "ran:" + host + ":" + command
	truncated := false
	if len(out) > maxOutputBytes {
		out = out[:maxOutputBytes]
		truncated = true
	}
	return &sshpool.ExecResult{
		ExitCode:        0,
		DurationMS:      12,
		Stdout:          out,
		StdoutTruncated: truncated,
	}, nil
}

func (f *fakeRunner) HostStatus(_ context.Context, host string, _ time.Duration) (*sshpool.HostStatus, error) {
	return &sshpool.HostStatus{
		Host:       host,
		Hostname:   host + ".internal",
		Uptime:     "up 3 days",
		Load:       &sshpool.LoadAvg{Load1: 0.1, Load5: 0.2, Load15: 0.3},
		Memory:     &sshpool.MemoryUsage{TotalBytes: 1000, UsedBytes: 250, AvailableBytes: 750, UsedPercent: 25},
		DurationMS: 8,
	}, nil
}

func (f *fakeRunner) ReadFile(_ context.Context, _ string, remotePath string, maxBytes int) (*sshpool.ReadFileResult, error) {
	f.readCalls++
	data, ok := f.files[remotePath]
	if !ok {
		return nil, os.ErrNotExist
	}
	truncated := false
	content := data
	if len(content) > maxBytes {
		content = content[:maxBytes]
		truncated = true
	}
	return &sshpool.ReadFileResult{
		Path:      remotePath,
		Size:      int64(len(data)),
		Truncated: truncated,
		Content:   string(content),
	}, nil
}

func (f *fakeRunner) WriteFile(_ context.Context, _ string, remotePath string, content []byte, perm os.FileMode) (*sshpool.WriteFileResult, error) {
	f.writeCalls++
	f.lastMode = perm
	if f.files == nil {
		f.files = make(map[string][]byte)
	}
	f.files[remotePath] = append([]byte(nil), content...)
	return &sshpool.WriteFileResult{
		Path:         remotePath,
		BytesWritten: len(content),
	}, nil
}

func (f *fakeRunner) Close() error { return nil }

func setupTestServer(t *testing.T) (*mcp.Server, *fakeRunner, *bytes.Buffer) {
	t.Helper()
	cfg, err := config.Parse([]byte(`
defaults:
  max_output_bytes: 128
  max_file_bytes: 64
hosts:
  prod:
    host: 10.0.0.10
    user: ops
    key_path: /root/.ssh/secret_key
    key_passphrase_env: TOP_SECRET_PASS
    description: Production readonly host
    tags: [prod]
    mode: readonly
    allowed_paths:
      - /var/log
  dev:
    host: 10.0.0.20
    user: dev
    use_agent: true
    mode: full
    allowed_paths:
      - /tmp/app
`))
	if err != nil {
		t.Fatalf("parse config: %v", err)
	}
	eng, err := policy.NewEngine(cfg)
	if err != nil {
		t.Fatalf("new policy: %v", err)
	}
	var auditBuf bytes.Buffer
	runner := &fakeRunner{
		files: map[string][]byte{
			"/var/log/app.log": []byte("line1\nline2\n"),
		},
	}
	srv := New(Dependencies{
		Config: cfg,
		Policy: eng,
		Runner: runner,
		Audit:  audit.New(&auditBuf),
	})
	return srv, runner, &auditBuf
}

func TestMCPToolsEndToEnd(t *testing.T) {
	ctx := context.Background()
	srv, runner, auditBuf := setupTestServer(t)

	clientTransport, serverTransport := mcp.NewInMemoryTransports()
	serverSession, err := srv.Connect(ctx, serverTransport, nil)
	if err != nil {
		t.Fatalf("server connect: %v", err)
	}
	defer serverSession.Close()

	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "1.0.0"}, nil)
	clientSession, err := client.Connect(ctx, clientTransport, nil)
	if err != nil {
		t.Fatalf("client connect: %v", err)
	}
	defer clientSession.Close()

	// 1. list_hosts must return hosts without secrets.
	res, err := clientSession.CallTool(ctx, &mcp.CallToolParams{Name: "list_hosts"})
	if err != nil || res.IsError {
		t.Fatalf("list_hosts failed: err=%v res=%+v", err, res)
	}
	rawJSON, _ := json.Marshal(res.StructuredContent)
	if strings.Contains(string(rawJSON), "secret_key") || strings.Contains(string(rawJSON), "TOP_SECRET_PASS") {
		t.Fatalf("list_hosts leaked sensitive config: %s", rawJSON)
	}

	// 2. exec_command allowed on readonly host.
	res, err = clientSession.CallTool(ctx, &mcp.CallToolParams{
		Name: "exec_command",
		Arguments: map[string]any{
			"host":    "prod",
			"command": "ls -la /var/log",
		},
	})
	if err != nil || res.IsError {
		t.Fatalf("exec_command allowed failed: err=%v res=%+v", err, res)
	}
	if runner.execCalls != 1 {
		t.Fatalf("expected 1 exec call, got %d", runner.execCalls)
	}

	// 3. exec_command blocked on dangerous command (must return tool IsError and NOT call runner).
	res, err = clientSession.CallTool(ctx, &mcp.CallToolParams{
		Name: "exec_command",
		Arguments: map[string]any{
			"host":    "dev",
			"command": "rm -rf /",
		},
	})
	if err != nil {
		t.Fatalf("expected tool-level error rather than protocol error, got %v", err)
	}
	if !res.IsError {
		t.Fatal("expected IsError=true for blocked command")
	}
	if runner.execCalls != 1 {
		t.Fatalf("blocked command must not invoke runner, execCalls=%d", runner.execCalls)
	}

	// 4. host_status returns snapshot.
	res, err = clientSession.CallTool(ctx, &mcp.CallToolParams{
		Name:      "host_status",
		Arguments: map[string]any{"host": "prod"},
	})
	if err != nil || res.IsError {
		t.Fatalf("host_status failed: err=%v res=%+v", err, res)
	}

	// 5. read_file succeeds under allowed_paths and blocks traversal.
	res, err = clientSession.CallTool(ctx, &mcp.CallToolParams{
		Name:      "read_file",
		Arguments: map[string]any{"host": "prod", "path": "/var/log/app.log"},
	})
	if err != nil || res.IsError {
		t.Fatalf("read_file failed: err=%v res=%+v", err, res)
	}
	res, err = clientSession.CallTool(ctx, &mcp.CallToolParams{
		Name:      "read_file",
		Arguments: map[string]any{"host": "prod", "path": "/etc/passwd"},
	})
	if err != nil || !res.IsError {
		t.Fatalf("expected read_file outside allowed_paths to fail: err=%v res=%+v", err, res)
	}

	// 6. write_file blocked on readonly host, succeeds on full host.
	res, err = clientSession.CallTool(ctx, &mcp.CallToolParams{
		Name: "write_file",
		Arguments: map[string]any{
			"host":    "prod",
			"path":    "/var/log/x.log",
			"content": "hi",
		},
	})
	if err != nil || !res.IsError {
		t.Fatalf("expected write_file on readonly host to fail: err=%v res=%+v", err, res)
	}
	res, err = clientSession.CallTool(ctx, &mcp.CallToolParams{
		Name: "write_file",
		Arguments: map[string]any{
			"host":    "dev",
			"path":    "/tmp/app/hello.txt",
			"content": "hello world",
			"mode":    "0640",
		},
	})
	if err != nil || res.IsError {
		t.Fatalf("write_file on dev failed: err=%v res=%+v", err, res)
	}
	if runner.writeCalls != 1 || runner.lastMode != 0o640 {
		t.Fatalf("unexpected write state: calls=%d mode=%o", runner.writeCalls, runner.lastMode)
	}

	// Audit log must contain structured JSON entries and never leak keys.
	auditOutput := auditBuf.String()
	if !strings.Contains(auditOutput, `"tool":"exec_command"`) || !strings.Contains(auditOutput, `"allowed":false`) {
		t.Fatalf("unexpected audit log: %s", auditOutput)
	}
	if strings.Contains(auditOutput, "secret_key") || strings.Contains(auditOutput, "TOP_SECRET_PASS") {
		t.Fatalf("audit log leaked sensitive values: %s", auditOutput)
	}
}

func TestStreamableHTTPAndBearerAuth(t *testing.T) {
	srv, _, _ := setupTestServer(t)
	handler := NewHTTPHandler(srv, HTTPOptions{
		AuthToken:                  "s3cr3t-token",
		Stateless:                  true,
		DisableLocalhostProtection: true,
	})
	ts := httptest.NewServer(handler)
	defer ts.Close()

	// /healthz should not require auth.
	resp, err := http.Get(ts.URL + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /healthz, got %d", resp.StatusCode)
	}

	initBody := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}`

	// Missing auth -> 401.
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(initBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST /mcp unauth: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", resp.StatusCode)
	}

	// Wrong auth -> 401.
	req, _ = http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(initBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer wrong-token")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST /mcp bad token: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 with wrong token, got %d", resp.StatusCode)
	}

	// Valid auth -> 200.
	req, _ = http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(initBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer s3cr3t-token")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST /mcp valid token: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 with valid token, got %d", resp.StatusCode)
	}
}
