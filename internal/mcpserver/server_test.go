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
	"github.com/krau/ssh-mcp/internal/oauth"
	"github.com/krau/ssh-mcp/internal/policy"
	"github.com/krau/ssh-mcp/internal/sshpool"
)

type fakeRunner struct {
	execCalls   int
	lastCmd     string
	lastTimeout time.Duration
	readCalls   int
	writeCalls  int
	lastMode    *os.FileMode
	files       map[string][]byte
}

func (f *fakeRunner) Exec(_ context.Context, host, command string, timeout time.Duration, maxOutputBytes int) (*sshpool.ExecResult, error) {
	f.execCalls++
	f.lastCmd = command
	f.lastTimeout = timeout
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
		ExitCode:   0,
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

func (f *fakeRunner) WriteFile(_ context.Context, _ string, remotePath string, content []byte, perm *os.FileMode) (*sshpool.WriteFileResult, error) {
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
  exec_timeout: 30s
  max_exec_timeout: 2m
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

	// 2. exec_command executes normalized command and clamps oversized timeout_seconds.
	res, err = clientSession.CallTool(ctx, &mcp.CallToolParams{
		Name: "exec_command",
		Arguments: map[string]any{
			"host":            "prod",
			"command":         "  ls -la /var/log  ",
			"timeout_seconds": 99999999,
		},
	})
	if err != nil || res.IsError {
		t.Fatalf("exec_command allowed failed: err=%v res=%+v", err, res)
	}
	if runner.execCalls != 1 || runner.lastCmd != "ls -la /var/log" || runner.lastTimeout != 2*time.Minute {
		t.Fatalf("unexpected exec state: calls=%d cmd=%q timeout=%v", runner.execCalls, runner.lastCmd, runner.lastTimeout)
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

	// 6. write_file blocked on readonly host, succeeds on full host including explicit mode "0000".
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
	if runner.writeCalls != 1 || runner.lastMode == nil || *runner.lastMode != 0o640 {
		t.Fatalf("unexpected write state: calls=%d mode=%v", runner.writeCalls, runner.lastMode)
	}

	res, err = clientSession.CallTool(ctx, &mcp.CallToolParams{
		Name: "write_file",
		Arguments: map[string]any{
			"host":    "dev",
			"path":    "/tmp/app/locked.txt",
			"content": "x",
			"mode":    "0000",
		},
	})
	if err != nil || res.IsError {
		t.Fatalf("write_file mode 0000 failed: err=%v res=%+v", err, res)
	}
	if runner.lastMode == nil || *runner.lastMode != 0 {
		t.Fatalf("expected explicit 0000 mode pointer, got %v", runner.lastMode)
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
	srv, _, auditBuf := setupTestServer(t)
	handler := NewHTTPHandler(srv, HTTPOptions{
		AuthToken:                  "s3cr3t-token",
		Stateless:                  true,
		DisableLocalhostProtection: true,
		Audit:                      audit.New(auditBuf),
	})
	ts := httptest.NewServer(handler)
	defer ts.Close()

	// GET /healthz should succeed without auth; POST /healthz should be 405.
	resp, err := http.Get(ts.URL + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on GET /healthz, got %d", resp.StatusCode)
	}

	resp, err = http.Post(ts.URL+"/healthz", "text/plain", nil)
	if err != nil {
		t.Fatalf("POST /healthz: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on POST /healthz, got %d", resp.StatusCode)
	}

	initBody := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}`

	// Missing auth -> 401 and audited.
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
	if !strings.Contains(auditBuf.String(), `"tool":"http_auth"`) {
		t.Fatalf("expected 401 auth failure to be audited, got: %s", auditBuf.String())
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

	// Valid auth with RFC-compliant case-insensitive scheme and extra whitespace -> 200.
	req, _ = http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(initBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "bearer   s3cr3t-token  ")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST /mcp valid token: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 with valid token, got %d", resp.StatusCode)
	}
}

func TestStreamableHTTPWithOAuthChallenge(t *testing.T) {
	srv, _, auditBuf := setupTestServer(t)
	oauthSrv, err := oauth.New(oauth.Config{
		AdminPassword: "oauth-admin-secret",
		Audit:         audit.New(auditBuf),
	})
	if err != nil {
		t.Fatalf("oauth.New: %v", err)
	}

	handler := NewHTTPHandler(srv, HTTPOptions{
		AuthToken:                  "static-token",
		OAuth:                      oauthSrv,
		Stateless:                  true,
		DisableLocalhostProtection: true,
		Audit:                      audit.New(auditBuf),
	})
	ts := httptest.NewServer(handler)
	defer ts.Close()

	// Unauthenticated /mcp must return 401 with RFC 9728 resource_metadata hint.
	initBody := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}`
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(initBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST /mcp: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", resp.StatusCode)
	}
	wwwAuth := resp.Header.Get("WWW-Authenticate")
	if !strings.Contains(wwwAuth, `resource_metadata="`+ts.URL+`/.well-known/oauth-protected-resource/mcp"`) {
		t.Fatalf("unexpected WWW-Authenticate header: %q", wwwAuth)
	}
	if resp.Header.Get("Access-Control-Allow-Origin") != "*" {
		t.Fatalf("expected CORS Access-Control-Allow-Origin on 401 /mcp response, got %q", resp.Header.Get("Access-Control-Allow-Origin"))
	}
	if !strings.Contains(resp.Header.Get("Access-Control-Expose-Headers"), "WWW-Authenticate") {
		t.Fatalf("expected WWW-Authenticate in Access-Control-Expose-Headers, got %q", resp.Header.Get("Access-Control-Expose-Headers"))
	}

	// Authenticated POST /mcp must also include CORS headers and populate audit metadata.
	reqOK, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(initBody))
	reqOK.Header.Set("Content-Type", "application/json")
	reqOK.Header.Set("Accept", "application/json, text/event-stream")
	reqOK.Header.Set("Authorization", "Bearer static-token")
	respOK, err := http.DefaultClient.Do(reqOK)
	if err != nil {
		t.Fatalf("authenticated POST /mcp: %v", err)
	}
	respOK.Body.Close()
	if respOK.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on authenticated POST /mcp, got %d", respOK.StatusCode)
	}
	if respOK.Header.Get("Access-Control-Allow-Origin") != "*" {
		t.Fatalf("expected CORS header on 200 POST /mcp, got %q", respOK.Header.Get("Access-Control-Allow-Origin"))
	}

	// Well-known endpoints must be reachable on the same HTTP handler.
	for _, ep := range []string{
		"/.well-known/oauth-protected-resource",
		"/.well-known/oauth-protected-resource/mcp",
		"/.well-known/oauth-authorization-server",
	} {
		r, err := http.Get(ts.URL + ep)
		if err != nil {
			t.Fatalf("GET %s: %v", ep, err)
		}
		r.Body.Close()
		if r.StatusCode != http.StatusOK {
			t.Fatalf("GET %s expected 200, got %d", ep, r.StatusCode)
		}
	}
}

func TestResolveTimeoutSubSecondCap(t *testing.T) {
	got, err := resolveTimeout(1, 30*time.Second, 500*time.Millisecond)
	if err != nil {
		t.Fatalf("resolveTimeout: %v", err)
	}
	if got != 500*time.Millisecond {
		t.Fatalf("expected 500ms cap, got %v", got)
	}

	gotDefault, err := resolveTimeout(0, 30*time.Second, 500*time.Millisecond)
	if err != nil {
		t.Fatalf("resolveTimeout default: %v", err)
	}
	if gotDefault != 500*time.Millisecond {
		t.Fatalf("expected fallback clamped to 500ms cap, got %v", gotDefault)
	}
}

func TestBearerAuthFailureRateLimiting(t *testing.T) {
	srv, _, auditBuf := setupTestServer(t)
	handler := NewHTTPHandler(srv, HTTPOptions{
		AuthToken:                  "real-secret",
		Stateless:                  true,
		DisableLocalhostProtection: true,
		Audit:                      audit.New(auditBuf),
	})
	ts := httptest.NewServer(handler)
	defer ts.Close()

	var got429 bool
	for range 25 {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(`{}`))
		req.Header.Set("Authorization", "Bearer wrong")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST /mcp: %v", err)
		}
		resp.Body.Close()
		if resp.StatusCode == http.StatusTooManyRequests {
			got429 = true
			break
		}
	}
	if !got429 {
		t.Fatal("expected repeated invalid Bearer attempts to trigger 429 rate limit")
	}
}
