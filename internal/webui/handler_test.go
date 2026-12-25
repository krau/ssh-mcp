package webui

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/krau/ssh-mcp/internal/audit"
	"github.com/krau/ssh-mcp/internal/config"
	"github.com/krau/ssh-mcp/internal/oauth"
	"github.com/krau/ssh-mcp/internal/policy"
	"github.com/krau/ssh-mcp/internal/sshpool"
)

func setupTestWebUI(t *testing.T) (*httptest.Server, *http.Client, string, *oauth.Server) {
	t.Helper()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "hosts.yaml")
	khPath := filepath.Join(dir, "known_hosts")
	auditPath := filepath.Join(dir, "audit.jsonl")
	keyPath := filepath.Join(dir, "id_ed25519")

	// Write a real SSH public key alongside a dummy private key so discoverPublicKeys can be tested.
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("ssh.NewPublicKey: %v", err)
	}
	if err := os.WriteFile(keyPath, []byte("PRIVATE-SECRET-DO-NOT-EXPOSE"), 0o600); err != nil {
		t.Fatalf("write private key: %v", err)
	}
	if err := os.WriteFile(keyPath+".pub", ssh.MarshalAuthorizedKey(sshPub), 0o644); err != nil {
		t.Fatalf("write public key: %v", err)
	}

	initialCfg := &config.Config{
		Defaults: config.Defaults{
			KnownHostsPath: khPath,
			ConnectTimeout: config.Duration(10 * time.Second),
			IdleTimeout:    config.Duration(5 * time.Minute),
			ExecTimeout:    config.Duration(30 * time.Second),
			MaxExecTimeout: config.Duration(5 * time.Minute),
			MaxOutputBytes: 65536,
			MaxFileBytes:   1048576,
		},
		Hosts: map[string]*config.HostConfig{
			"vm1": {
				Host:         "10.0.0.1",
				Port:         22,
				User:         "root",
				KeyPath:      keyPath,
				Mode:         config.ModeReadOnly,
				AllowedPaths: []string{"/var/log"},
			},
		},
	}
	activeCfg, err := config.Save(cfgPath, initialCfg)
	if err != nil {
		t.Fatalf("save initial config: %v", err)
	}

	auditLogger, closeAudit, err := audit.NewFromPath(auditPath)
	if err != nil {
		t.Fatalf("audit.NewFromPath: %v", err)
	}
	t.Cleanup(func() { _ = closeAudit() })

	auditLogger.Log(context.Background(), audit.Event{
		Tool:       "exec_command",
		Host:       "vm1",
		Command:    "uptime",
		Allowed:    true,
		DurationMS: 42,
	})

	oauthSrv, err := oauth.New(oauth.Config{
		PublicURL:     "https://mcp.example.com",
		AdminPassword: "admin-password",
		Audit:         auditLogger,
	})
	if err != nil {
		t.Fatalf("oauth.New: %v", err)
	}

	h, err := New(Config{
		ConfigPath:    cfgPath,
		AuditLogPath:  auditPath,
		AdminPassword: "admin-password",
		Version:       "v0.4.0-test",
		GetConfig:     func() *config.Config { return activeCfg },
		SaveAndReload: func(next *config.Config) error {
			_, validated, err := config.MarshalAndValidate(next)
			if err != nil {
				return err
			}
			if _, err := policy.NewEngine(validated); err != nil {
				return err
			}
			saved, err := config.Save(cfgPath, next)
			if err != nil {
				return err
			}
			activeCfg = saved
			return nil
		},
		HostStatus: func(_ context.Context, host string, _ time.Duration) (*sshpool.HostStatus, error) {
			return &sshpool.HostStatus{
				Host:       host,
				Hostname:   host + ".local",
				DurationMS: 12,
				ExitCode:   0,
			}, nil
		},
		ScanHostKey: func(_ context.Context, host string, port int) (*sshpool.HostKeyScanResult, error) {
			return &sshpool.HostKeyScanResult{
				Host:        host,
				Port:        port,
				KeyType:     sshPub.Type(),
				Fingerprint: ssh.FingerprintSHA256(sshPub),
				Line:        host + " " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub))),
			}, nil
		},
		OAuth: oauthSrv,
		Audit: auditLogger,
	})
	if err != nil {
		t.Fatalf("webui.New: %v", err)
	}

	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)

	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	return ts, client, dir, oauthSrv
}

func csrfFromJar(t *testing.T, client *http.Client, rawURL string) string {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatalf("parse url: %v", err)
	}
	for _, c := range client.Jar.Cookies(u) {
		if c.Name == csrfCookieName {
			return c.Value
		}
	}
	return ""
}

func doJSON(t *testing.T, client *http.Client, method, targetURL string, body any, csrf string) *http.Response {
	t.Helper()
	var r io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		r = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, targetURL, r)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if csrf != "" {
		req.Header.Set("X-CSRF-Token", csrf)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, targetURL, err)
	}
	return resp
}

func TestWebUIAuthCSRFHostsOAuthAndAudit(t *testing.T) {
	ts, client, dir, oauthSrv := setupTestWebUI(t)

	// 1. Embedded index.html and static assets serve with strict CSP.
	rootResp, err := client.Get(ts.URL + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	rootBody, _ := io.ReadAll(rootResp.Body)
	rootResp.Body.Close()
	if rootResp.StatusCode != http.StatusOK || !strings.Contains(string(rootBody), "ssh-mcp") {
		t.Fatalf("unexpected GET / response: status=%d", rootResp.StatusCode)
	}
	if csp := rootResp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'self'") {
		t.Fatalf("unexpected CSP header: %q", csp)
	}

	// 2. Unauthenticated API call -> 401.
	unauthResp := doJSON(t, client, http.MethodGet, ts.URL+"/api/hosts", nil, "")
	unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated /api/hosts, got %d", unauthResp.StatusCode)
	}

	// 3. Login with wrong password -> 401.
	badLogin := doJSON(t, client, http.MethodPost, ts.URL+"/api/auth/login", map[string]string{"password": "wrong"}, "")
	badLogin.Body.Close()
	if badLogin.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on wrong password, got %d", badLogin.StatusCode)
	}

	// 4. Login with correct password -> 200 + session/CSRF cookies.
	okLogin := doJSON(t, client, http.MethodPost, ts.URL+"/api/auth/login", map[string]string{"password": "admin-password"}, "")
	okLogin.Body.Close()
	if okLogin.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on valid login, got %d", okLogin.StatusCode)
	}
	csrf := csrfFromJar(t, client, ts.URL)
	if csrf == "" {
		t.Fatal("expected CSRF cookie after login")
	}

	// 5. Overview exposes .pub key but NEVER private key content.
	ovResp := doJSON(t, client, http.MethodGet, ts.URL+"/api/overview", nil, "")
	ovBytes, _ := io.ReadAll(ovResp.Body)
	ovResp.Body.Close()
	if ovResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/overview: %d", ovResp.StatusCode)
	}
	if strings.Contains(string(ovBytes), "PRIVATE-SECRET-DO-NOT-EXPOSE") {
		t.Fatal("private key material leaked in /api/overview")
	}
	if !strings.Contains(string(ovBytes), "ssh-ed25519 ") {
		t.Fatalf("expected public key in /api/overview, got: %s", ovBytes)
	}

	// 6. Mutating API without CSRF header -> 403.
	noCSRF := doJSON(t, client, http.MethodPut, ts.URL+"/api/hosts/vm2", map[string]any{
		"host": "10.0.0.2", "port": 22, "user": "root", "key_path": filepath.Join(dir, "id_ed25519"), "mode": "full",
	}, "")
	noCSRF.Body.Close()
	if noCSRF.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF token, got %d", noCSRF.StatusCode)
	}

	// 7. Keyscan writes into defaults.known_hosts_path and blocks arbitrary paths.
	badScan := doJSON(t, client, http.MethodPost, ts.URL+"/api/hosts/keyscan", map[string]any{
		"host": "10.0.0.2", "port": 22, "save_to_known_hosts": true, "known_hosts_path": filepath.Join(dir, "evil_file"),
	}, csrf)
	badScan.Body.Close()
	if badScan.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for arbitrary known_hosts_path, got %d", badScan.StatusCode)
	}

	goodScan := doJSON(t, client, http.MethodPost, ts.URL+"/api/hosts/keyscan", map[string]any{
		"host": "10.0.0.2", "port": 22, "save_to_known_hosts": true,
	}, csrf)
	goodScan.Body.Close()
	if goodScan.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for keyscan, got %d", goodScan.StatusCode)
	}
	khRaw, err := os.ReadFile(filepath.Join(dir, "known_hosts"))
	if err != nil || !strings.Contains(string(khRaw), "10.0.0.2 ssh-ed25519 ") {
		t.Fatalf("expected scanned key in known_hosts, got err=%v content=%q", err, string(khRaw))
	}

	// 8. Add host vm2 with valid CSRF -> 200, hot-reloads, and probe status works.
	addResp := doJSON(t, client, http.MethodPut, ts.URL+"/api/hosts/vm2", map[string]any{
		"host":          "10.0.0.2",
		"port":          22,
		"user":          "root",
		"key_path":      filepath.Join(dir, "id_ed25519"),
		"mode":          "full",
		"allowed_paths": []string{"/"},
	}, csrf)
	addResp.Body.Close()
	if addResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 adding vm2, got %d", addResp.StatusCode)
	}

	stResp := doJSON(t, client, http.MethodPost, ts.URL+"/api/hosts/vm2/status", nil, csrf)
	stBytes, _ := io.ReadAll(stResp.Body)
	stResp.Body.Close()
	if stResp.StatusCode != http.StatusOK || !strings.Contains(string(stBytes), `"hostname":"vm2.local"`) {
		t.Fatalf("unexpected vm2 status response: %d %s", stResp.StatusCode, stBytes)
	}

	// 9. Delete vm2 -> 200; deleting last host vm1 -> 400.
	delResp := doJSON(t, client, http.MethodDelete, ts.URL+"/api/hosts/vm2", nil, csrf)
	delResp.Body.Close()
	if delResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 deleting vm2, got %d", delResp.StatusCode)
	}
	delLast := doJSON(t, client, http.MethodDelete, ts.URL+"/api/hosts/vm1", nil, csrf)
	delLast.Body.Close()
	if delLast.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 deleting last host, got %d", delLast.StatusCode)
	}

	// 10. OAuth DCR runtime toggle via Web UI API.
	dcrResp := doJSON(t, client, http.MethodPost, ts.URL+"/api/oauth/dcr", map[string]bool{"disable_dcr": true}, csrf)
	dcrResp.Body.Close()
	if dcrResp.StatusCode != http.StatusOK || !oauthSrv.IsDCRDisabled() {
		t.Fatalf("expected DCR to be disabled via /api/oauth/dcr, status=%d disabled=%v", dcrResp.StatusCode, oauthSrv.IsDCRDisabled())
	}

	// 11. Audit log query & filtering.
	auditResp := doJSON(t, client, http.MethodGet, ts.URL+"/api/audit?host=vm1&tool=exec_command", nil, "")
	auditBytes, _ := io.ReadAll(auditResp.Body)
	auditResp.Body.Close()
	if auditResp.StatusCode != http.StatusOK || !strings.Contains(string(auditBytes), `"command":"uptime"`) {
		t.Fatalf("unexpected /api/audit response: %d %s", auditResp.StatusCode, auditBytes)
	}
}
