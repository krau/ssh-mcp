package webui

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/scrypt"
	"golang.org/x/crypto/ssh"

	"github.com/krau/ssh-mcp/internal/audit"
	"github.com/krau/ssh-mcp/internal/config"
	"github.com/krau/ssh-mcp/internal/oauth"
	"github.com/krau/ssh-mcp/internal/sshpool"
)

//go:embed static/*
var embeddedStatic embed.FS

const (
	sessionCookieName = "ssh_mcp_web_session"
	csrfCookieName    = "ssh_mcp_web_csrf"
	sessionTTL        = 12 * time.Hour
	maxJSONBodyBytes  = 64 * 1024
)

var webSessionScryptSalt = []byte("ssh-mcp-webui-session-v1-salt")

// Config wires runtime dependencies into the embedded Web Console.
type Config struct {
	ConfigPath        string
	AuditLogPath      string
	AdminPassword     string
	SigningSecret     string
	TrustProxyHeaders bool
	Version           string
	StartedAt         time.Time

	GetConfig     func() *config.Config
	SaveAndReload func(cfg *config.Config) error
	HostStatus    func(ctx context.Context, host string, timeout time.Duration) (*sshpool.HostStatus, error)
	ScanHostKey   func(ctx context.Context, host string, port int) (*sshpool.HostKeyScanResult, error)
	OAuth         *oauth.Server
	Audit         *audit.Logger
}

type sessionPayload struct {
	Subject string `json:"sub"`
	CSRF    string `json:"csrf"`
	Issued  int64  `json:"iat"`
	Expires int64  `json:"exp"`
}

// Handler serves the embedded Web Console UI and its authenticated management API.
type Handler struct {
	cfgPath           string
	auditLogPath      string
	trustProxyHeaders bool
	version           string
	startedAt         time.Time
	passwordHash      [32]byte
	sessionKey        [32]byte

	getConfig     func() *config.Config
	saveAndReload func(cfg *config.Config) error
	hostStatus    func(ctx context.Context, host string, timeout time.Duration) (*sshpool.HostStatus, error)
	scanHostKey   func(ctx context.Context, host string, port int) (*sshpool.HostKeyScanResult, error)
	oauthSrv      *oauth.Server
	audit         *audit.Logger

	loginLimiter *oauth.IPRateLimiter
	configMu     sync.Mutex
	mux          *http.ServeMux
	staticFS     fs.FS
}

// New validates Config and builds an http.Handler serving the embedded Web Console.
func New(cfg Config) (*Handler, error) {
	if strings.TrimSpace(cfg.AdminPassword) == "" {
		return nil, errors.New("web console requires a non-empty admin password (set SSH_MCP_WEB_PASSWORD, SSH_MCP_OAUTH_PASSWORD, or SSH_MCP_AUTH_TOKEN)")
	}
	if cfg.GetConfig == nil {
		return nil, errors.New("web console requires GetConfig callback")
	}
	if cfg.StartedAt.IsZero() {
		cfg.StartedAt = time.Now()
	}
	if cfg.ScanHostKey == nil {
		cfg.ScanHostKey = sshpool.ScanHostKey
	}

	var sessionKey [32]byte
	if strings.TrimSpace(cfg.SigningSecret) != "" {
		sessionKey = sha256.Sum256([]byte("ssh-mcp-webui-session-v1:" + cfg.SigningSecret))
	} else {
		derived, err := scrypt.Key([]byte(cfg.AdminPassword), webSessionScryptSalt, 32768, 8, 1, 32)
		if err != nil {
			return nil, fmt.Errorf("derive web session key: %w", err)
		}
		copy(sessionKey[:], derived)
	}

	sub, err := fs.Sub(embeddedStatic, "static")
	if err != nil {
		return nil, fmt.Errorf("load embedded web assets: %w", err)
	}

	h := &Handler{
		cfgPath:           cfg.ConfigPath,
		auditLogPath:      strings.TrimSpace(cfg.AuditLogPath),
		trustProxyHeaders: cfg.TrustProxyHeaders,
		version:           cfg.Version,
		startedAt:         cfg.StartedAt,
		passwordHash:      sha256.Sum256([]byte(cfg.AdminPassword)),
		sessionKey:        sessionKey,
		getConfig:         cfg.GetConfig,
		saveAndReload:     cfg.SaveAndReload,
		hostStatus:        cfg.HostStatus,
		scanHostKey:       cfg.ScanHostKey,
		oauthSrv:          cfg.OAuth,
		audit:             cfg.Audit,
		loginLimiter:      oauth.NewIPRateLimiter(10, 10.0/60.0),
		mux:               http.NewServeMux(),
		staticFS:          sub,
	}
	h.registerRoutes()
	return h, nil
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
	if strings.HasPrefix(r.URL.Path, "/api/") {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
	}
	h.mux.ServeHTTP(w, r)
}

func (h *Handler) registerRoutes() {
	h.mux.HandleFunc("GET /api/auth/me", h.handleAuthMe)
	h.mux.HandleFunc("POST /api/auth/login", h.handleLogin)
	h.mux.HandleFunc("POST /api/auth/logout", h.requireAuth(h.handleLogout, true))

	h.mux.HandleFunc("GET /api/overview", h.requireAuth(h.handleOverview, false))
	h.mux.HandleFunc("GET /api/hosts", h.requireAuth(h.handleListHosts, false))
	h.mux.HandleFunc("PUT /api/hosts/{name}", h.requireAuth(h.handleUpsertHost, true))
	h.mux.HandleFunc("DELETE /api/hosts/{name}", h.requireAuth(h.handleDeleteHost, true))
	h.mux.HandleFunc("POST /api/hosts/{name}/status", h.requireAuth(h.handleHostStatus, true))
	h.mux.HandleFunc("POST /api/hosts/keyscan", h.requireAuth(h.handleKeyScan, true))

	h.mux.HandleFunc("GET /api/oauth", h.requireAuth(h.handleOAuthStatus, false))
	h.mux.HandleFunc("POST /api/oauth/dcr", h.requireAuth(h.handleOAuthDCR, true))
	h.mux.HandleFunc("DELETE /api/oauth/clients/{id}", h.requireAuth(h.handleOAuthRevokeClient, true))
	h.mux.HandleFunc("DELETE /api/oauth/families/{id}", h.requireAuth(h.handleOAuthRevokeFamily, true))

	h.mux.HandleFunc("GET /api/audit", h.requireAuth(h.handleAudit, false))

	fileServer := http.FileServer(http.FS(h.staticFS))
	h.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			writeJSONError(w, http.StatusNotFound, "api endpoint not found")
			return
		}
		if r.URL.Path == "/" || r.URL.Path == "/index.html" {
			data, err := fs.ReadFile(h.staticFS, "index.html")
			if err != nil {
				http.Error(w, "missing console assets", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-cache")
			_, _ = w.Write(data)
			return
		}
		fileServer.ServeHTTP(w, r)
	})
}

func (h *Handler) requireAuth(next http.HandlerFunc, requireCSRF bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess, ok := h.verifySession(r)
		if !ok {
			writeJSONError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		if requireCSRF {
			hdr := strings.TrimSpace(r.Header.Get("X-CSRF-Token"))
			cookie, err := r.Cookie(csrfCookieName)
			if err != nil || hdr == "" ||
				subtle.ConstantTimeCompare([]byte(hdr), []byte(sess.CSRF)) != 1 ||
				subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(sess.CSRF)) != 1 {
				writeJSONError(w, http.StatusForbidden, "invalid or missing CSRF token")
				return
			}
		}
		ctx := audit.WithRequestMeta(r.Context(), audit.RequestMeta{
			ClientID:   "web-console",
			RemoteAddr: oauth.ClientIP(r, h.trustProxyHeaders),
		})
		next(w, r.WithContext(ctx))
	}
}

func (h *Handler) handleAuthMe(w http.ResponseWriter, r *http.Request) {
	_, authed := h.verifySession(r)
	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated":      authed,
		"version":            h.version,
		"has_oauth":          h.oauthSrv != nil,
		"audit_file_enabled": h.auditLogPath != "",
		"editable":           h.saveAndReload != nil && h.cfgPath != "",
	})
}

func (h *Handler) handleLogin(w http.ResponseWriter, r *http.Request) {
	ip := oauth.ClientIP(r, h.trustProxyHeaders)
	if allowed, retryAfter := h.loginLimiter.Allow(ip); !allowed {
		h.logAudit(r, "web_login", "", false, "rate limit exceeded")
		w.Header().Set("Retry-After", strconv.Itoa(max(1, int(retryAfter.Seconds()))))
		writeJSONError(w, http.StatusTooManyRequests, "too many login attempts; try again later")
		return
	}

	var req struct {
		Password string `json:"password"`
	}
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	providedHash := sha256.Sum256([]byte(req.Password))
	if subtle.ConstantTimeCompare(providedHash[:], h.passwordHash[:]) != 1 {
		h.logAudit(r, "web_login", "", false, "invalid password")
		writeJSONError(w, http.StatusUnauthorized, "invalid admin password")
		return
	}

	csrfToken, err := randomHex(24)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to create session")
		return
	}
	now := time.Now()
	signed, err := h.signSession(sessionPayload{
		Subject: "admin",
		CSRF:    csrfToken,
		Issued:  now.Unix(),
		Expires: now.Add(sessionTTL).Unix(),
	})
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to sign session")
		return
	}

	secure := h.isSecureRequest(r)
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    signed,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   secure,
		MaxAge:   int(sessionTTL.Seconds()),
	})
	http.SetCookie(w, &http.Cookie{
		Name:     csrfCookieName,
		Value:    csrfToken,
		Path:     "/",
		HttpOnly: false,
		SameSite: http.SameSiteStrictMode,
		Secure:   secure,
		MaxAge:   int(sessionTTL.Seconds()),
	})

	h.logAudit(r, "web_login", "", true, "")
	writeJSON(w, http.StatusOK, map[string]any{"authenticated": true})
}

func (h *Handler) handleLogout(w http.ResponseWriter, r *http.Request) {
	secure := h.isSecureRequest(r)
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   secure,
		MaxAge:   -1,
	})
	http.SetCookie(w, &http.Cookie{
		Name:     csrfCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: false,
		SameSite: http.SameSiteStrictMode,
		Secure:   secure,
		MaxAge:   -1,
	})
	h.logAudit(r, "web_logout", "", true, "")
	writeJSON(w, http.StatusOK, map[string]any{"authenticated": false})
}

type publicKeyInfo struct {
	KeyPath     string `json:"key_path"`
	PubKeyPath  string `json:"pub_key_path"`
	PublicKey   string `json:"public_key"`
	Fingerprint string `json:"fingerprint"`
	KeyType     string `json:"key_type"`
}

func (h *Handler) handleOverview(w http.ResponseWriter, r *http.Request) {
	cfg := h.getConfig()
	modeCounts := map[string]int{
		string(config.ModeReadOnly):  0,
		string(config.ModeAllowlist): 0,
		string(config.ModeFull):      0,
	}
	for _, hc := range cfg.Hosts {
		modeCounts[string(hc.Mode)]++
	}

	var oauthSummary map[string]any
	if h.oauthSrv != nil {
		snap := h.oauthSrv.AdminSnapshot()
		activeFamilies := 0
		for _, rf := range snap.Families {
			if !rf.Revoked {
				activeFamilies++
			}
		}
		oauthSummary = map[string]any{
			"enabled":         true,
			"public_url":      snap.PublicURL,
			"disable_dcr":     snap.DisableDCR,
			"state_file":      snap.StateFile,
			"clients_count":   len(snap.Clients),
			"active_families": activeFamilies,
		}
	} else {
		oauthSummary = map[string]any{"enabled": false}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"version":            h.version,
		"started_at":         h.startedAt,
		"uptime_seconds":     int64(time.Since(h.startedAt).Seconds()),
		"config_path":        h.cfgPath,
		"audit_log_path":     h.auditLogPath,
		"audit_file_enabled": h.auditLogPath != "",
		"editable":           h.saveAndReload != nil && h.cfgPath != "",
		"hosts_count":        len(cfg.Hosts),
		"mode_counts":        modeCounts,
		"defaults": map[string]any{
			"known_hosts_path": cfg.Defaults.KnownHostsPath,
			"connect_timeout":  cfg.Defaults.ConnectTimeout.Std().String(),
			"idle_timeout":     cfg.Defaults.IdleTimeout.Std().String(),
			"exec_timeout":     cfg.Defaults.ExecTimeout.Std().String(),
			"max_exec_timeout": cfg.Defaults.MaxExecTimeout.Std().String(),
			"max_output_bytes": cfg.Defaults.MaxOutputBytes,
			"max_file_bytes":   cfg.Defaults.MaxFileBytes,
		},
		"public_keys": discoverPublicKeys(cfg),
		"oauth":       oauthSummary,
	})
}

type editableHostDTO struct {
	Name                  string      `json:"name"`
	Host                  string      `json:"host"`
	Port                  int         `json:"port"`
	User                  string      `json:"user"`
	KeyPath               string      `json:"key_path,omitempty"`
	KeyPassphraseEnv      string      `json:"key_passphrase_env,omitempty"`
	UseAgent              bool        `json:"use_agent"`
	Description           string      `json:"description,omitempty"`
	Tags                  []string    `json:"tags,omitempty"`
	Mode                  config.Mode `json:"mode"`
	Allowlist             []string    `json:"allowlist,omitempty"`
	Denylist              []string    `json:"denylist,omitempty"`
	AllowedPaths          []string    `json:"allowed_paths,omitempty"`
	InsecureIgnoreHostKey bool        `json:"insecure_ignore_host_key"`
	KnownHostsPath        string      `json:"known_hosts_path,omitempty"`
}

func (h *Handler) handleListHosts(w http.ResponseWriter, _ *http.Request) {
	cfg := h.getConfig()
	names := make([]string, 0, len(cfg.Hosts))
	for name := range cfg.Hosts {
		names = append(names, name)
	}
	sort.Strings(names)

	hosts := make([]editableHostDTO, 0, len(names))
	defaultKeyPath := ""
	for _, name := range names {
		hc := cfg.Hosts[name]
		if defaultKeyPath == "" && hc.KeyPath != "" {
			defaultKeyPath = hc.KeyPath
		}
		hosts = append(hosts, editableHostDTO{
			Name:                  hc.Name,
			Host:                  hc.Host,
			Port:                  hc.Port,
			User:                  hc.User,
			KeyPath:               hc.KeyPath,
			KeyPassphraseEnv:      hc.KeyPassphraseEnv,
			UseAgent:              hc.UseAgent,
			Description:           hc.Description,
			Tags:                  nonNilSlice(hc.Tags),
			Mode:                  hc.Mode,
			Allowlist:             nonNilSlice(hc.Allowlist),
			Denylist:              nonNilSlice(hc.Denylist),
			AllowedPaths:          nonNilSlice(hc.AllowedPaths),
			InsecureIgnoreHostKey: hc.InsecureIgnoreHostKey,
			KnownHostsPath:        hc.KnownHostsPath,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"hosts":                    hosts,
		"default_known_hosts_path": cfg.Defaults.KnownHostsPath,
		"default_key_path":         defaultKeyPath,
	})
}

type hostUpsertRequest struct {
	OriginalName          string      `json:"original_name,omitempty"`
	Host                  string      `json:"host"`
	Port                  int         `json:"port"`
	User                  string      `json:"user"`
	KeyPath               string      `json:"key_path"`
	KeyPassphraseEnv      string      `json:"key_passphrase_env"`
	UseAgent              bool        `json:"use_agent"`
	Description           string      `json:"description"`
	Tags                  []string    `json:"tags"`
	Mode                  config.Mode `json:"mode"`
	Allowlist             []string    `json:"allowlist"`
	Denylist              []string    `json:"denylist"`
	AllowedPaths          []string    `json:"allowed_paths"`
	InsecureIgnoreHostKey bool        `json:"insecure_ignore_host_key"`
	KnownHostsPath        string      `json:"known_hosts_path"`
}

func (h *Handler) handleUpsertHost(w http.ResponseWriter, r *http.Request) {
	if h.saveAndReload == nil {
		writeJSONError(w, http.StatusForbidden, "configuration editing is disabled")
		return
	}
	name := strings.TrimSpace(r.PathValue("name"))
	if name == "" {
		writeJSONError(w, http.StatusBadRequest, "host alias is required")
		return
	}

	var req hostUpsertRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	h.configMu.Lock()
	defer h.configMu.Unlock()

	cloned := h.getConfig().Clone()
	orig := strings.TrimSpace(req.OriginalName)
	if orig != "" && orig != name {
		delete(cloned.Hosts, orig)
	}
	cloned.Hosts[name] = &config.HostConfig{
		Name:                  name,
		Host:                  strings.TrimSpace(req.Host),
		Port:                  req.Port,
		User:                  strings.TrimSpace(req.User),
		KeyPath:               strings.TrimSpace(req.KeyPath),
		KeyPassphraseEnv:      strings.TrimSpace(req.KeyPassphraseEnv),
		UseAgent:              req.UseAgent,
		Description:           strings.TrimSpace(req.Description),
		Tags:                  cleanSlice(req.Tags),
		Mode:                  req.Mode,
		Allowlist:             cleanSlice(req.Allowlist),
		Denylist:              cleanSlice(req.Denylist),
		AllowedPaths:          cleanSlice(req.AllowedPaths),
		InsecureIgnoreHostKey: req.InsecureIgnoreHostKey,
		KnownHostsPath:        strings.TrimSpace(req.KnownHostsPath),
	}

	if err := h.saveAndReload(cloned); err != nil {
		h.logAudit(r, "web_host_upsert", name, false, err.Error())
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	h.logAudit(r, "web_host_upsert", name, true, "")
	writeJSON(w, http.StatusOK, map[string]any{"status": "saved", "name": name})
}

func (h *Handler) handleDeleteHost(w http.ResponseWriter, r *http.Request) {
	if h.saveAndReload == nil {
		writeJSONError(w, http.StatusForbidden, "configuration editing is disabled")
		return
	}
	name := strings.TrimSpace(r.PathValue("name"))
	if name == "" {
		writeJSONError(w, http.StatusBadRequest, "host alias is required")
		return
	}

	h.configMu.Lock()
	defer h.configMu.Unlock()

	cloned := h.getConfig().Clone()
	if _, exists := cloned.Hosts[name]; !exists {
		writeJSONError(w, http.StatusNotFound, fmt.Sprintf("host %q not found", name))
		return
	}
	if len(cloned.Hosts) <= 1 {
		writeJSONError(w, http.StatusBadRequest, "cannot delete the last remaining host")
		return
	}
	delete(cloned.Hosts, name)

	if err := h.saveAndReload(cloned); err != nil {
		h.logAudit(r, "web_host_delete", name, false, err.Error())
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	h.logAudit(r, "web_host_delete", name, true, "")
	writeJSON(w, http.StatusOK, map[string]any{"status": "deleted", "name": name})
}

func (h *Handler) handleHostStatus(w http.ResponseWriter, r *http.Request) {
	if h.hostStatus == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "host status probe is unavailable")
		return
	}
	name := strings.TrimSpace(r.PathValue("name"))
	cfg := h.getConfig()
	if _, ok := cfg.Host(name); !ok {
		writeJSONError(w, http.StatusNotFound, fmt.Sprintf("unknown host %q", name))
		return
	}

	timeout := min(cfg.Defaults.ExecTimeout.Std(), 20*time.Second)
	st, err := h.hostStatus(r.Context(), name, timeout)
	if err != nil {
		h.logAudit(r, "web_host_status", name, false, err.Error())
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	h.logAudit(r, "web_host_status", name, true, "")
	writeJSON(w, http.StatusOK, st)
}

func (h *Handler) handleKeyScan(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Host             string `json:"host"`
		Port             int    `json:"port"`
		SaveToKnownHosts bool   `json:"save_to_known_hosts"`
		KnownHostsPath   string `json:"known_hosts_path"`
	}
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Port == 0 {
		req.Port = 22
	}

	res, err := h.scanHostKey(r.Context(), req.Host, req.Port)
	if err != nil {
		h.logAudit(r, "web_host_keyscan", req.Host, false, err.Error())
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}

	savedPath := ""
	if req.SaveToKnownHosts {
		cfg := h.getConfig()
		targetPath, err := resolveAllowedKnownHostsPath(cfg, req.KnownHostsPath)
		if err != nil {
			h.logAudit(r, "web_host_keyscan", req.Host, false, err.Error())
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := sshpool.UpsertKnownHosts(targetPath, res); err != nil {
			h.logAudit(r, "web_host_keyscan", req.Host, false, err.Error())
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		savedPath = targetPath
	}

	h.logAudit(r, "web_host_keyscan", req.Host, true, "")
	writeJSON(w, http.StatusOK, map[string]any{
		"scan":             res,
		"saved_to":         savedPath,
		"known_hosts_line": res.Line,
	})
}

func resolveAllowedKnownHostsPath(cfg *config.Config, requested string) (string, error) {
	req := strings.TrimSpace(requested)
	if req == "" {
		if cfg.Defaults.KnownHostsPath == "" {
			return "", errors.New("defaults.known_hosts_path is not configured")
		}
		return cfg.Defaults.KnownHostsPath, nil
	}
	expanded, err := expandHomePath(req)
	if err != nil {
		return "", err
	}
	cleanReq := filepath.Clean(expanded)
	if cfg.Defaults.KnownHostsPath != "" && filepath.Clean(cfg.Defaults.KnownHostsPath) == cleanReq {
		return cleanReq, nil
	}
	for _, hc := range cfg.Hosts {
		if hc.KnownHostsPath != "" && filepath.Clean(hc.KnownHostsPath) == cleanReq {
			return cleanReq, nil
		}
	}
	return "", errors.New("known_hosts_path must match defaults.known_hosts_path or an existing host's known_hosts_path")
}

func (h *Handler) handleOAuthStatus(w http.ResponseWriter, _ *http.Request) {
	if h.oauthSrv == nil {
		writeJSON(w, http.StatusOK, oauth.AdminStatus{Enabled: false})
		return
	}
	writeJSON(w, http.StatusOK, h.oauthSrv.AdminSnapshot())
}

func (h *Handler) handleOAuthDCR(w http.ResponseWriter, r *http.Request) {
	if h.oauthSrv == nil {
		writeJSONError(w, http.StatusBadRequest, "oauth is not enabled")
		return
	}
	var req struct {
		DisableDCR bool `json:"disable_dcr"`
	}
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	h.oauthSrv.SetDisableDCR(req.DisableDCR)
	h.logAudit(r, "web_oauth_dcr_toggle", "", true, fmt.Sprintf("disable_dcr=%t", req.DisableDCR))
	writeJSON(w, http.StatusOK, h.oauthSrv.AdminSnapshot())
}

func (h *Handler) handleOAuthRevokeClient(w http.ResponseWriter, r *http.Request) {
	if h.oauthSrv == nil {
		writeJSONError(w, http.StatusBadRequest, "oauth is not enabled")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	found, removed := h.oauthSrv.RevokeClient(id)
	if !found {
		writeJSONError(w, http.StatusNotFound, "oauth client not found")
		return
	}
	h.logAudit(r, "web_oauth_revoke_client", id, true, "")
	writeJSON(w, http.StatusOK, map[string]any{
		"revoked": true,
		"removed": removed,
	})
}

func (h *Handler) handleOAuthRevokeFamily(w http.ResponseWriter, r *http.Request) {
	if h.oauthSrv == nil {
		writeJSONError(w, http.StatusBadRequest, "oauth is not enabled")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if !h.oauthSrv.RevokeFamily(id) {
		writeJSONError(w, http.StatusNotFound, "refresh family not found")
		return
	}
	h.logAudit(r, "web_oauth_revoke_family", id, true, "")
	writeJSON(w, http.StatusOK, map[string]any{"revoked": true})
}

func (h *Handler) handleAudit(w http.ResponseWriter, r *http.Request) {
	if h.auditLogPath == "" {
		writeJSON(w, http.StatusOK, map[string]any{
			"enabled": false,
			"entries": []AuditEntry{},
		})
		return
	}
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	entries, err := readAuditEntries(h.auditLogPath, AuditFilter{
		Host:    q.Get("host"),
		Tool:    q.Get("tool"),
		Allowed: q.Get("allowed"),
		Query:   q.Get("q"),
		Limit:   limit,
	})
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"enabled": true,
		"path":    h.auditLogPath,
		"entries": entries,
	})
}

func discoverPublicKeys(cfg *config.Config) []publicKeyInfo {
	seen := make(map[string]struct{})
	var paths []string
	for _, hc := range cfg.Hosts {
		kp := strings.TrimSpace(hc.KeyPath)
		if kp == "" {
			continue
		}
		if _, ok := seen[kp]; ok {
			continue
		}
		seen[kp] = struct{}{}
		paths = append(paths, kp)
	}
	sort.Strings(paths)

	out := make([]publicKeyInfo, 0, len(paths))
	for _, kp := range paths {
		pubPath := kp + ".pub"
		info, err := os.Lstat(pubPath)
		if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > 8192 {
			continue
		}
		raw, err := os.ReadFile(pubPath)
		if err != nil {
			continue
		}
		pubKey, _, _, _, err := ssh.ParseAuthorizedKey(raw)
		if err != nil {
			continue
		}
		out = append(out, publicKeyInfo{
			KeyPath:     kp,
			PubKeyPath:  pubPath,
			PublicKey:   strings.TrimSpace(string(raw)),
			Fingerprint: ssh.FingerprintSHA256(pubKey),
			KeyType:     pubKey.Type(),
		})
	}
	return out
}

func (h *Handler) signSession(p sessionPayload) (string, error) {
	raw, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	enc := base64.RawURLEncoding.EncodeToString(raw)
	mac := hmac.New(sha256.New, h.sessionKey[:])
	_, _ = mac.Write([]byte(enc))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return enc + "." + sig, nil
}

func (h *Handler) verifySession(r *http.Request) (*sessionPayload, bool) {
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil || cookie.Value == "" {
		return nil, false
	}
	enc, sigStr, ok := strings.Cut(cookie.Value, ".")
	if !ok || enc == "" || sigStr == "" {
		return nil, false
	}
	sig, err := base64.RawURLEncoding.DecodeString(sigStr)
	if err != nil {
		return nil, false
	}
	mac := hmac.New(sha256.New, h.sessionKey[:])
	_, _ = mac.Write([]byte(enc))
	if !hmac.Equal(sig, mac.Sum(nil)) {
		return nil, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil {
		return nil, false
	}
	var p sessionPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, false
	}
	if p.Subject != "admin" || p.CSRF == "" || time.Now().Unix() >= p.Expires {
		return nil, false
	}
	return &p, true
}

func (h *Handler) isSecureRequest(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	if h.oauthSrv != nil && strings.HasPrefix(h.oauthSrv.AdminSnapshot().PublicURL, "https://") {
		return true
	}
	if h.trustProxyHeaders {
		if proto := strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")); proto != "" {
			first, _, _ := strings.Cut(proto, ",")
			if strings.EqualFold(strings.TrimSpace(first), "https") {
				return true
			}
		}
		if strings.Contains(r.Header.Get("CF-Visitor"), `"https"`) {
			return true
		}
	}
	return false
}

func (h *Handler) logAudit(r *http.Request, tool, host string, allowed bool, errMsg string) {
	if h.audit == nil {
		return
	}
	h.audit.Log(r.Context(), audit.Event{
		Tool:       tool,
		Host:       host,
		ClientID:   "web-console",
		RemoteAddr: oauth.ClientIP(r, h.trustProxyHeaders),
		Path:       r.URL.Path,
		Allowed:    allowed,
		Error:      errMsg,
	})
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("invalid JSON payload: %w", err)
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func cleanSlice(in []string) []string {
	var out []string
	for _, s := range in {
		if t := strings.TrimSpace(s); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func nonNilSlice(in []string) []string {
	if in == nil {
		return []string{}
	}
	return append([]string(nil), in...)
}
