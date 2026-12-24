package mcpserver

import (
	"crypto/sha256"
	"crypto/subtle"
	"net/http"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/krau/ssh-mcp/internal/audit"
)

const DefaultSessionTimeout = 30 * time.Minute

// HTTPOptions configures the Streamable HTTP transport and middleware.
type HTTPOptions struct {
	AuthToken                  string
	Stateless                  bool
	DisableLocalhostProtection bool
	SessionTimeout             time.Duration
	Audit                      *audit.Logger
}

// NewHTTPHandler mounts the MCP Streamable HTTP endpoint at /mcp (with cross-origin
// protection and optional Bearer token auth) and a liveness probe at /healthz.
func NewHTTPHandler(server *mcp.Server, opts HTTPOptions) http.Handler {
	sessionTimeout := opts.SessionTimeout
	if !opts.Stateless && sessionTimeout == 0 {
		sessionTimeout = DefaultSessionTimeout
	}

	mcpHandler := mcp.NewStreamableHTTPHandler(
		func(*http.Request) *mcp.Server { return server },
		&mcp.StreamableHTTPOptions{
			Stateless:                  opts.Stateless,
			SessionTimeout:             sessionTimeout,
			DisableLocalhostProtection: opts.DisableLocalhostProtection,
		},
	)

	cop := http.NewCrossOriginProtection()
	protected := cop.Handler(BearerAuthMiddleware(opts.AuthToken, opts.Audit, mcpHandler))

	mux := http.NewServeMux()
	mux.Handle("/mcp", protected)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	mux.HandleFunc("HEAD /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	return mux
}

// BearerAuthMiddleware enforces an Authorization: Bearer <token> header when token is non-empty.
// Tokens are hashed with SHA-256 prior to constant-time comparison to avoid length timing leaks.
func BearerAuthMiddleware(token string, auditLogger *audit.Logger, next http.Handler) http.Handler {
	if token == "" {
		return next
	}
	expectedHash := sha256.Sum256([]byte(token))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		provided, ok := extractBearerToken(r.Header.Get("Authorization"))
		if !ok {
			logUnauthorized(r, auditLogger)
			writeUnauthorized(w)
			return
		}
		providedHash := sha256.Sum256([]byte(provided))
		if subtle.ConstantTimeCompare(providedHash[:], expectedHash[:]) != 1 {
			logUnauthorized(r, auditLogger)
			writeUnauthorized(w)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func extractBearerToken(header string) (string, bool) {
	trimmed := strings.TrimSpace(header)
	scheme, rest, found := strings.Cut(trimmed, " ")
	if !found || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	tok := strings.TrimSpace(rest)
	if tok == "" {
		return "", false
	}
	return tok, true
}

func logUnauthorized(r *http.Request, logger *audit.Logger) {
	if logger == nil {
		return
	}
	logger.Log(r.Context(), audit.Event{
		Tool:    "http_auth",
		Path:    r.URL.Path,
		Allowed: false,
		Error:   "unauthorized bearer token",
	})
}

func writeUnauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Bearer realm="ssh-mcp"`)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
}
